import CryptoKit
import Foundation

/// Pre-fetches `.srs` binary rule-sets from the Control Plane mirror into the shared App Group
/// container from the main iOS app before tunnel launch, keeping `NEPacketTunnelProvider` well below
/// Apple's 50 MiB memory ceiling.
public actor RuleSetPrefetcher {
    private struct CacheIndex: Codable {
        var entries: [String: RuleSetCacheEntry] = [:]
    }

    public let cacheDirectory: URL
    private let transport: any HTTPTransport
    private let maxConcurrentDownloads: Int

    public init(
        cacheDirectory: URL,
        transport: any HTTPTransport = URLSessionHTTPTransport(),
        maxConcurrentDownloads: Int = 4
    ) {
        self.cacheDirectory = cacheDirectory
        self.transport = transport
        self.maxConcurrentDownloads = max(1, maxConcurrentDownloads)
    }

    /// Resolves `<AppGroupContainer>/Library/Caches/MinkProxy/rulesets` for the specified App Group ID.
    public static func appGroupRulesetsDirectory(appGroupID: String) -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupID)?
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("Caches", isDirectory: true)
            .appendingPathComponent("MinkProxy", isDirectory: true)
            .appendingPathComponent("rulesets", isDirectory: true)
    }

    /// Extracts all remote `.srs` rule-set definitions from a compiled `sing-box` JSON configuration.
    public static func extractRemoteRuleSets(from singboxConfigData: Data) -> [RuleSetSpec] {
        guard let root = try? JSONSerialization.jsonObject(with: singboxConfigData) as? [String: Any],
              let route = root["route"] as? [String: Any],
              let ruleSets = route["rule_set"] as? [[String: Any]]
        else {
            return []
        }

        var specs: [RuleSetSpec] = []
        var seenTags = Set<String>()
        for entry in ruleSets {
            guard let type = entry["type"] as? String, type == "remote",
                  let tag = entry["tag"] as? String, !tag.isEmpty,
                  let rawURL = entry["url"] as? String,
                  let url = URL(string: rawURL),
                  !seenTags.contains(tag)
            else {
                continue
            }
            seenTags.insert(tag)
            let expectedSHA = entry["sha256"] as? String
            specs.append(RuleSetSpec(tag: tag, url: url, expectedSHA256: expectedSHA))
        }
        return specs
    }

    /// Builds default Control Plane mirror specs (`/api/proxy/rulesets/<key>.srs`) from routing profile keys.
    public static func specsFromControlPlaneMirror(
        baseURL: URL,
        ruleSetKeys: [String]
    ) -> [RuleSetSpec] {
        let baseString = baseURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var specs: [RuleSetSpec] = []
        var seen = Set<String>()
        for rawKey in ruleSetKeys {
            let trimmed = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let tag = trimmed.hasPrefix("srs:") ? String(trimmed.dropFirst(4)) : trimmed
            guard !tag.isEmpty, !seen.contains(tag) else { continue }
            seen.insert(tag)
            let fileName = tag.hasSuffix(".srs") ? tag : "\(tag).srs"
            if let url = URL(string: "\(baseString)/api/proxy/rulesets/\(fileName)") {
                specs.append(RuleSetSpec(tag: tag, url: url))
            }
        }
        return specs
    }

    /// Rewrites matching `route.rule_set` entries in a `sing-box` JSON configuration from `"remote"`
    /// to `"local"` pointing at pre-fetched files in the shared App Group container.
    public static func rewriteConfigForLocalRuleSets(
        _ singboxConfigData: Data,
        cachedPaths: [String: URL]
    ) throws -> Data {
        guard !cachedPaths.isEmpty else { return singboxConfigData }
        guard var root = try JSONSerialization.jsonObject(with: singboxConfigData) as? [String: Any],
              var route = root["route"] as? [String: Any],
              var ruleSets = route["rule_set"] as? [[String: Any]]
        else {
            return singboxConfigData
        }

        var modified = false
        for index in ruleSets.indices {
            guard let tag = ruleSets[index]["tag"] as? String,
                  let localURL = cachedPaths[tag]
            else {
                continue
            }
            var updated = ruleSets[index]
            updated["type"] = "local"
            updated["path"] = localURL.path
            updated.removeValue(forKey: "url")
            updated.removeValue(forKey: "download_detour")
            updated.removeValue(forKey: "update_interval")
            if updated["format"] == nil {
                updated["format"] = "binary"
            }
            ruleSets[index] = updated
            modified = true
        }

        guard modified else { return singboxConfigData }
        route["rule_set"] = ruleSets
        root["route"] = route
        return try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
    }

    /// Downloads or validates a single `.srs` rule-set using `If-None-Match` ETag caching and SHA-256 verification.
    public func syncRuleSet(_ spec: RuleSetSpec) async throws -> RuleSetSyncOutcome {
        try FileManager.default.createDirectory(at: cacheDirectory, withIntermediateDirectories: true)
        let index = loadIndex()
        let safeFileName = "\(Self.sanitizeKey(spec.tag)).srs"
        let targetURL = cacheDirectory.appendingPathComponent(safeFileName)

        let existingValid: (URL, RuleSetCacheEntry)? = {
            guard let entry = index.entries[spec.tag] else { return nil }
            let candidateURL = cacheDirectory.appendingPathComponent(entry.fileName)
            guard let data = try? Data(contentsOf: candidateURL) else { return nil }
            let actualSHA = Self.sha256Hex(data)
            guard actualSHA.caseInsensitiveCompare(entry.sha256) == .orderedSame else { return nil }
            if let expected = spec.expectedSHA256?.trimmingCharacters(in: .whitespacesAndNewlines),
               !expected.isEmpty,
               actualSHA.caseInsensitiveCompare(expected) != .orderedSame
            {
                return nil
            }
            return (candidateURL, entry)
        }()

        var request = URLRequest(url: spec.url)
        request.httpMethod = "GET"
        if let (_, entry) = existingValid,
           let etag = entry.etag?.trimmingCharacters(in: .whitespacesAndNewlines),
           !etag.isEmpty
        {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }

        let (data, httpResponse) = try await transport.send(request)

        if httpResponse.statusCode == 304, let (cachedURL, cachedEntry) = existingValid {
            return .upToDate(path: cachedURL, entry: cachedEntry)
        }

        guard (200..<300).contains(httpResponse.statusCode) else {
            let message = String(decoding: data, as: UTF8.self)
            throw ControlPlaneClientError.apiError(
                statusCode: httpResponse.statusCode,
                code: nil,
                message: message
            )
        }

        let actualSHA = Self.sha256Hex(data)
        let headerSHA = Self.headerValue("X-Content-Sha256", in: httpResponse.allHeaderFields)
        let expectedSHA = spec.expectedSHA256?.trimmingCharacters(in: .whitespacesAndNewlines)

        if let expected = expectedSHA, !expected.isEmpty,
           actualSHA.caseInsensitiveCompare(expected) != .orderedSame
        {
            throw ControlPlaneClientError.checksumMismatch(
                tag: spec.tag,
                expected: expected.lowercased(),
                actual: actualSHA
            )
        }
        if let headerSHA, !headerSHA.isEmpty,
           actualSHA.caseInsensitiveCompare(headerSHA) != .orderedSame
        {
            throw ControlPlaneClientError.checksumMismatch(
                tag: spec.tag,
                expected: headerSHA.lowercased(),
                actual: actualSHA
            )
        }

        let responseETag = Self.headerValue("ETag", in: httpResponse.allHeaderFields)
        try Self.writeAtomically(data, to: targetURL)

        let newEntry = RuleSetCacheEntry(
            tag: spec.tag,
            url: spec.url.absoluteString,
            fileName: safeFileName,
            sha256: actualSHA,
            etag: responseETag,
            sizeBytes: Int64(data.count),
            updatedAt: Date()
        )
        // Reload index after awaiting network I/O to preserve actor reentrancy safety.
        var latestIndex = loadIndex()
        latestIndex.entries[spec.tag] = newEntry
        try saveIndex(latestIndex)

        return .downloaded(path: targetURL, entry: newEntry)
    }

    /// Pre-fetches multiple `.srs` rule-sets concurrently with bounded parallelism.
    public func prefetchAll(_ specs: [RuleSetSpec]) async -> RuleSetSyncSummary {
        guard !specs.isEmpty else {
            return RuleSetSyncSummary(syncedAt: Date())
        }

        var downloaded = 0
        var upToDate = 0
        var failed: [String: String] = [:]
        var totalBytes: Int64 = 0

        await withTaskGroup(of: (String, Result<RuleSetSyncOutcome, Error>).self) { group in
            var nextIndex = 0
            let initialBatch = min(maxConcurrentDownloads, specs.count)

            for _ in 0..<initialBatch {
                let spec = specs[nextIndex]
                nextIndex += 1
                group.addTask {
                    do {
                        let outcome = try await self.syncRuleSet(spec)
                        return (spec.tag, .success(outcome))
                    } catch {
                        return (spec.tag, .failure(error))
                    }
                }
            }

            for await (tag, result) in group {
                switch result {
                case let .success(.downloaded(_, entry)):
                    downloaded += 1
                    totalBytes += entry.sizeBytes
                case let .success(.upToDate(_, entry)):
                    upToDate += 1
                    totalBytes += entry.sizeBytes
                case let .failure(error):
                    failed[tag] = error.localizedDescription
                }

                if nextIndex < specs.count {
                    let spec = specs[nextIndex]
                    nextIndex += 1
                    group.addTask {
                        do {
                            let outcome = try await self.syncRuleSet(spec)
                            return (spec.tag, .success(outcome))
                        } catch {
                            return (spec.tag, .failure(error))
                        }
                    }
                }
            }
        }

        return RuleSetSyncSummary(
            downloadedCount: downloaded,
            upToDateCount: upToDate,
            failedTags: failed,
            totalBytes: totalBytes,
            syncedAt: Date()
        )
    }

    /// Returns the local path for `tag` only if the cached `.srs` file exists and passes SHA-256 verification.
    public func verifiedLocalPath(forTag tag: String) -> URL? {
        let index = loadIndex()
        guard let entry = index.entries[tag] else { return nil }
        let path = cacheDirectory.appendingPathComponent(entry.fileName)
        guard let data = try? Data(contentsOf: path) else { return nil }
        return Self.sha256Hex(data).caseInsensitiveCompare(entry.sha256) == .orderedSame ? path : nil
    }

    /// Returns a map of `tag -> localFileURL` for all intact cached `.srs` files.
    public func cachedPathMap() -> [String: URL] {
        let index = loadIndex()
        var result: [String: URL] = [:]
        for (tag, entry) in index.entries {
            let path = cacheDirectory.appendingPathComponent(entry.fileName)
            if let data = try? Data(contentsOf: path),
               Self.sha256Hex(data).caseInsensitiveCompare(entry.sha256) == .orderedSame
            {
                result[tag] = path
            }
        }
        return result
    }

    /// Lists all cached `.srs` index entries.
    public func cachedEntries() -> [RuleSetCacheEntry] {
        Array(loadIndex().entries.values).sorted { $0.tag < $1.tag }
    }

    // MARK: - Helpers

    private var indexURL: URL {
        cacheDirectory.appendingPathComponent("index.json")
    }

    private func loadIndex() -> CacheIndex {
        guard let data = try? Data(contentsOf: indexURL), !data.isEmpty else {
            return CacheIndex()
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode(CacheIndex.self, from: data)) ?? CacheIndex()
    }

    private func saveIndex(_ index: CacheIndex) throws {
        try FileManager.default.createDirectory(at: cacheDirectory, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(index)
        try Self.writeAtomically(data, to: indexURL)
    }

    private static func writeAtomically(_ data: Data, to destination: URL) throws {
        let tempURL = destination.appendingPathExtension("tmp.\(UUID().uuidString)")
        try data.write(to: tempURL, options: .atomic)
        let fileManager = FileManager.default
        if fileManager.fileExists(atPath: destination.path) {
            _ = try fileManager.replaceItemAt(destination, withItemAt: tempURL)
        } else {
            try fileManager.moveItem(at: tempURL, to: destination)
        }
    }

    private static func sanitizeKey(_ raw: String) -> String {
        String(raw.map { ch in
            if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "_") {
                return ch
            }
            return "_"
        })
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func headerValue(_ name: String, in headers: [AnyHashable: Any]) -> String? {
        let target = name.lowercased()
        for (key, value) in headers {
            if let keyString = key as? String, keyString.lowercased() == target {
                return "\(value)".trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return nil
    }
}
