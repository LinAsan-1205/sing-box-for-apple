import Foundation
import MinkProxyClient
import Testing

actor MockRuleSetTransport: HTTPTransport {
    let payloadByPath: [String: Data]
    let etagByPath: [String: String]
    let shaHeaderOverride: [String: String]

    init(
        payloadByPath: [String: Data],
        etagByPath: [String: String] = [:],
        shaHeaderOverride: [String: String] = [:]
    ) {
        self.payloadByPath = payloadByPath
        self.etagByPath = etagByPath
        self.shaHeaderOverride = shaHeaderOverride
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let url = try #require(request.url)
        let path = url.path
        guard let payload = payloadByPath[path] else {
            return (
                Data("not found".utf8),
                HTTPURLResponse(url: url, statusCode: 404, httpVersion: "HTTP/1.1", headerFields: nil)!
            )
        }

        let etag = etagByPath[path] ?? "\"srs-etag-default\""
        if request.value(forHTTPHeaderField: "If-None-Match") == etag {
            return (
                Data(),
                HTTPURLResponse(url: url, statusCode: 304, httpVersion: "HTTP/1.1", headerFields: ["ETag": etag])!
            )
        }

        let sha = shaHeaderOverride[path] ?? RuleSetPrefetcher.sha256Hex(payload)
        return (
            payload,
            HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: [
                    "ETag": etag,
                    "X-Content-Sha256": sha,
                    "Content-Type": "application/octet-stream",
                ]
            )!
        )
    }
}

@Suite("RuleSetPrefetcher & PacketTunnelMemoryHelper")
struct RuleSetPrefetcherAndMemoryTests {
    @Test("Pre-fetches .srs files, enforces SHA-256 fail-closed, reuses ETag 304, and rewrites sing-box config")
    func prefetcherDownloadsVerifiesAndRewritesConfig() async throws {
        let cnPayload = Data("SRS_GEOSITE_CN_BINARY_V1".utf8)
        let ipPayload = Data("SRS_GEOIP_CN_BINARY_V1".utf8)
        let expectedCnSHA = RuleSetPrefetcher.sha256Hex(cnPayload)

        let transport = MockRuleSetTransport(
            payloadByPath: [
                "/api/proxy/rulesets/geosite-cn.srs": cnPayload,
                "/api/proxy/rulesets/geoip-cn.srs": ipPayload,
            ],
            etagByPath: [
                "/api/proxy/rulesets/geosite-cn.srs": "\"etag-cn-1\"",
                "/api/proxy/rulesets/geoip-cn.srs": "\"etag-ip-1\"",
            ]
        )

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("minkproxy-srs-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let prefetcher = RuleSetPrefetcher(cacheDirectory: tempDir, transport: transport)
        let cnURL = try #require(URL(string: "https://panel.example.com/api/proxy/rulesets/geosite-cn.srs"))

        // Mismatched SHA-256 fails closed without persisting cache.
        let badSpec = RuleSetSpec(tag: "geosite-cn", url: cnURL, expectedSHA256: String(repeating: "0", count: 64))
        await #expect(throws: ControlPlaneClientError.self) {
            _ = try await prefetcher.syncRuleSet(badSpec)
        }
        #expect(await prefetcher.verifiedLocalPath(forTag: "geosite-cn") == nil)

        // Extract specs from realistic sing-box JSON and prefetch all.
        let rawConfig = Data("""
        {
          "outbounds": [{"type":"direct","tag":"direct"}],
          "route": {
            "rule_set": [
              {"tag":"geosite-cn","type":"remote","format":"binary","url":"https://panel.example.com/api/proxy/rulesets/geosite-cn.srs","download_detour":"direct"},
              {"tag":"geoip-cn","type":"remote","format":"binary","url":"https://panel.example.com/api/proxy/rulesets/geoip-cn.srs","update_interval":"24h"}
            ]
          }
        }
        """.utf8)

        let extracted = RuleSetPrefetcher.extractRemoteRuleSets(from: rawConfig)
        #expect(extracted.count == 2)

        let firstSummary = await prefetcher.prefetchAll(extracted)
        #expect(firstSummary.downloadedCount == 2)
        #expect(firstSummary.upToDateCount == 0)
        #expect(firstSummary.failedTags.isEmpty)
        #expect(firstSummary.totalBytes == Int64(cnPayload.count + ipPayload.count))

        // Second sync hits 304 Not Modified for both.
        let secondSummary = await prefetcher.prefetchAll(extracted)
        #expect(secondSummary.downloadedCount == 0)
        #expect(secondSummary.upToDateCount == 2)

        // Verify SHA-256 matches and rewrite config to local App Group paths.
        let cachedPaths = await prefetcher.cachedPathMap()
        let localCNPath = try #require(cachedPaths["geosite-cn"])
        #expect(RuleSetPrefetcher.sha256Hex(try Data(contentsOf: localCNPath)) == expectedCnSHA)

        let preparedData = try PacketTunnelMemoryHelper.prepareTunnelConfigData(
            rawConfig,
            localRuleSetPaths: cachedPaths,
            appGroupCacheDirectory: tempDir
        )
        let parsed = try #require(JSONSerialization.jsonObject(with: preparedData) as? [String: Any])
        let route = try #require(parsed["route"] as? [String: Any])
        let ruleSets = try #require(route["rule_set"] as? [[String: Any]])
        #expect(ruleSets.count == 2)
        for rs in ruleSets {
            #expect(rs["type"] as? String == "local")
            #expect(rs["url"] == nil)
            #expect(rs["download_detour"] == nil)
            #expect(rs["update_interval"] == nil)
            let path = try #require(rs["path"] as? String)
            #expect(FileManager.default.fileExists(atPath: path))
        }

        let experimental = try #require(parsed["experimental"] as? [String: Any])
        let cacheFile = try #require(experimental["cache_file"] as? [String: Any])
        #expect(cacheFile["enabled"] as? Bool == true)
        #expect((cacheFile["path"] as? String)?.hasSuffix("cache.db") == true)

        // Corrupting the file on disk invalidates verification.
        try Data("tampered".utf8).write(to: localCNPath)
        #expect(await prefetcher.verifiedLocalPath(forTag: "geosite-cn") == nil)
    }

    @Test("PacketTunnelMemoryHelper clamps GOMEMLIMIT safely under Apple's 50 MiB ceiling")
    func memoryLimitClampingAndEnvironment() {
        #expect(PacketTunnelMemoryHelper.clampedLimitMiB(32) == 32)
        #expect(PacketTunnelMemoryHelper.clampedLimitMiB(10) == 24)
        #expect(PacketTunnelMemoryHelper.clampedLimitMiB(64) == 38)
        #expect(PacketTunnelMemoryHelper.goMemoryLimitString(limitMiB: 32) == "32MiB")
        #expect(PacketTunnelMemoryHelper.recommendedOOMMemoryLimitBytes(limitMiB: 32) == 32 * 1024 * 1024)

        let applied = PacketTunnelMemoryHelper.applyGoMemoryLimit(limitMiB: 32, goGCPercent: 50)
        #expect(applied == "32MiB")
        #expect(ProcessInfo.processInfo.environment["GOMEMLIMIT"] == "32MiB")
        #expect(ProcessInfo.processInfo.environment["GOGC"] == "50")
    }
}
