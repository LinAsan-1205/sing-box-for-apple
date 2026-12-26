import Foundation
import MinkProxyCrypto

/// Async `URLSession` encrypted client for `/api/proxy/client/*` using `X25519 + HKDF-SHA256 + AES-256-GCM`,
/// `If-None-Match` ETag caching, crypto self-healing retries, and fallback endpoint failover.
public actor ControlPlaneClient {
    private struct CachedCryptoState: Sendable {
        var config: PublicAPICryptoConfig
        var serverPublicKey: Data?
        var fetchedAtMillis: Int64
        var clockOffsetMillis: Int64
    }

    private struct APIErrorBody: Decodable {
        let message: String?
        let code: String?
    }

    private static let cryptoCacheTTLMillis: Int64 = 5 * 60 * 1000

    private let transport: any HTTPTransport
    private let nowMillis: @Sendable () -> Int64
    private var endpoints: [URL]
    private var cryptoState: CachedCryptoState?

    public init(
        primaryBaseURL: String,
        fallbackEndpoints: [String] = [],
        transport: any HTTPTransport = URLSessionHTTPTransport(),
        nowMillis: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) throws {
        let primary = try Self.normalizeBaseURL(primaryBaseURL)
        var resolved = [primary]
        for rawFallback in fallbackEndpoints {
            if let parsed = try? Self.normalizeBaseURL(rawFallback), !resolved.contains(parsed) {
                resolved.append(parsed)
            }
        }
        self.transport = transport
        self.nowMillis = nowMillis
        endpoints = resolved
    }

    /// Returns the currently configured endpoint priority order (primary first, then fallbacks).
    public func currentEndpoints() -> [URL] {
        endpoints
    }

    /// Replaces dynamic fallback API endpoints (typically learned from `GET /api/proxy/client/profile`).
    public func setFallbackEndpoints(_ fallbackEndpoints: [String]) {
        guard let primary = endpoints.first else { return }
        var updated = [primary]
        for rawFallback in fallbackEndpoints {
            if let parsed = try? Self.normalizeBaseURL(rawFallback), !updated.contains(parsed) {
                updated.append(parsed)
            }
        }
        endpoints = updated
    }

    /// Forces a refresh of `/api/public/crypto` from the first reachable endpoint.
    @discardableResult
    public func refreshCryptoConfig() async throws -> PublicAPICryptoConfig? {
        let candidateEndpoints = endpoints
        var lastError: Error?
        for baseURL in candidateEndpoints {
            do {
                let state = try await fetchCryptoConfig(from: baseURL)
                cryptoState = state
                return state.config
            } catch {
                lastError = error
            }
        }
        if let lastError {
            throw lastError
        }
        return nil
    }

    /// Binds this device via `POST /api/proxy/client/bind`.
    public func bind(_ request: ClientBindRequest) async throws -> ClientBindResponse {
        try await requestJSON(
            method: "POST",
            pathAndQuery: "/api/proxy/client/bind",
            accessToken: nil,
            payload: request
        )
    }

    /// Refreshes an access token via `POST /api/proxy/client/refresh`.
    public func refresh(refreshToken: String) async throws -> ClientRefreshResponse {
        try await requestJSON(
            method: "POST",
            pathAndQuery: "/api/proxy/client/refresh",
            accessToken: nil,
            payload: ClientRefreshRequest(refreshToken: refreshToken)
        )
    }

    /// Fetches group quota, expiry, nodes summary, routing profiles, alerts, and fallback API endpoints.
    public func fetchProfile(accessToken: String) async throws -> ClientProfileResponse {
        let profile: ClientProfileResponse = try await requestJSON(
            method: "GET",
            pathAndQuery: "/api/proxy/client/profile",
            accessToken: accessToken
        )
        if !profile.fallbackApiEndpoints.isEmpty {
            setFallbackEndpoints(profile.fallbackApiEndpoints)
        }
        return profile
    }

    /// Fetches compiled `sing-box` JSON config from `GET /api/proxy/client/config?mode=...&platform=...`
    /// with `If-None-Match` ETag short-circuiting.
    public func fetchConfig(
        accessToken: String,
        mode: RoutingMode,
        platform: String = "ios",
        ifNoneMatch: String? = nil
    ) async throws -> ClientConfigFetchResult {
        let encodedPlatform = platform.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? "ios"
        let pathAndQuery = "/api/proxy/client/config?mode=\(mode.rawValue)&platform=\(encodedPlatform)"
        var extraHeaders: [String: String] = [:]
        if let etag = ifNoneMatch?.trimmingCharacters(in: .whitespacesAndNewlines), !etag.isEmpty {
            extraHeaders["If-None-Match"] = etag
        }

        let (statusCode, headers, bodyData) = try await executeWithFailover(
            method: "GET",
            pathAndQuery: pathAndQuery,
            accessToken: accessToken,
            serializedBody: nil,
            extraHeaders: extraHeaders
        )

        let responseETag = Self.headerValue("ETag", in: headers)
        let responseMode = Self.headerValue("X-Proxy-Routing-Mode", in: headers) ?? mode.rawValue
        let responsePlatform = Self.headerValue("X-Proxy-Platform", in: headers) ?? platform

        if statusCode == 304 {
            return .notModified(etag: responseETag ?? ifNoneMatch)
        }

        return .updated(
            etag: responseETag,
            mode: responseMode,
            platform: responsePlatform,
            configData: bodyData
        )
    }

    /// Lists active devices bound under the caller's subscription group via `GET /api/proxy/client/devices`.
    public func listDevices(accessToken: String) async throws -> [ClientDeviceDTO] {
        try await requestJSON(
            method: "GET",
            pathAndQuery: "/api/proxy/client/devices",
            accessToken: accessToken
        )
    }

    /// Revokes a bound device via `DELETE /api/proxy/client/devices/:deviceId`.
    @discardableResult
    public func revokeDevice(accessToken: String, deviceID: String) async throws -> Bool {
        let trimmed = deviceID.trimmingCharacters(in: .whitespacesAndNewlines)
        let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? trimmed
        let (_, _, data) = try await executeWithFailover(
            method: "DELETE",
            pathAndQuery: "/api/proxy/client/devices/\(encoded)",
            accessToken: accessToken,
            serializedBody: nil,
            extraHeaders: [:]
        )
        if let result = try? JSONDecoder().decode(Bool.self, from: data) {
            return result
        }
        return true
    }

    /// Signs out and releases the current device's HWID slot via `POST /api/proxy/client/unbind`.
    @discardableResult
    public func unbind(accessToken: String) async throws -> Bool {
        let (_, _, data) = try await executeWithFailover(
            method: "POST",
            pathAndQuery: "/api/proxy/client/unbind",
            accessToken: accessToken,
            serializedBody: Data("{}".utf8),
            extraHeaders: [:]
        )
        if let result = try? JSONDecoder().decode(Bool.self, from: data) {
            return result
        }
        return true
    }

    /// Reports unreachable node handshake failure via `POST /api/proxy/client/report-unreachable`.
    @discardableResult
    public func reportUnreachable(
        accessToken: String,
        request: ClientReportUnreachableRequest
    ) async throws -> ClientReportUnreachableResponse {
        try await requestJSON(
            method: "POST",
            pathAndQuery: "/api/proxy/client/report-unreachable",
            accessToken: accessToken,
            payload: request
        )
    }

    /// Sends periodic connected heartbeat via `POST /api/proxy/client/heartbeat`.
    public func heartbeat(
        accessToken: String,
        request: ClientHeartbeatRequest
    ) async throws -> ClientHeartbeatResponse {
        try await requestJSON(
            method: "POST",
            pathAndQuery: "/api/proxy/client/heartbeat",
            accessToken: accessToken,
            payload: request
        )
    }

    /// Lists recent notifications via `GET /api/proxy/client/notifications`.
    public func listNotifications(accessToken: String) async throws -> [ClientAlertDTO] {
        try await requestJSON(
            method: "GET",
            pathAndQuery: "/api/proxy/client/notifications",
            accessToken: accessToken
        )
    }

    /// Acknowledges shown notifications via `POST /api/proxy/client/notifications/ack`.
    @discardableResult
    public func ackNotifications(accessToken: String) async throws -> Bool {
        let (_, _, _) = try await executeWithFailover(
            method: "POST",
            pathAndQuery: "/api/proxy/client/notifications/ack",
            accessToken: accessToken,
            serializedBody: Data("{}".utf8),
            extraHeaders: [:]
        )
        return true
    }

    // MARK: - Internal Transport & Encryption

    private func requestJSON<ResponseBody: Decodable>(
        method: String,
        pathAndQuery: String,
        accessToken: String?
    ) async throws -> ResponseBody {
        let (_, _, plainData) = try await executeWithFailover(
            method: method,
            pathAndQuery: pathAndQuery,
            accessToken: accessToken,
            serializedBody: nil,
            extraHeaders: [:]
        )
        do {
            return try JSONDecoder().decode(ResponseBody.self, from: plainData)
        } catch {
            throw ControlPlaneClientError.decodingError(error.localizedDescription)
        }
    }

    private func requestJSON<RequestBody: Encodable, ResponseBody: Decodable>(
        method: String,
        pathAndQuery: String,
        accessToken: String?,
        payload: RequestBody
    ) async throws -> ResponseBody {
        let encodedBody = try JSONEncoder().encode(payload)
        let (_, _, plainData) = try await executeWithFailover(
            method: method,
            pathAndQuery: pathAndQuery,
            accessToken: accessToken,
            serializedBody: encodedBody,
            extraHeaders: [:]
        )
        do {
            return try JSONDecoder().decode(ResponseBody.self, from: plainData)
        } catch {
            throw ControlPlaneClientError.decodingError(error.localizedDescription)
        }
    }

    private func executeWithFailover(
        method: String,
        pathAndQuery: String,
        accessToken: String?,
        serializedBody: Data?,
        extraHeaders: [String: String]
    ) async throws -> (Int, [AnyHashable: Any], Data) {
        let candidateEndpoints = endpoints
        guard !candidateEndpoints.isEmpty else {
            throw ControlPlaneClientError.noEndpointsConfigured
        }

        var lastError: Error?
        for baseURL in candidateEndpoints {
            do {
                return try await executeOnEndpoint(
                    baseURL: baseURL,
                    method: method,
                    pathAndQuery: pathAndQuery,
                    accessToken: accessToken,
                    serializedBody: serializedBody,
                    extraHeaders: extraHeaders
                )
            } catch let error as ControlPlaneClientError where Self.isFailoverEligible(error) {
                lastError = error
                continue
            } catch {
                throw error
            }
        }

        throw lastError ?? ControlPlaneClientError.noEndpointsConfigured
    }

    private func executeOnEndpoint(
        baseURL: URL,
        method: String,
        pathAndQuery: String,
        accessToken: String?,
        serializedBody: Data?,
        extraHeaders: [String: String]
    ) async throws -> (Int, [AnyHashable: Any], Data) {
        var forceRefreshCrypto = false
        for attempt in 0..<2 {
            let cryptoSnapshot = await ensureCryptoState(baseURL: baseURL, forceRefresh: forceRefreshCrypto)
            let url = try Self.joinURL(baseURL: baseURL, pathAndQuery: pathAndQuery)

            var request = URLRequest(url: url)
            request.httpMethod = method
            for (headerName, headerValue) in extraHeaders {
                request.setValue(headerValue, forHTTPHeaderField: headerName)
            }
            if let token = accessToken?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty {
                request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            }

            var outgoingBody = serializedBody
            var activeExchange: APICryptoExchange?

            if let snapshot = cryptoSnapshot,
               snapshot.config.enabled,
               let keyID = snapshot.config.keyId,
               !keyID.isEmpty,
               let serverPublicKey = snapshot.serverPublicKey
            {
                let adjustedNow = nowMillis() + snapshot.clockOffsetMillis
                do {
                    let prepared = try APICrypto.prepareEncryptedRequest(
                        serverPublicKey: serverPublicKey,
                        keyID: keyID,
                        mode: snapshot.config.mode,
                        serializedBody: serializedBody,
                        timestampMillis: adjustedNow
                    )
                    for (headerName, headerValue) in prepared.headers {
                        request.setValue(headerValue, forHTTPHeaderField: headerName)
                    }
                    outgoingBody = prepared.body
                    activeExchange = prepared.exchange
                } catch let error as APICryptoError {
                    throw ControlPlaneClientError.cryptoError(error)
                }
            }

            if let bodyData = outgoingBody {
                request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
                request.httpBody = bodyData
            }

            let (rawData, httpResponse) = try await transport.send(request)
            let responseHeaders = httpResponse.allHeaderFields
            updateCryptoState(from: responseHeaders)

            let plainData: Data
            if Self.headerValue(APICryptoHeader.encrypted, in: responseHeaders) == "1",
               let exchange = activeExchange,
               !rawData.isEmpty
            {
                do {
                    plainData = try APICrypto.openEncryptedResponse(exchange: exchange, envelopeData: rawData)
                } catch let error as APICryptoError {
                    throw ControlPlaneClientError.cryptoError(error)
                }
            } else {
                plainData = rawData
            }

            let statusCode = httpResponse.statusCode
            if (200..<300).contains(statusCode) || statusCode == 304 {
                return (statusCode, responseHeaders, plainData)
            }

            let parsedError = try? JSONDecoder().decode(APIErrorBody.self, from: plainData)
            let errorCode = parsedError?.code
            let errorMessage: String = {
                if let msg = parsedError?.message?.trimmingCharacters(in: .whitespacesAndNewlines), !msg.isEmpty {
                    return msg
                }
                let rawText = String(decoding: plainData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                return rawText.isEmpty ? HTTPURLResponse.localizedString(forStatusCode: statusCode) : rawText
            }()

            if attempt == 0 && Self.shouldRetryCryptoCode(errorCode) {
                if errorCode == APICryptoErrorCode.timestampExpired {
                    let hasServerTime = Self.headerValue(APICryptoHeader.serverTime, in: responseHeaders) != nil
                    forceRefreshCrypto = !hasServerTime
                } else {
                    cryptoState = nil
                    forceRefreshCrypto = true
                }
                continue
            }

            throw ControlPlaneClientError.apiError(
                statusCode: statusCode,
                code: errorCode,
                message: errorMessage
            )
        }

        throw ControlPlaneClientError.transportError("API crypto handshake retry exhausted")
    }

    private func ensureCryptoState(baseURL: URL, forceRefresh: Bool) async -> CachedCryptoState? {
        if !forceRefresh, let existing = cryptoState {
            let age = nowMillis() - existing.fetchedAtMillis
            if age >= 0 && age < Self.cryptoCacheTTLMillis {
                return existing
            }
        }

        do {
            let fresh = try await fetchCryptoConfig(from: baseURL)
            cryptoState = fresh
            return fresh
        } catch {
            return cryptoState
        }
    }

    private func fetchCryptoConfig(from baseURL: URL) async throws -> CachedCryptoState {
        let url = try Self.joinURL(baseURL: baseURL, pathAndQuery: "/api/public/crypto")
        var request = URLRequest(url: url)
        request.httpMethod = "GET"

        let (data, httpResponse) = try await transport.send(request)
        guard (200..<300).contains(httpResponse.statusCode) else {
            let text = String(decoding: data, as: UTF8.self)
            throw ControlPlaneClientError.apiError(
                statusCode: httpResponse.statusCode,
                code: nil,
                message: text
            )
        }

        let config: PublicAPICryptoConfig
        do {
            config = try JSONDecoder().decode(PublicAPICryptoConfig.self, from: data)
        } catch {
            throw ControlPlaneClientError.decodingError(error.localizedDescription)
        }

        let serverPublicKey: Data?
        if config.enabled, let encoded = config.publicKey?.trimmingCharacters(in: .whitespacesAndNewlines), !encoded.isEmpty {
            do {
                serverPublicKey = try APICrypto.decodeKeyBase64URL(encoded)
            } catch let error as APICryptoError {
                throw ControlPlaneClientError.cryptoError(error)
            }
        } else {
            serverPublicKey = nil
        }

        let currentMillis = nowMillis()
        let clockOffset = config.serverTime > 0 ? (config.serverTime - currentMillis) : 0
        return CachedCryptoState(
            config: config,
            serverPublicKey: serverPublicKey,
            fetchedAtMillis: currentMillis,
            clockOffsetMillis: clockOffset
        )
    }

    private func updateCryptoState(from headers: [AnyHashable: Any]) {
        guard var current = cryptoState else { return }
        var changed = false

        if let rawServerTime = Self.headerValue(APICryptoHeader.serverTime, in: headers),
           let parsedServerTime = Int64(rawServerTime),
           parsedServerTime > 0
        {
            current.clockOffsetMillis = parsedServerTime - nowMillis()
            changed = true
        }

        if Self.headerValue(APICryptoHeader.enabled, in: headers) == "0" {
            current.config = PublicAPICryptoConfig(
                enabled: false,
                mode: current.config.mode,
                scopes: current.config.scopes,
                algorithm: current.config.algorithm,
                version: current.config.version,
                keyId: nil,
                publicKey: nil,
                replayProtection: current.config.replayProtection,
                serverTime: nowMillis() + current.clockOffsetMillis
            )
            current.serverPublicKey = nil
            changed = true
        }

        if Self.headerValue(APICryptoHeader.keyStale, in: headers) == "1" {
            current.fetchedAtMillis = 0
            changed = true
        }

        if changed {
            cryptoState = current
        }
    }

    private static func shouldRetryCryptoCode(_ code: String?) -> Bool {
        switch code {
        case APICryptoErrorCode.required,
             APICryptoErrorCode.keyExpired,
             APICryptoErrorCode.timestampExpired:
            true
        default:
            false
        }
    }

    private static func isFailoverEligible(_ error: ControlPlaneClientError) -> Bool {
        switch error {
        case .transportError:
            true
        case let .apiError(statusCode, _, _):
            statusCode >= 500
        default:
            false
        }
    }

    private static func normalizeBaseURL(_ raw: String) throws -> URL {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              url.host != nil
        else {
            throw ControlPlaneClientError.invalidBaseURL(raw)
        }
        return url
    }

    private static func joinURL(baseURL: URL, pathAndQuery: String) throws -> URL {
        let baseString = baseURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let relative = pathAndQuery.hasPrefix("/") ? pathAndQuery : "/\(pathAndQuery)"
        guard let combined = URL(string: baseString + relative) else {
            throw ControlPlaneClientError.invalidBaseURL(baseString + relative)
        }
        return combined
    }

    private static func headerValue(_ name: String, in headers: [AnyHashable: Any]) -> String? {
        let target = name.lowercased()
        for (key, value) in headers {
            if let keyString = key as? String, keyString.lowercased() == target {
                if let str = value as? String {
                    return str.trimmingCharacters(in: .whitespacesAndNewlines)
                }
                return "\(value)".trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return nil
    }
}
