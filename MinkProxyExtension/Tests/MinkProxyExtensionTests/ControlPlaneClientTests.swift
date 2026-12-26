import Foundation
import MinkProxyClient
import MinkProxyCrypto
import Testing

/// Mock encrypted Control-Plane server implementing real `X25519 + HKDF-SHA256 + AES-256-GCM`
/// request decryption and response encryption matching `apps/backend/internal/middleware/api_crypto.go`.
actor MockEncryptedControlPlaneTransport: HTTPTransport {
    var keyID: String
    var serverPrivateKey: Data
    var serverPublicKey: Data
    var mode: APICryptoMode
    var failPrimaryWithStatus: Int?
    var failNextRequestWithCode: String?
    var failNextRequestServerTime: Int64?
    var configETag: String = "\"cfg-etag-ios-1\""
    var requestLog: [(host: String, method: String, path: String)] = []
    var decryptedBindPayloads: [ClientBindRequest] = []
    var unbindCalled = false
    var revokedDeviceIDs: [String] = []
    var reportedUnreachable: [ClientReportUnreachableRequest] = []
    var ackedNotifications = false

    init(keyID: String = "key-mock-v1", mode: APICryptoMode = .both) {
        let (priv, pub) = APICrypto.generateX25519KeyPair()
        self.keyID = keyID
        serverPrivateKey = priv
        serverPublicKey = pub
        self.mode = mode
    }

    func rotateServerKey(newKeyID: String) {
        let (priv, pub) = APICrypto.generateX25519KeyPair()
        keyID = newKeyID
        serverPrivateKey = priv
        serverPublicKey = pub
    }

    func setFailPrimaryWithStatus(_ status: Int?) {
        failPrimaryWithStatus = status
    }

    func setFailNextRequest(code: String?, serverTime: Int64? = nil) {
        failNextRequestWithCode = code
        failNextRequestServerTime = serverTime
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url, let host = url.host else {
            throw ControlPlaneClientError.transportError("Missing URL")
        }
        let method = request.httpMethod ?? "GET"
        let path = url.path
        requestLog.append((host: host, method: method, path: path))

        if host == "primary.example.com", let failStatus = failPrimaryWithStatus {
            return makeResponse(url: url, statusCode: failStatus, headers: [:], body: Data("{\"message\":\"upstream down\"}".utf8))
        }

        if path == "/api/public/crypto" {
            let config = PublicAPICryptoConfig(
                enabled: true,
                mode: mode,
                scopes: ["admin", "app"],
                algorithm: APICryptoConstants.algorithmName,
                version: APICryptoConstants.protocolVersion,
                keyId: keyID,
                publicKey: Base64URL.encode(serverPublicKey),
                replayProtection: true,
                serverTime: 1_766_660_000_000
            )
            let data = try JSONEncoder().encode(config)
            return makeResponse(url: url, statusCode: 200, headers: ["Content-Type": "application/json"], body: data)
        }

        // Verify crypto headers & derive server-side session keys.
        let reqKeyID = request.value(forHTTPHeaderField: APICryptoHeader.keyID) ?? ""
        let reqClientPubB64 = request.value(forHTTPHeaderField: APICryptoHeader.clientKey) ?? ""
        let reqTimestamp = request.value(forHTTPHeaderField: APICryptoHeader.timestamp) ?? ""
        let reqNonce = request.value(forHTTPHeaderField: APICryptoHeader.nonce) ?? ""
        let reqPayloadFlag = request.value(forHTTPHeaderField: APICryptoHeader.payload)

        if let injectedCode = failNextRequestWithCode {
            failNextRequestWithCode = nil
            var headers: [String: String] = ["Content-Type": "application/json"]
            if let serverTime = failNextRequestServerTime {
                headers[APICryptoHeader.serverTime] = String(serverTime)
                failNextRequestServerTime = nil
            }
            let body = Data(#"{"code":"\#(injectedCode)","message":"injected error"}"#.utf8)
            return makeResponse(url: url, statusCode: 409, headers: headers, body: body)
        }

        guard reqKeyID == keyID else {
            let body = Data(#"{"code":"API_CRYPTO_KEY_EXPIRED","message":"key rotated"}"#.utf8)
            return makeResponse(url: url, statusCode: 409, headers: ["Content-Type": "application/json"], body: body)
        }

        let clientPub = try APICrypto.decodeKeyBase64URL(reqClientPubB64)
        let serverKeys = try APICrypto.deriveServerDirectionalKeys(
            serverPrivateKey: serverPrivateKey,
            clientPublicKey: clientPub,
            keyID: keyID
        )

        var plainRequestBody = request.httpBody ?? Data()
        if reqPayloadFlag == "1", !plainRequestBody.isEmpty {
            let envelope = try JSONDecoder().decode(APICryptoEnvelope.self, from: plainRequestBody)
            let reqAAD = APICrypto.buildAdditionalData(
                direction: .request,
                keyID: keyID,
                timestamp: reqTimestamp,
                nonce: reqNonce
            )
            plainRequestBody = try APICrypto.openEnvelope(
                key: serverKeys.requestKey,
                envelope: envelope,
                additionalData: reqAAD
            )
        }

        let respAAD = APICrypto.buildAdditionalData(
            direction: .response,
            keyID: keyID,
            timestamp: reqTimestamp,
            nonce: reqNonce
        )

        func encryptedJSONResponse<T: Encodable>(
            _ payload: T,
            statusCode: Int = 200,
            extraHeaders: [String: String] = [:]
        ) throws -> (Data, HTTPURLResponse) {
            let plain = try JSONEncoder().encode(payload)
            return try encryptedRawResponse(plain, statusCode: statusCode, extraHeaders: extraHeaders)
        }

        func encryptedRawResponse(
            _ plainData: Data,
            statusCode: Int = 200,
            extraHeaders: [String: String] = [:]
        ) throws -> (Data, HTTPURLResponse) {
            let envelope = try APICrypto.sealEnvelope(
                key: serverKeys.responseKey,
                plainBytes: plainData,
                additionalData: respAAD
            )
            let encoded = try JSONEncoder().encode(envelope)
            var headers = extraHeaders
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers[APICryptoHeader.encrypted] = "1"
            headers[APICryptoHeader.version] = "1"
            headers[APICryptoHeader.keyID] = keyID
            return makeResponse(url: url, statusCode: statusCode, headers: headers, body: encoded)
        }

        switch (method, path) {
        case ("POST", "/api/proxy/client/bind"):
            let req = try JSONDecoder().decode(ClientBindRequest.self, from: plainRequestBody)
            decryptedBindPayloads.append(req)
            return try encryptedJSONResponse(ClientBindResponse(
                accessToken: "jwt-access-1",
                refreshToken: "jwt-refresh-1",
                deviceId: "dev-ios-1",
                groupId: "grp-1",
                expiresAt: "2026-12-26T00:00:00Z"
            ))

        case ("POST", "/api/proxy/client/refresh"):
            let req = try JSONDecoder().decode(ClientRefreshRequest.self, from: plainRequestBody)
            guard req.refreshToken == "jwt-refresh-1" else {
                return try encryptedRawResponse(Data(#"{"message":"invalid refresh token"}"#.utf8), statusCode: 401)
            }
            return try encryptedJSONResponse(ClientRefreshResponse(
                accessToken: "jwt-access-2",
                refreshToken: "jwt-refresh-2",
                deviceId: "dev-ios-1",
                groupId: "grp-1",
                expiresAt: "2026-12-27T00:00:00Z"
            ))

        case ("GET", "/api/proxy/client/profile"):
            let profile = ClientProfileResponse(
                groupId: "grp-1",
                groupName: "Team Alpha",
                quotaMode: "shared_pool",
                usedBytes: 5_368_709_120,
                upBytes: 1_073_741_824,
                downBytes: 4_294_967_296,
                totalBytes: 107_374_182_400,
                expiryTime: 1_798_000_000_000,
                activeDeviceCount: 2,
                hwidLimit: 5,
                speedLimitBps: 0,
                nodesSummary: [
                    ClientNodeSummary(
                        nodeId: "node-jp-1",
                        nodeCode: "jp-tokyo",
                        nodeName: "Tokyo 01",
                        region: "JP",
                        inboundId: "inb-1",
                        tag: "vless-jp-1",
                        remark: "Tokyo VLESS Reality",
                        protocol: "vless",
                        singboxCompat: "compatible",
                        status: "online"
                    ),
                ],
                filteredNotices: [
                    ClientFilteredNotice(
                        nodeName: "US Legacy",
                        inboundTag: "vless-xhttp",
                        protocol: "vless",
                        reason: "Xray-only (XHTTP)"
                    ),
                ],
                routingProfiles: [
                    RoutingProfileDTO(
                        id: "rp-1",
                        code: "cn-rule",
                        name: "CN Split Rule",
                        mode: "rule",
                        isDefault: true,
                        ruleSetKeys: ["geosite-cn", "geoip-cn"]
                    ),
                ],
                fallbackApiEndpoints: ["https://fallback.example.com"],
                pendingAlerts: [
                    ClientAlertDTO(
                        id: "alert-1",
                        groupId: "grp-1",
                        alertKind: "quota_low",
                        thresholdKey: "quota:80",
                        severity: "warning",
                        title: "Quota 80% Used",
                        body: "80% of monthly bandwidth has been used."
                    ),
                ],
                notice: "Scheduled maintenance Sunday 03:00 UTC"
            )
            return try encryptedJSONResponse(profile)

        case ("GET", "/api/proxy/client/config"):
            let ifNoneMatch = request.value(forHTTPHeaderField: "If-None-Match")
            let modeParam = URLComponents(url: url, resolvingAgainstBaseURL: false)?
                .queryItems?.first(where: { $0.name == "mode" })?.value ?? "rule"
            if ifNoneMatch == configETag {
                return makeResponse(
                    url: url,
                    statusCode: 304,
                    headers: [
                        "ETag": configETag,
                        "X-Proxy-Routing-Mode": modeParam,
                        "X-Proxy-Platform": "ios",
                    ],
                    body: Data()
                )
            }
            let sampleConfig = Data("""
            {
              "outbounds": [{"type":"direct","tag":"direct"}],
              "route": {
                "rule_set": [
                  {"tag":"geosite-cn","type":"remote","format":"binary","url":"https://primary.example.com/api/proxy/rulesets/geosite-cn.srs"}
                ]
              }
            }
            """.utf8)
            return try encryptedRawResponse(
                sampleConfig,
                statusCode: 200,
                extraHeaders: [
                    "ETag": configETag,
                    "X-Proxy-Routing-Mode": modeParam,
                    "X-Proxy-Platform": "ios",
                ]
            )

        case ("GET", "/api/proxy/client/devices"):
            let list = [
                ClientDeviceDTO(
                    id: "dev-ios-1",
                    groupId: "grp-1",
                    hwidPreview: "abcdef12...9900",
                    deviceName: "iPhone 16 Pro",
                    platform: "ios",
                    osVersion: "18.3",
                    appVersion: "1.14.11"
                ),
                ClientDeviceDTO(
                    id: "dev-mac-2",
                    groupId: "grp-1",
                    hwidPreview: "11223344...5566",
                    deviceName: "MacBook Pro",
                    platform: "macos",
                    osVersion: "15.2",
                    appVersion: "1.0.0"
                ),
            ]
            return try encryptedJSONResponse(list)

        case ("DELETE", _) where path.hasPrefix("/api/proxy/client/devices/"):
            let targetID = String(path.dropFirst("/api/proxy/client/devices/".count))
            revokedDeviceIDs.append(targetID)
            return try encryptedJSONResponse(true)

        case ("POST", "/api/proxy/client/unbind"):
            unbindCalled = true
            return try encryptedJSONResponse(true)

        case ("POST", "/api/proxy/client/report-unreachable"):
            let req = try JSONDecoder().decode(ClientReportUnreachableRequest.self, from: plainRequestBody)
            reportedUnreachable.append(req)
            return try encryptedJSONResponse(ClientReportUnreachableResponse(
                ok: true,
                nodeId: req.nodeId,
                reportedCount: reportedUnreachable.count
            ))

        case ("POST", "/api/proxy/client/heartbeat"):
            return try encryptedJSONResponse(ClientHeartbeatResponse(
                usedBytes: 5_500_000_000,
                totalBytes: 107_374_182_400,
                expiryTime: 1_798_000_000_000,
                pendingAlerts: []
            ))

        case ("GET", "/api/proxy/client/notifications"):
            return try encryptedJSONResponse([
                ClientAlertDTO(id: "alert-1", alertKind: "quota_low", title: "Quota 80% Used"),
            ])

        case ("POST", "/api/proxy/client/notifications/ack"):
            ackedNotifications = true
            return try encryptedRawResponse(Data(#"{"ok":true}"#.utf8))

        default:
            return makeResponse(url: url, statusCode: 404, headers: [:], body: Data(#"{"message":"not found"}"#.utf8))
        }
    }

    private func makeResponse(
        url: URL,
        statusCode: Int,
        headers: [String: String],
        body: Data
    ) -> (Data, HTTPURLResponse) {
        let response = HTTPURLResponse(
            url: url,
            statusCode: statusCode,
            httpVersion: "HTTP/1.1",
            headerFields: headers
        )!
        return (body, response)
    }
}

@Suite("ControlPlaneClient Encrypted Protocol & Failover")
struct ControlPlaneClientTests {
    @Test("All /api/proxy/client/* endpoints execute end-to-end with X25519-AES256GCM & ETag caching")
    func fullEncryptedClientLifecycle() async throws {
        let server = MockEncryptedControlPlaneTransport(mode: .both)
        let client = try ControlPlaneClient(
            primaryBaseURL: "https://primary.example.com",
            transport: server,
            nowMillis: { 1_766_660_000_000 }
        )

        // 1. Bind
        let bindResp = try await client.bind(ClientBindRequest(
            bindCode: "BIND-IOS-99",
            hwid: "hwid-ios-stable-01",
            deviceName: "iPhone 16 Pro",
            platform: "ios",
            osVersion: "18.3",
            appVersion: "1.14.11"
        ))
        #expect(bindResp.accessToken == "jwt-access-1")
        #expect(bindResp.deviceId == "dev-ios-1")
        #expect(await server.decryptedBindPayloads.first?.bindCode == "BIND-IOS-99")

        // 2. Refresh
        let refreshResp = try await client.refresh(refreshToken: bindResp.refreshToken)
        #expect(refreshResp.accessToken == "jwt-access-2")

        // 3. Profile + dynamic fallbackApiEndpoints registration
        let profile = try await client.fetchProfile(accessToken: refreshResp.accessToken)
        #expect(profile.groupName == "Team Alpha")
        #expect(profile.nodesSummary.count == 1)
        #expect(profile.filteredNotices.count == 1)
        #expect(profile.fallbackApiEndpoints == ["https://fallback.example.com"])
        let endpoints = await client.currentEndpoints()
        #expect(endpoints.map(\.absoluteString) == ["https://primary.example.com", "https://fallback.example.com"])

        // 4. Config fetch + If-None-Match 304 caching
        let firstConfig = try await client.fetchConfig(
            accessToken: refreshResp.accessToken,
            mode: .rule,
            platform: "ios"
        )
        let etag: String?
        switch firstConfig {
        case let .updated(receivedETag, mode, platform, configData):
            #expect(receivedETag == "\"cfg-etag-ios-1\"")
            #expect(mode == "rule")
            #expect(platform == "ios")
            #expect(!configData.isEmpty)
            etag = receivedETag
        case .notModified:
            Issue.record("Expected updated config on first fetch")
            return
        }

        let secondConfig = try await client.fetchConfig(
            accessToken: refreshResp.accessToken,
            mode: .rule,
            platform: "ios",
            ifNoneMatch: etag
        )
        #expect(secondConfig == .notModified(etag: "\"cfg-etag-ios-1\""))

        // 5. Devices + revoke
        let devices = try await client.listDevices(accessToken: refreshResp.accessToken)
        #expect(devices.count == 2)
        let revoked = try await client.revokeDevice(accessToken: refreshResp.accessToken, deviceID: "dev-mac-2")
        #expect(revoked)
        #expect(await server.revokedDeviceIDs == ["dev-mac-2"])

        // 6. Report unreachable + heartbeat + notifications
        let reportResp = try await client.reportUnreachable(
            accessToken: refreshResp.accessToken,
            request: ClientReportUnreachableRequest(nodeId: "node-jp-1", inboundId: "inb-1", errorKind: "tls_timeout", latencyMs: 4200)
        )
        #expect(reportResp.ok)
        #expect(reportResp.reportedCount == 1)

        let heartbeatResp = try await client.heartbeat(
            accessToken: refreshResp.accessToken,
            request: ClientHeartbeatRequest(activeNodeId: "node-jp-1", proxyMode: "tun", routingMode: "rule", latencyMs: 48)
        )
        #expect(heartbeatResp.usedBytes == 5_500_000_000)

        let alerts = try await client.listNotifications(accessToken: refreshResp.accessToken)
        #expect(alerts.count == 1)
        #expect(try await client.ackNotifications(accessToken: refreshResp.accessToken))
        #expect(await server.ackedNotifications)

        // 7. Unbind
        #expect(try await client.unbind(accessToken: refreshResp.accessToken))
        #expect(await server.unbindCalled)
    }

    @Test("Fails over transparently to fallbackApiEndpoints when primary returns 503")
    func fallbackEndpointFailover() async throws {
        let server = MockEncryptedControlPlaneTransport(mode: .both)
        let client = try ControlPlaneClient(
            primaryBaseURL: "https://primary.example.com",
            fallbackEndpoints: ["https://fallback.example.com"],
            transport: server,
            nowMillis: { 1_766_660_000_000 }
        )

        await server.setFailPrimaryWithStatus(503)
        let profile = try await client.fetchProfile(accessToken: "jwt-access-1")
        #expect(profile.groupName == "Team Alpha")

        let hosts = await server.requestLog.map(\.host)
        #expect(hosts.contains("primary.example.com"))
        #expect(hosts.contains("fallback.example.com"))
    }

    @Test("Automatically recovers when server rotates encryption key (API_CRYPTO_KEY_EXPIRED)")
    func keyRotationSelfHeal() async throws {
        let server = MockEncryptedControlPlaneTransport(keyID: "key-v1", mode: .both)
        let client = try ControlPlaneClient(
            primaryBaseURL: "https://primary.example.com",
            transport: server,
            nowMillis: { 1_766_660_000_000 }
        )

        _ = try await client.refreshCryptoConfig()
        await server.rotateServerKey(newKeyID: "key-v2")

        // First call uses stale key-v1 -> server returns 409 API_CRYPTO_KEY_EXPIRED -> client refreshes key-v2 & retries.
        let profile = try await client.fetchProfile(accessToken: "jwt-access-1")
        #expect(profile.groupName == "Team Alpha")
    }

    @Test("Automatically corrects clock skew on API_CRYPTO_TIMESTAMP_EXPIRED using x-crypto-server-time")
    func timestampExpiredClockSkewSelfHeal() async throws {
        let server = MockEncryptedControlPlaneTransport(keyID: "key-v1", mode: .both)
        let client = try ControlPlaneClient(
            primaryBaseURL: "https://primary.example.com",
            transport: server,
            nowMillis: { 1_700_000_000_000 }
        )

        _ = try await client.refreshCryptoConfig()
        await server.setFailNextRequest(
            code: APICryptoErrorCode.timestampExpired,
            serverTime: 1_766_660_005_000
        )

        let profile = try await client.fetchProfile(accessToken: "jwt-access-1")
        #expect(profile.groupName == "Team Alpha")
    }
}
