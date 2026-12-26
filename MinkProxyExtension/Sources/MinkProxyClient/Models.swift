import Foundation
import MinkProxyCrypto

/// Traffic routing mode matching `/api/proxy/client/config?mode=rule|global|direct|custom`.
public enum RoutingMode: String, Codable, CaseIterable, Identifiable, Sendable, Equatable, Hashable {
    case rule
    case global
    case direct
    case custom

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .rule: "Rule"
        case .global: "Global"
        case .direct: "Direct"
        case .custom: "Custom"
        }
    }

    public var subtitle: String {
        switch self {
        case .rule: "Bypass LAN & domestic routes; proxy international traffic"
        case .global: "Route all non-private traffic through the active proxy"
        case .direct: "Connect directly without proxy forwarding"
        case .custom: "Apply custom control-plane routing profile rules"
        }
    }

    public var systemImage: String {
        switch self {
        case .rule: "arrow.triangle.branch"
        case .global: "globe"
        case .direct: "arrow.right.circle"
        case .custom: "slider.horizontal.3"
        }
    }
}

/// Request body for `POST /api/proxy/client/bind` (`apps/backend/api/proxy/v1/m2_clients_subs.go`).
public struct ClientBindRequest: Codable, Sendable, Equatable {
    public let bindCode: String
    public let hwid: String
    public let deviceName: String
    public let platform: String
    public let osVersion: String
    public let appVersion: String

    public init(
        bindCode: String,
        hwid: String,
        deviceName: String,
        platform: String = "ios",
        osVersion: String,
        appVersion: String
    ) {
        self.bindCode = bindCode
        self.hwid = hwid
        self.deviceName = deviceName
        self.platform = platform
        self.osVersion = osVersion
        self.appVersion = appVersion
    }
}

/// Response body from `POST /api/proxy/client/bind`.
public struct ClientBindResponse: Codable, Sendable, Equatable {
    public let accessToken: String
    public let refreshToken: String
    public let deviceId: String
    public let groupId: String
    public let expiresAt: String

    public init(
        accessToken: String,
        refreshToken: String,
        deviceId: String,
        groupId: String,
        expiresAt: String
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.deviceId = deviceId
        self.groupId = groupId
        self.expiresAt = expiresAt
    }
}

/// Request body for `POST /api/proxy/client/refresh`.
public struct ClientRefreshRequest: Codable, Sendable, Equatable {
    public let refreshToken: String

    public init(refreshToken: String) {
        self.refreshToken = refreshToken
    }
}

/// Response body from `POST /api/proxy/client/refresh`.
public struct ClientRefreshResponse: Codable, Sendable, Equatable {
    public let accessToken: String
    public let refreshToken: String
    public let deviceId: String
    public let groupId: String
    public let expiresAt: String

    public init(
        accessToken: String,
        refreshToken: String,
        deviceId: String,
        groupId: String,
        expiresAt: String
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.deviceId = deviceId
        self.groupId = groupId
        self.expiresAt = expiresAt
    }
}

/// One sing-box compatible delivery node exposed in `GET /api/proxy/client/profile`.
public struct ClientNodeSummary: Codable, Identifiable, Sendable, Equatable {
    public let nodeId: String
    public let nodeCode: String
    public let nodeName: String
    public let region: String
    public let inboundId: String
    public let tag: String
    public let remark: String
    public let `protocol`: String
    public let singboxCompat: String
    public let status: String

    public var id: String { "\(nodeId):\(inboundId)" }

    public init(
        nodeId: String,
        nodeCode: String = "",
        nodeName: String,
        region: String = "",
        inboundId: String = "",
        tag: String = "",
        remark: String = "",
        protocol: String = "",
        singboxCompat: String = "compatible",
        status: String = "online"
    ) {
        self.nodeId = nodeId
        self.nodeCode = nodeCode
        self.nodeName = nodeName
        self.region = region
        self.inboundId = inboundId
        self.tag = tag
        self.remark = remark
        self.protocol = `protocol`
        self.singboxCompat = singboxCompat
        self.status = status
    }

    private enum CodingKeys: String, CodingKey {
        case nodeId, nodeCode, nodeName, region, inboundId, tag, remark
        case `protocol`
        case singboxCompat, status
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        nodeId = try container.decode(String.self, forKey: .nodeId)
        nodeCode = try container.decodeIfPresent(String.self, forKey: .nodeCode) ?? ""
        nodeName = try container.decodeIfPresent(String.self, forKey: .nodeName) ?? nodeCode
        region = try container.decodeIfPresent(String.self, forKey: .region) ?? ""
        inboundId = try container.decodeIfPresent(String.self, forKey: .inboundId) ?? ""
        tag = try container.decodeIfPresent(String.self, forKey: .tag) ?? ""
        remark = try container.decodeIfPresent(String.self, forKey: .remark) ?? ""
        `protocol` = try container.decodeIfPresent(String.self, forKey: .protocol) ?? ""
        singboxCompat = try container.decodeIfPresent(String.self, forKey: .singboxCompat) ?? "compatible"
        status = try container.decodeIfPresent(String.self, forKey: .status) ?? "online"
    }
}

/// Explains why an Xray-only inbound was omitted from sing-box output.
public struct ClientFilteredNotice: Codable, Identifiable, Sendable, Equatable {
    public let nodeName: String
    public let inboundTag: String
    public let `protocol`: String
    public let reason: String

    public var id: String { "\(nodeName):\(inboundTag):\(`protocol`)" }

    public init(nodeName: String, inboundTag: String, protocol: String, reason: String) {
        self.nodeName = nodeName
        self.inboundTag = inboundTag
        self.protocol = `protocol`
        self.reason = reason
    }
}

/// Control-plane routing profile descriptor returned in `GET /api/proxy/client/profile`.
public struct RoutingProfileDTO: Codable, Identifiable, Sendable, Equatable {
    public let id: String
    public let code: String
    public let name: String
    public let mode: String
    public let isDefault: Bool
    public let ruleSetKeys: [String]
    public let remark: String

    public init(
        id: String,
        code: String,
        name: String,
        mode: String,
        isDefault: Bool = false,
        ruleSetKeys: [String] = [],
        remark: String = ""
    ) {
        self.id = id
        self.code = code
        self.name = name
        self.mode = mode
        self.isDefault = isDefault
        self.ruleSetKeys = ruleSetKeys
        self.remark = remark
    }

    private enum CodingKeys: String, CodingKey {
        case id, code, name, mode, isDefault, ruleSetKeys, remark
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        code = try container.decodeIfPresent(String.self, forKey: .code) ?? ""
        name = try container.decodeIfPresent(String.self, forKey: .name) ?? ""
        mode = try container.decodeIfPresent(String.self, forKey: .mode) ?? RoutingMode.rule.rawValue
        isDefault = try container.decodeIfPresent(Bool.self, forKey: .isDefault) ?? false
        ruleSetKeys = try container.decodeIfPresent([String].self, forKey: .ruleSetKeys) ?? []
        remark = try container.decodeIfPresent(String.self, forKey: .remark) ?? ""
    }
}

/// Quota, expiry, or security notification alert returned by control plane.
public struct ClientAlertDTO: Codable, Identifiable, Sendable, Equatable {
    public let id: String
    public let groupId: String?
    public let clientId: String?
    public let alertKind: String
    public let thresholdKey: String
    public let cycleKey: String
    public let severity: String
    public let title: String
    public let body: String
    public let createdAt: String

    public init(
        id: String,
        groupId: String? = nil,
        clientId: String? = nil,
        alertKind: String,
        thresholdKey: String = "",
        cycleKey: String = "",
        severity: String = "warning",
        title: String,
        body: String = "",
        createdAt: String = ""
    ) {
        self.id = id
        self.groupId = groupId
        self.clientId = clientId
        self.alertKind = alertKind
        self.thresholdKey = thresholdKey
        self.cycleKey = cycleKey
        self.severity = severity
        self.title = title
        self.body = body
        self.createdAt = createdAt
    }

    private enum CodingKeys: String, CodingKey {
        case id, groupId, clientId, alertKind, thresholdKey, cycleKey, severity, title, body, createdAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        groupId = try container.decodeIfPresent(String.self, forKey: .groupId)
        clientId = try container.decodeIfPresent(String.self, forKey: .clientId)
        alertKind = try container.decode(String.self, forKey: .alertKind)
        thresholdKey = try container.decodeIfPresent(String.self, forKey: .thresholdKey) ?? ""
        cycleKey = try container.decodeIfPresent(String.self, forKey: .cycleKey) ?? ""
        severity = try container.decodeIfPresent(String.self, forKey: .severity) ?? "warning"
        title = try container.decode(String.self, forKey: .title)
        body = try container.decodeIfPresent(String.self, forKey: .body) ?? ""
        createdAt = try container.decodeIfPresent(String.self, forKey: .createdAt) ?? ""
    }
}

/// Response body from `GET /api/proxy/client/profile`.
public struct ClientProfileResponse: Codable, Sendable, Equatable {
    public let groupId: String
    public let groupName: String
    public let quotaMode: String
    public let usedBytes: Int64
    public let upBytes: Int64
    public let downBytes: Int64
    public let totalBytes: Int64
    public let expiryTime: Int64
    public let activeDeviceCount: Int
    public let hwidLimit: Int
    public let speedLimitBps: Int64
    public let nodesSummary: [ClientNodeSummary]
    public let filteredNotices: [ClientFilteredNotice]
    public let routingProfiles: [RoutingProfileDTO]
    public let fallbackApiEndpoints: [String]
    public let pendingAlerts: [ClientAlertDTO]
    public let notice: String

    public init(
        groupId: String,
        groupName: String,
        quotaMode: String = "shared_pool",
        usedBytes: Int64 = 0,
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        totalBytes: Int64 = 0,
        expiryTime: Int64 = 0,
        activeDeviceCount: Int = 0,
        hwidLimit: Int = 0,
        speedLimitBps: Int64 = 0,
        nodesSummary: [ClientNodeSummary] = [],
        filteredNotices: [ClientFilteredNotice] = [],
        routingProfiles: [RoutingProfileDTO] = [],
        fallbackApiEndpoints: [String] = [],
        pendingAlerts: [ClientAlertDTO] = [],
        notice: String = ""
    ) {
        self.groupId = groupId
        self.groupName = groupName
        self.quotaMode = quotaMode
        self.usedBytes = usedBytes
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.totalBytes = totalBytes
        self.expiryTime = expiryTime
        self.activeDeviceCount = activeDeviceCount
        self.hwidLimit = hwidLimit
        self.speedLimitBps = speedLimitBps
        self.nodesSummary = nodesSummary
        self.filteredNotices = filteredNotices
        self.routingProfiles = routingProfiles
        self.fallbackApiEndpoints = fallbackApiEndpoints
        self.pendingAlerts = pendingAlerts
        self.notice = notice
    }

    private enum CodingKeys: String, CodingKey {
        case groupId, groupName, quotaMode, usedBytes, upBytes, downBytes, totalBytes
        case expiryTime, activeDeviceCount, hwidLimit, speedLimitBps, nodesSummary
        case filteredNotices, routingProfiles, fallbackApiEndpoints, pendingAlerts, notice
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        groupId = try container.decodeIfPresent(String.self, forKey: .groupId) ?? ""
        groupName = try container.decode(String.self, forKey: .groupName)
        quotaMode = try container.decodeIfPresent(String.self, forKey: .quotaMode) ?? "shared_pool"
        usedBytes = try container.decodeIfPresent(Int64.self, forKey: .usedBytes) ?? 0
        upBytes = try container.decodeIfPresent(Int64.self, forKey: .upBytes) ?? 0
        downBytes = try container.decodeIfPresent(Int64.self, forKey: .downBytes) ?? 0
        totalBytes = try container.decodeIfPresent(Int64.self, forKey: .totalBytes) ?? 0
        expiryTime = try container.decodeIfPresent(Int64.self, forKey: .expiryTime) ?? 0
        activeDeviceCount = try container.decodeIfPresent(Int.self, forKey: .activeDeviceCount) ?? 0
        hwidLimit = try container.decodeIfPresent(Int.self, forKey: .hwidLimit) ?? 0
        speedLimitBps = try container.decodeIfPresent(Int64.self, forKey: .speedLimitBps) ?? 0
        nodesSummary = try container.decodeIfPresent([ClientNodeSummary].self, forKey: .nodesSummary) ?? []
        filteredNotices = try container.decodeIfPresent([ClientFilteredNotice].self, forKey: .filteredNotices) ?? []
        routingProfiles = try container.decodeIfPresent([RoutingProfileDTO].self, forKey: .routingProfiles) ?? []
        fallbackApiEndpoints = try container.decodeIfPresent([String].self, forKey: .fallbackApiEndpoints) ?? []
        pendingAlerts = try container.decodeIfPresent([ClientAlertDTO].self, forKey: .pendingAlerts) ?? []
        notice = try container.decodeIfPresent(String.self, forKey: .notice) ?? ""
    }
}

/// Result of `GET /api/proxy/client/config?mode=...&platform=ios` honoring `If-None-Match` ETag caching.
public enum ClientConfigFetchResult: Sendable, Equatable {
    case notModified(etag: String?)
    case updated(etag: String?, mode: String, platform: String, configData: Data)
}

/// Optional live client telemetry attached to a bound device.
public struct DeviceLiveStateDTO: Codable, Sendable, Equatable {
    public let activeNodeId: String?
    public let activeInboundId: String?
    public let proxyMode: String?
    public let routingMode: String?
    public let latencyMs: Int?
    public let updatedAt: String?

    public init(
        activeNodeId: String? = nil,
        activeInboundId: String? = nil,
        proxyMode: String? = nil,
        routingMode: String? = nil,
        latencyMs: Int? = nil,
        updatedAt: String? = nil
    ) {
        self.activeNodeId = activeNodeId
        self.activeInboundId = activeInboundId
        self.proxyMode = proxyMode
        self.routingMode = routingMode
        self.latencyMs = latencyMs
        self.updatedAt = updatedAt
    }
}

/// Bound HWID device record returned by `GET /api/proxy/client/devices`.
public struct ClientDeviceDTO: Codable, Identifiable, Sendable, Equatable {
    public let id: String
    public let groupId: String?
    public let clientId: String?
    public let hwidPreview: String
    public let deviceName: String
    public let platform: String
    public let osVersion: String
    public let appVersion: String
    public let clientKind: String
    public let tokenVersion: Int
    public let lastIp: String
    public let lastSeenAt: String
    public let lastAckedAlertAt: String?
    public let revokedAt: String?
    public let isRevoked: Bool
    public let liveState: DeviceLiveStateDTO?
    public let createdAt: String
    public let updatedAt: String

    public init(
        id: String,
        groupId: String? = nil,
        clientId: String? = nil,
        hwidPreview: String = "",
        deviceName: String = "",
        platform: String = "ios",
        osVersion: String = "",
        appVersion: String = "",
        clientKind: String = "custom",
        tokenVersion: Int = 1,
        lastIp: String = "",
        lastSeenAt: String = "",
        lastAckedAlertAt: String? = nil,
        revokedAt: String? = nil,
        isRevoked: Bool = false,
        liveState: DeviceLiveStateDTO? = nil,
        createdAt: String = "",
        updatedAt: String = ""
    ) {
        self.id = id
        self.groupId = groupId
        self.clientId = clientId
        self.hwidPreview = hwidPreview
        self.deviceName = deviceName
        self.platform = platform
        self.osVersion = osVersion
        self.appVersion = appVersion
        self.clientKind = clientKind
        self.tokenVersion = tokenVersion
        self.lastIp = lastIp
        self.lastSeenAt = lastSeenAt
        self.lastAckedAlertAt = lastAckedAlertAt
        self.revokedAt = revokedAt
        self.isRevoked = isRevoked
        self.liveState = liveState
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    private enum CodingKeys: String, CodingKey {
        case id, groupId, clientId, hwidPreview, deviceName, platform, osVersion, appVersion
        case clientKind, tokenVersion, lastIp, lastSeenAt, lastAckedAlertAt, revokedAt
        case isRevoked, liveState, createdAt, updatedAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        groupId = try container.decodeIfPresent(String.self, forKey: .groupId)
        clientId = try container.decodeIfPresent(String.self, forKey: .clientId)
        hwidPreview = try container.decodeIfPresent(String.self, forKey: .hwidPreview) ?? ""
        deviceName = try container.decodeIfPresent(String.self, forKey: .deviceName) ?? ""
        platform = try container.decodeIfPresent(String.self, forKey: .platform) ?? ""
        osVersion = try container.decodeIfPresent(String.self, forKey: .osVersion) ?? ""
        appVersion = try container.decodeIfPresent(String.self, forKey: .appVersion) ?? ""
        clientKind = try container.decodeIfPresent(String.self, forKey: .clientKind) ?? "custom"
        tokenVersion = try container.decodeIfPresent(Int.self, forKey: .tokenVersion) ?? 1
        lastIp = try container.decodeIfPresent(String.self, forKey: .lastIp) ?? ""
        lastSeenAt = try container.decodeIfPresent(String.self, forKey: .lastSeenAt) ?? ""
        lastAckedAlertAt = try container.decodeIfPresent(String.self, forKey: .lastAckedAlertAt)
        revokedAt = try container.decodeIfPresent(String.self, forKey: .revokedAt)
        isRevoked = try container.decodeIfPresent(Bool.self, forKey: .isRevoked) ?? false
        liveState = try container.decodeIfPresent(DeviceLiveStateDTO.self, forKey: .liveState)
        createdAt = try container.decodeIfPresent(String.self, forKey: .createdAt) ?? ""
        updatedAt = try container.decodeIfPresent(String.self, forKey: .updatedAt) ?? ""
    }
}

/// Request body for `POST /api/proxy/client/heartbeat`.
public struct ClientHeartbeatRequest: Codable, Sendable, Equatable {
    public let activeNodeId: String?
    public let activeInboundId: String?
    public let proxyMode: String?
    public let routingMode: String?
    public let latencyMs: Int?

    public init(
        activeNodeId: String? = nil,
        activeInboundId: String? = nil,
        proxyMode: String? = "tun",
        routingMode: String? = nil,
        latencyMs: Int? = nil
    ) {
        self.activeNodeId = activeNodeId
        self.activeInboundId = activeInboundId
        self.proxyMode = proxyMode
        self.routingMode = routingMode
        self.latencyMs = latencyMs
    }
}

/// Response body from `POST /api/proxy/client/heartbeat`.
public struct ClientHeartbeatResponse: Codable, Sendable, Equatable {
    public let usedBytes: Int64
    public let totalBytes: Int64
    public let expiryTime: Int64
    public let pendingAlerts: [ClientAlertDTO]

    public init(
        usedBytes: Int64 = 0,
        totalBytes: Int64 = 0,
        expiryTime: Int64 = 0,
        pendingAlerts: [ClientAlertDTO] = []
    ) {
        self.usedBytes = usedBytes
        self.totalBytes = totalBytes
        self.expiryTime = expiryTime
        self.pendingAlerts = pendingAlerts
    }

    private enum CodingKeys: String, CodingKey {
        case usedBytes, totalBytes, expiryTime, pendingAlerts
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        usedBytes = try container.decodeIfPresent(Int64.self, forKey: .usedBytes) ?? 0
        totalBytes = try container.decodeIfPresent(Int64.self, forKey: .totalBytes) ?? 0
        expiryTime = try container.decodeIfPresent(Int64.self, forKey: .expiryTime) ?? 0
        pendingAlerts = try container.decodeIfPresent([ClientAlertDTO].self, forKey: .pendingAlerts) ?? []
    }
}

/// Request body for `POST /api/proxy/client/report-unreachable`.
public struct ClientReportUnreachableRequest: Codable, Sendable, Equatable {
    public let nodeId: String
    public let inboundId: String?
    public let errorKind: String
    public let latencyMs: Int?

    public init(
        nodeId: String,
        inboundId: String? = nil,
        errorKind: String,
        latencyMs: Int? = nil
    ) {
        self.nodeId = nodeId
        self.inboundId = inboundId
        self.errorKind = errorKind
        self.latencyMs = latencyMs
    }
}

/// Response body from `POST /api/proxy/client/report-unreachable`.
public struct ClientReportUnreachableResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let nodeId: String
    public let reportedCount: Int

    public init(ok: Bool, nodeId: String, reportedCount: Int) {
        self.ok = ok
        self.nodeId = nodeId
        self.reportedCount = reportedCount
    }
}

/// Persisted session credentials saved in the shared App Group Keychain.
public struct ManagedSessionCredentials: Codable, Sendable, Equatable {
    public var serverURL: String
    public var fallbackEndpoints: [String]
    public var accessToken: String
    public var refreshToken: String
    public var deviceID: String
    public var groupID: String
    public var expiresAt: String
    public var configETag: String?
    public var selectedRoutingMode: RoutingMode

    public init(
        serverURL: String,
        fallbackEndpoints: [String] = [],
        accessToken: String,
        refreshToken: String,
        deviceID: String,
        groupID: String,
        expiresAt: String,
        configETag: String? = nil,
        selectedRoutingMode: RoutingMode = .rule
    ) {
        self.serverURL = serverURL
        self.fallbackEndpoints = fallbackEndpoints
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.deviceID = deviceID
        self.groupID = groupID
        self.expiresAt = expiresAt
        self.configETag = configETag
        self.selectedRoutingMode = selectedRoutingMode
    }
}

/// Specification for a single `.srs` rule-set mirrored by the Control Plane.
public struct RuleSetSpec: Codable, Sendable, Equatable {
    public let tag: String
    public let url: URL
    public let expectedSHA256: String?

    public init(tag: String, url: URL, expectedSHA256: String? = nil) {
        self.tag = tag
        self.url = url
        self.expectedSHA256 = expectedSHA256
    }
}

/// Cached `.srs` binary metadata persisted in `index.json` inside the App Group container.
public struct RuleSetCacheEntry: Codable, Sendable, Equatable {
    public let tag: String
    public let url: String
    public let fileName: String
    public let sha256: String
    public let etag: String?
    public let sizeBytes: Int64
    public let updatedAt: Date

    public init(
        tag: String,
        url: String,
        fileName: String,
        sha256: String,
        etag: String?,
        sizeBytes: Int64,
        updatedAt: Date
    ) {
        self.tag = tag
        self.url = url
        self.fileName = fileName
        self.sha256 = sha256
        self.etag = etag
        self.sizeBytes = sizeBytes
        self.updatedAt = updatedAt
    }
}

/// Result of syncing one `.srs` binary rule-set.
public enum RuleSetSyncOutcome: Sendable, Equatable {
    case upToDate(path: URL, entry: RuleSetCacheEntry)
    case downloaded(path: URL, entry: RuleSetCacheEntry)
}

/// Aggregate summary of pre-fetching `.srs` rule-sets into the shared App Group container.
public struct RuleSetSyncSummary: Sendable, Equatable {
    public let downloadedCount: Int
    public let upToDateCount: Int
    public let failedTags: [String: String]
    public let totalBytes: Int64
    public let syncedAt: Date

    public var totalReadyCount: Int { downloadedCount + upToDateCount }

    public init(
        downloadedCount: Int = 0,
        upToDateCount: Int = 0,
        failedTags: [String: String] = [:],
        totalBytes: Int64 = 0,
        syncedAt: Date = Date()
    ) {
        self.downloadedCount = downloadedCount
        self.upToDateCount = upToDateCount
        self.failedTags = failedTags
        self.totalBytes = totalBytes
        self.syncedAt = syncedAt
    }
}

/// Errors produced by `ControlPlaneClient`, `RuleSetPrefetcher`, and `CredentialStore`.
public enum ControlPlaneClientError: Error, LocalizedError, Sendable, Equatable {
    case invalidBaseURL(String)
    case noEndpointsConfigured
    case transportError(String)
    case apiError(statusCode: Int, code: String?, message: String)
    case cryptoError(APICryptoError)
    case decodingError(String)
    case checksumMismatch(tag: String, expected: String, actual: String)
    case keychainError(Int32)
    case storageError(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidBaseURL(raw):
            "Invalid server URL: \(raw)"
        case .noEndpointsConfigured:
            "No control-plane endpoints configured"
        case let .transportError(detail):
            "Network error: \(detail)"
        case let .apiError(statusCode, code, message):
            if let code, !code.isEmpty {
                "Server error (\(statusCode) \(code)): \(message)"
            } else {
                "Server error (\(statusCode)): \(message)"
            }
        case let .cryptoError(err):
            err.localizedDescription
        case let .decodingError(detail):
            "Failed to decode response: \(detail)"
        case let .checksumMismatch(tag, expected, actual):
            "Rule-set \(tag) SHA-256 mismatch: expected \(expected), got \(actual)"
        case let .keychainError(status):
            "Keychain operation failed with OSStatus \(status)"
        case let .storageError(detail):
            "Storage error: \(detail)"
        }
    }
}
