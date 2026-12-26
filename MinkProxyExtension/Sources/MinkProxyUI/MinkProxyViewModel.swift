import Foundation
import MinkProxyClient
import MinkProxyCrypto

/// Operating mode for the hybrid iOS client.
public enum MinkProxyOperatingMode: String, Codable, Sendable, Equatable {
    /// No control-plane account bound yet; onboarding screen shown.
    case unbound
    /// Bound to a minkAdmin control plane; Custom Dashboard active (upstream SFI Profiles remain accessible).
    case managed
    /// User chose Standalone / Third-Party Mode; upstream SFI Profile & QR import runs directly.
    case standalone
}

/// Connection lifecycle state surfaced on the Custom Dashboard.
public enum MinkProxyConnectionState: String, Sendable, Equatable {
    case disconnected
    case connecting
    case connected
    case disconnecting

    public var displayTitle: String {
        switch self {
        case .disconnected: "Disconnected"
        case .connecting: "Connecting..."
        case .connected: "Connected"
        case .disconnecting: "Disconnecting..."
        }
    }

    public var systemImage: String {
        switch self {
        case .disconnected: "shield.slash"
        case .connecting: "arrow.triangle.2.circlepath"
        case .connected: "checkmark.shield.fill"
        case .disconnecting: "shield.lefthalf.filled"
        }
    }
}

/// Bridge protocol connecting `MinkProxyUI` to the upstream `SFI` `ExtensionProfile` / `ProfileManager`
/// without creating a compile-time dependency on `Libbox`.
public protocol MinkProxyTunnelBridge: Sendable {
    func applyPreparedConfig(_ configData: Data, profileName: String) async throws
    func startTunnel() async throws
    func stopTunnel() async throws
    func selectOutbound(tag: String) async throws
}

/// Formatting helpers for quota bytes, expiry timestamps, and device metadata.
public enum MinkProxyFormatting {
    public static func formatBytes(_ bytes: Int64) -> String {
        let clamped = max(Int64(0), bytes)
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useKB, .useMB, .useGB, .useTB]
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: clamped)
    }

    public static func formatExpiry(expiryTimeMillis: Int64, now: Date = Date()) -> String {
        if expiryTimeMillis == 0 {
            return "Never expires"
        }
        if expiryTimeMillis < 0 {
            let days = max(1, Int(abs(expiryTimeMillis) / (24 * 60 * 60 * 1000)))
            return "\(days)d (starts on first connect)"
        }
        let expiryDate = Date(timeIntervalSince1970: TimeInterval(expiryTimeMillis) / 1000.0)
        if expiryDate <= now {
            return "Expired"
        }
        let remainingSeconds = expiryDate.timeIntervalSince(now)
        let remainingDays = Int(ceil(remainingSeconds / 86_400))
        if remainingDays <= 30 {
            return "\(remainingDays)d remaining"
        }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .none
        return formatter.string(from: expiryDate)
    }
}

/// Main-actor view model orchestrating onboarding, encrypted Control-Plane sync,
/// `.srs` App Group pre-fetching, 4-mode routing, node selection, and device management.
@MainActor
public final class MinkProxyViewModel: ObservableObject {
    @Published public var operatingMode: MinkProxyOperatingMode = .unbound
    @Published public var serverURLInput: String = ""
    @Published public var bindCodeInput: String = ""

    @Published public private(set) var credentials: ManagedSessionCredentials?
    @Published public private(set) var profile: ClientProfileResponse?
    @Published public private(set) var devices: [ClientDeviceDTO] = []
    @Published public var selectedRoutingMode: RoutingMode = .rule
    @Published public var selectedNodeID: String?
    @Published public private(set) var connectionState: MinkProxyConnectionState = .disconnected
    @Published public private(set) var ruleSetSyncSummary: RuleSetSyncSummary?
    @Published public private(set) var lastPreparedConfigData: Data?

    @Published public private(set) var isBusy: Bool = false
    @Published public private(set) var isSyncingRuleSets: Bool = false
    @Published public var statusMessage: String?
    @Published public var errorMessage: String?

    private let credentialStore: any CredentialStore
    private let transport: any HTTPTransport
    private let ruleSetPrefetcher: RuleSetPrefetcher
    private let tunnelBridge: (any MinkProxyTunnelBridge)?
    private let notificationCoordinator: AlertNotificationCoordinator?
    private let deviceNameProvider: @Sendable () -> String
    private let osVersionProvider: @Sendable () -> String
    private let appVersionProvider: @Sendable () -> String

    private var controlPlaneClient: ControlPlaneClient?

    public init(
        credentialStore: any CredentialStore,
        transport: any HTTPTransport = URLSessionHTTPTransport(),
        ruleSetPrefetcher: RuleSetPrefetcher,
        tunnelBridge: (any MinkProxyTunnelBridge)? = nil,
        notificationCoordinator: AlertNotificationCoordinator? = nil,
        defaultServerURL: String = "",
        deviceNameProvider: @escaping @Sendable () -> String = { "iPhone" },
        osVersionProvider: @escaping @Sendable () -> String = { ProcessInfo.processInfo.operatingSystemVersionString },
        appVersionProvider: @escaping @Sendable () -> String = {
            Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
        }
    ) {
        self.credentialStore = credentialStore
        self.transport = transport
        self.ruleSetPrefetcher = ruleSetPrefetcher
        self.tunnelBridge = tunnelBridge
        self.notificationCoordinator = notificationCoordinator
        self.serverURLInput = defaultServerURL
        self.deviceNameProvider = deviceNameProvider
        self.osVersionProvider = osVersionProvider
        self.appVersionProvider = appVersionProvider
    }

    /// Restores saved session or standalone preference from the shared store on launch.
    public func restoreState() async {
        errorMessage = nil
        do {
            if let saved = try await credentialStore.loadSessionCredentials() {
                credentials = saved
                serverURLInput = saved.serverURL
                selectedRoutingMode = saved.selectedRoutingMode
                operatingMode = .managed
                controlPlaneClient = try ControlPlaneClient(
                    primaryBaseURL: saved.serverURL,
                    fallbackEndpoints: saved.fallbackEndpoints,
                    transport: transport
                )
                return
            }

            if let modeData = try await credentialStore.loadData(forKey: MinkProxyStorageKey.operatingMode),
               let rawMode = String(data: modeData, encoding: .utf8),
               let restoredMode = MinkProxyOperatingMode(rawValue: rawMode),
               restoredMode == .standalone
            {
                operatingMode = .standalone
            } else {
                operatingMode = .unbound
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Binds this device to the control plane using `serverURLInput` + `bindCodeInput`,
    /// saves credentials to Keychain, and immediately syncs profile + config + `.srs` rule-sets.
    public func bindAccount() async {
        let trimmedURL = serverURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedCode = bindCodeInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedURL.isEmpty else {
            errorMessage = "Enter a valid control-plane server URL."
            return
        }
        guard !trimmedCode.isEmpty else {
            errorMessage = "Enter your device bind code."
            return
        }

        isBusy = true
        errorMessage = nil
        statusMessage = nil
        defer { isBusy = false }

        do {
            let client = try ControlPlaneClient(primaryBaseURL: trimmedURL, transport: transport)
            let hwid = try await HWIDProvider(store: credentialStore).stableHWID()
            let request = ClientBindRequest(
                bindCode: trimmedCode,
                hwid: hwid,
                deviceName: deviceNameProvider(),
                platform: "ios",
                osVersion: osVersionProvider(),
                appVersion: appVersionProvider()
            )
            let response = try await client.bind(request)

            let session = ManagedSessionCredentials(
                serverURL: trimmedURL,
                fallbackEndpoints: [],
                accessToken: response.accessToken,
                refreshToken: response.refreshToken,
                deviceID: response.deviceId,
                groupID: response.groupId,
                expiresAt: response.expiresAt,
                configETag: nil,
                selectedRoutingMode: selectedRoutingMode
            )
            try await credentialStore.saveSessionCredentials(session)
            try? await credentialStore.saveData(
                Data(MinkProxyOperatingMode.managed.rawValue.utf8),
                forKey: MinkProxyStorageKey.operatingMode
            )

            controlPlaneClient = client
            credentials = session
            bindCodeInput = ""
            operatingMode = .managed
            statusMessage = "Device bound successfully."

            await refreshDashboard(forceConfigRefresh: true)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Switches to Standalone / Third-Party Mode so the user can import any upstream SFI profile or QR code.
    public func enterStandaloneMode() async {
        errorMessage = nil
        operatingMode = .standalone
        try? await credentialStore.saveData(
            Data(MinkProxyOperatingMode.standalone.rawValue.utf8),
            forKey: MinkProxyStorageKey.operatingMode
        )
    }

    /// Returns to Control-Plane onboarding from Standalone mode without erasing upstream profiles.
    public func showControlPlaneBinding() {
        errorMessage = nil
        operatingMode = credentials == nil ? .unbound : .managed
    }

    /// Refreshes profile metadata, compiles/updates `sing-box` config (with `If-None-Match` ETag),
    /// pre-fetches `.srs` rule-sets into App Group storage, and delivers any unseen quota/expiry alerts.
    public func refreshDashboard(forceConfigRefresh: Bool = false) async {
        guard let client = try? ensureClient(), let current = credentials else {
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let fetchedProfile = try await withTokenRefresh(client: client) { token in
                try await client.fetchProfile(accessToken: token)
            }
            profile = fetchedProfile

            if var updatedCreds = credentials, !fetchedProfile.fallbackApiEndpoints.isEmpty {
                updatedCreds.fallbackEndpoints = fetchedProfile.fallbackApiEndpoints
                credentials = updatedCreds
                try await credentialStore.saveSessionCredentials(updatedCreds)
            }

            if !fetchedProfile.pendingAlerts.isEmpty, let coordinator = notificationCoordinator {
                let delivered = await coordinator.deliverNewAlerts(fetchedProfile.pendingAlerts)
                if !delivered.isEmpty, let token = credentials?.accessToken {
                    _ = try? await client.ackNotifications(accessToken: token)
                }
            }

            let ifNoneMatch = forceConfigRefresh ? nil : current.configETag
            let configResult = try await withTokenRefresh(client: client) { token in
                try await client.fetchConfig(
                    accessToken: token,
                    mode: self.selectedRoutingMode,
                    platform: "ios",
                    ifNoneMatch: ifNoneMatch
                )
            }

            switch configResult {
            case let .notModified(etag):
                if var updatedCreds = credentials, let etag {
                    updatedCreds.configETag = etag
                    credentials = updatedCreds
                    try await credentialStore.saveSessionCredentials(updatedCreds)
                }
                await syncRuleSetsFromCurrentContext()

            case let .updated(etag, _, _, rawConfigData):
                if var updatedCreds = credentials {
                    updatedCreds.configETag = etag
                    updatedCreds.selectedRoutingMode = selectedRoutingMode
                    credentials = updatedCreds
                    try await credentialStore.saveSessionCredentials(updatedCreds)
                }

                let specs = RuleSetPrefetcher.extractRemoteRuleSets(from: rawConfigData)
                if !specs.isEmpty {
                    isSyncingRuleSets = true
                    ruleSetSyncSummary = await ruleSetPrefetcher.prefetchAll(specs)
                    isSyncingRuleSets = false
                }
                let cachedPaths = await ruleSetPrefetcher.cachedPathMap()
                let preparedData = try PacketTunnelMemoryHelper.prepareTunnelConfigData(
                    rawConfigData,
                    localRuleSetPaths: cachedPaths
                )
                lastPreparedConfigData = preparedData

                if let bridge = tunnelBridge {
                    try await bridge.applyPreparedConfig(
                        preparedData,
                        profileName: fetchedProfile.groupName
                    )
                }
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Switches between the 4 supported routing modes (`rule`, `global`, `direct`, `custom`)
    /// and re-fetches compiled `sing-box` config from the control plane.
    public func switchRoutingMode(_ mode: RoutingMode) async {
        guard mode != selectedRoutingMode else { return }
        selectedRoutingMode = mode
        if var updatedCreds = credentials {
            updatedCreds.selectedRoutingMode = mode
            updatedCreds.configETag = nil
            credentials = updatedCreds
            try? await credentialStore.saveSessionCredentials(updatedCreds)
        }
        await refreshDashboard(forceConfigRefresh: true)
    }

    /// Selects a specific node (or `nil` for Auto-Select / `urltest`) and notifies the active tunnel bridge.
    public func selectNode(_ node: ClientNodeSummary?) async {
        selectedNodeID = node?.id
        guard let bridge = tunnelBridge else { return }
        do {
            let targetTag = node?.tag.isEmpty == false ? (node?.tag ?? "auto") : "auto"
            try await bridge.selectOutbound(tag: targetTag)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Toggles the iOS VPN tunnel, ensuring `.srs` rule-sets are pre-fetched into the App Group first.
    public func toggleConnection() async {
        errorMessage = nil
        switch connectionState {
        case .connected, .connecting:
            connectionState = .disconnecting
            do {
                try await tunnelBridge?.stopTunnel()
                connectionState = .disconnected
            } catch {
                connectionState = .connected
                errorMessage = error.localizedDescription
            }

        case .disconnected, .disconnecting:
            connectionState = .connecting
            await syncRuleSetsFromCurrentContext()
            do {
                if let configData = lastPreparedConfigData, let bridge = tunnelBridge {
                    try await bridge.applyPreparedConfig(
                        configData,
                        profileName: profile?.groupName ?? "MinkProxy"
                    )
                }
                try await tunnelBridge?.startTunnel()
                connectionState = .connected
            } catch {
                connectionState = .disconnected
                errorMessage = error.localizedDescription
            }
        }
    }

    /// Manually pre-fetches `.srs` rule-sets from the Control Plane mirror into the App Group container.
    public func syncRuleSetsFromCurrentContext() async {
        isSyncingRuleSets = true
        defer { isSyncingRuleSets = false }

        var specs: [RuleSetSpec] = []
        if let rawConfig = lastPreparedConfigData {
            specs = RuleSetPrefetcher.extractRemoteRuleSets(from: rawConfig)
        }
        if specs.isEmpty,
           let baseURLString = credentials?.serverURL,
           let baseURL = URL(string: baseURLString),
           let profile
        {
            let allKeys = profile.routingProfiles.flatMap(\.ruleSetKeys)
            specs = RuleSetPrefetcher.specsFromControlPlaneMirror(baseURL: baseURL, ruleSetKeys: allKeys)
        }

        if specs.isEmpty {
            let existingEntries = await ruleSetPrefetcher.cachedEntries()
            let totalBytes = existingEntries.reduce(Int64(0)) { $0 + $1.sizeBytes }
            ruleSetSyncSummary = RuleSetSyncSummary(
                downloadedCount: 0,
                upToDateCount: existingEntries.count,
                failedTags: [:],
                totalBytes: totalBytes,
                syncedAt: Date()
            )
            return
        }

        ruleSetSyncSummary = await ruleSetPrefetcher.prefetchAll(specs)
    }

    /// Loads bound HWID devices for the current subscription group.
    public func loadDevices() async {
        guard let client = try? ensureClient() else { return }
        errorMessage = nil
        do {
            devices = try await withTokenRefresh(client: client) { token in
                try await client.listDevices(accessToken: token)
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Revokes another bound device under the same subscription group.
    public func revokeDevice(_ deviceID: String) async {
        guard let client = try? ensureClient() else { return }
        errorMessage = nil
        do {
            _ = try await withTokenRefresh(client: client) { token in
                try await client.revokeDevice(accessToken: token, deviceID: deviceID)
            }
            devices.removeAll { $0.id == deviceID }
            statusMessage = "Device revoked."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Reports a handshake timeout / RST for a node to trigger control-plane cross-vantage probing.
    public func reportNodeUnreachable(_ node: ClientNodeSummary, errorKind: String = "handshake_timeout") async {
        guard let client = try? ensureClient() else { return }
        errorMessage = nil
        do {
            let response = try await withTokenRefresh(client: client) { token in
                try await client.reportUnreachable(
                    accessToken: token,
                    request: ClientReportUnreachableRequest(
                        nodeId: node.nodeId,
                        inboundId: node.inboundId.isEmpty ? nil : node.inboundId,
                        errorKind: errorKind
                    )
                )
            }
            statusMessage = "Reported \(node.nodeName) unreachable (\(response.reportedCount) signal(s))."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Unbinds the current device, releases its HWID slot, and clears Keychain credentials.
    public func unbindAccount() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        if let client = try? ensureClient(), let token = credentials?.accessToken {
            _ = try? await client.unbind(accessToken: token)
        }
        try? await tunnelBridge?.stopTunnel()
        try? await credentialStore.clearSessionCredentials()
        try? await credentialStore.delete(forKey: MinkProxyStorageKey.operatingMode)

        controlPlaneClient = nil
        credentials = nil
        profile = nil
        devices = []
        selectedNodeID = nil
        lastPreparedConfigData = nil
        connectionState = .disconnected
        operatingMode = .unbound
        statusMessage = "Device unbound."
    }

    // MARK: - Helpers

    private func ensureClient() throws -> ControlPlaneClient {
        if let existing = controlPlaneClient {
            return existing
        }
        guard let current = credentials else {
            throw ControlPlaneClientError.noEndpointsConfigured
        }
        let created = try ControlPlaneClient(
            primaryBaseURL: current.serverURL,
            fallbackEndpoints: current.fallbackEndpoints,
            transport: transport
        )
        controlPlaneClient = created
        return created
    }

    private func withTokenRefresh<T: Sendable>(
        client: ControlPlaneClient,
        operation: (String) async throws -> T
    ) async throws -> T {
        guard let current = credentials else {
            throw ControlPlaneClientError.noEndpointsConfigured
        }
        do {
            return try await operation(current.accessToken)
        } catch let ControlPlaneClientError.apiError(statusCode, _, _) where statusCode == 401 {
            let refreshed = try await client.refresh(refreshToken: current.refreshToken)
            var updated = current
            updated.accessToken = refreshed.accessToken
            updated.refreshToken = refreshed.refreshToken
            updated.expiresAt = refreshed.expiresAt
            credentials = updated
            try await credentialStore.saveSessionCredentials(updated)
            return try await operation(updated.accessToken)
        }
    }
}
