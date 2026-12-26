import Foundation
import MinkProxyClient
import MinkProxyUI
import Testing

actor MockTunnelBridge: MinkProxyTunnelBridge {
    var appliedConfigs: [(name: String, size: Int)] = []
    var startCount = 0
    var stopCount = 0
    var selectedOutbounds: [String] = []

    func applyPreparedConfig(_ configData: Data, profileName: String) async throws {
        appliedConfigs.append((name: profileName, size: configData.count))
    }

    func startTunnel() async throws {
        startCount += 1
    }

    func stopTunnel() async throws {
        stopCount += 1
    }

    func selectOutbound(tag: String) async throws {
        selectedOutbounds.append(tag)
    }
}

actor MockAlertPresenter: AlertNotificationPresenter {
    var presentedIDs: [String] = []

    func present(alert: ClientAlertDTO) async throws {
        presentedIDs.append(alert.id)
    }
}

@Suite("MinkProxyViewModel & Hybrid UI Flows")
struct MinkProxyViewModelTests {
    @MainActor
    @Test("Onboarding bind -> Dashboard -> Routing switch -> Connect -> Standalone -> Unbind")
    func endToEndViewModelFlow() async throws {
        let store = InMemoryCredentialStore()
        let controlServer = MockEncryptedControlPlaneTransport(mode: .both)
        let srsTransport = MockRuleSetTransport(payloadByPath: [
            "/api/proxy/rulesets/geosite-cn.srs": Data("SRS_BYTES".utf8),
        ])
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("minkproxy-vm-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let prefetcher = RuleSetPrefetcher(cacheDirectory: tempDir, transport: srsTransport)
        let tunnelBridge = MockTunnelBridge()
        let alertPresenter = MockAlertPresenter()
        let alertCoordinator = AlertNotificationCoordinator(presenter: alertPresenter)

        let viewModel = MinkProxyViewModel(
            credentialStore: store,
            transport: controlServer,
            ruleSetPrefetcher: prefetcher,
            tunnelBridge: tunnelBridge,
            notificationCoordinator: alertCoordinator,
            defaultServerURL: "https://primary.example.com"
        )

        await viewModel.restoreState()
        #expect(viewModel.operatingMode == .unbound)

        // Hybrid standalone bypass works before binding.
        await viewModel.enterStandaloneMode()
        #expect(viewModel.operatingMode == .standalone)

        viewModel.showControlPlaneBinding()
        #expect(viewModel.operatingMode == .unbound)

        // Bind control plane account.
        viewModel.bindCodeInput = "BIND-UI-TEST"
        await viewModel.bindAccount()
        #expect(viewModel.operatingMode == .managed)
        #expect(viewModel.profile?.groupName == "Team Alpha")
        #expect(viewModel.errorMessage == nil)
        #expect(await alertPresenter.presentedIDs == ["alert-1"])
        #expect(await tunnelBridge.appliedConfigs.count == 1)

        // Duplicate refresh must NOT re-fire already presented alert-1.
        await viewModel.refreshDashboard(forceConfigRefresh: false)
        #expect(await alertPresenter.presentedIDs == ["alert-1"])

        // Switch 4-mode routing -> triggers config refresh.
        await viewModel.switchRoutingMode(.global)
        #expect(viewModel.selectedRoutingMode == .global)
        #expect(await tunnelBridge.appliedConfigs.count == 2)

        // Select node + toggle VPN connection.
        let firstNode = try #require(viewModel.profile?.nodesSummary.first)
        await viewModel.selectNode(firstNode)
        #expect(await tunnelBridge.selectedOutbounds == ["vless-jp-1"])

        await viewModel.toggleConnection()
        #expect(viewModel.connectionState == .connected)
        #expect(await tunnelBridge.startCount == 1)

        await viewModel.toggleConnection()
        #expect(viewModel.connectionState == .disconnected)
        #expect(await tunnelBridge.stopCount == 1)

        // Load devices & unbind.
        await viewModel.loadDevices()
        #expect(viewModel.devices.count == 2)

        await viewModel.unbindAccount()
        #expect(viewModel.operatingMode == .unbound)
        #expect(viewModel.credentials == nil)
        #expect(try await store.loadSessionCredentials() == nil)
    }

    @MainActor
    @Test("Formatting helpers and SwiftUI views initialize cleanly")
    func formattingAndViewsSmokeTest() {
        #expect(MinkProxyFormatting.formatExpiry(expiryTimeMillis: 0) == "Never expires")
        #expect(MinkProxyFormatting.formatExpiry(expiryTimeMillis: -(7 * 86_400 * 1000)) == "7d (starts on first connect)")
        #expect(MinkProxyFormatting.formatExpiry(expiryTimeMillis: 1000, now: Date(timeIntervalSince1970: 100)) == "Expired")
        #expect(!MinkProxyFormatting.formatBytes(1_073_741_824).isEmpty)

        let store = InMemoryCredentialStore()
        let tempDir = FileManager.default.temporaryDirectory
        let prefetcher = RuleSetPrefetcher(cacheDirectory: tempDir)
        let viewModel = MinkProxyViewModel(credentialStore: store, ruleSetPrefetcher: prefetcher)

        _ = ControlPlaneOnboardingView(viewModel: viewModel)
        _ = MinkProxyDashboardView(viewModel: viewModel)
        _ = MinkProxyDeviceListView(viewModel: viewModel)
        _ = MinkProxyRootContainerView(viewModel: viewModel) {
            ControlPlaneOnboardingView(viewModel: viewModel)
        }
    }
}
