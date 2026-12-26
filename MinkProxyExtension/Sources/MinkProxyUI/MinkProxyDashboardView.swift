import MinkProxyClient
import SwiftUI

/// Custom iOS Dashboard displaying quota/expiry/devices, one-click Connect,
/// 4-mode routing switcher, Node selector, `.srs` mirror sync status,
/// and a direct shortcut to upstream SFI Profiles & QR code import.
public struct MinkProxyDashboardView: View {
    @ObservedObject private var viewModel: MinkProxyViewModel
    private let onOpenUpstreamProfiles: (() -> Void)?

    @State private var showDevicesSheet = false
    @State private var showFilteredNotices = false

    public init(
        viewModel: MinkProxyViewModel,
        onOpenUpstreamProfiles: (() -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.onOpenUpstreamProfiles = onOpenUpstreamProfiles
    }

    public var body: some View {
        MinkNavigationContainer {
            ScrollView {
                VStack(spacing: 16) {
                    if let errorMessage = viewModel.errorMessage, !errorMessage.isEmpty {
                        statusBanner(message: errorMessage, systemImage: "exclamationmark.triangle.fill", tint: .red)
                    } else if let statusMessage = viewModel.statusMessage, !statusMessage.isEmpty {
                        statusBanner(message: statusMessage, systemImage: "checkmark.circle.fill", tint: .green)
                    }

                    connectionHeroCard
                    accountQuotaCard
                    routingModeCard
                    nodeSelectorCard
                    ruleSetSyncCard

                    if let onOpenUpstreamProfiles {
                        hybridProfilesCard(action: onOpenUpstreamProfiles)
                    }
                }
                .padding()
            }
            .navigationTitle(viewModel.profile?.groupName ?? "MinkProxy")
            #if os(iOS)
                .background(Color(.systemGroupedBackground))
            #endif
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Button {
                        Task { await viewModel.refreshDashboard(forceConfigRefresh: false) }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(viewModel.isBusy)
                    .accessibilityLabel("Refresh profile and config")
                }
            }
            .refreshable {
                await viewModel.refreshDashboard(forceConfigRefresh: false)
            }
            .sheet(isPresented: $showDevicesSheet) {
                MinkProxyDeviceListView(viewModel: viewModel)
            }
        }
    }

    // MARK: - Cards

    private var connectionHeroCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: viewModel.connectionState.systemImage)
                    .font(.title2)
                    .foregroundStyle(connectionTint)
                    .frame(width: 44, height: 44)
                    .background(connectionTint.opacity(0.14), in: Circle())
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 2) {
                    Text(viewModel.connectionState.displayTitle)
                        .font(.headline)
                    Text(activeNodeLabel)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer()

                Button {
                    Task { await viewModel.toggleConnection() }
                } label: {
                    Text(isConnectedOrConnecting ? "Disconnect" : "Connect")
                        .fontWeight(.semibold)
                }
                .buttonStyle(.borderedProminent)
                .tint(isConnectedOrConnecting ? .red : .accentColor)
                .accessibilityLabel(isConnectedOrConnecting ? "Disconnect VPN tunnel" : "Connect VPN tunnel")
            }

            if let notice = viewModel.profile?.notice, !notice.isEmpty {
                Divider()
                Label(notice, systemImage: "megaphone")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .padding()
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var accountQuotaCard: some View {
        let profile = viewModel.profile
        let used = profile?.usedBytes ?? 0
        let total = profile?.totalBytes ?? 0
        let progress = total > 0 ? min(1.0, Double(used) / Double(total)) : 0.0

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Account & Quota", systemImage: "chart.bar.fill")
                    .font(.headline)
                Spacer()
                Button {
                    showDevicesSheet = true
                    Task { await viewModel.loadDevices() }
                } label: {
                    Label(devicesLabel(profile: profile), systemImage: "iphone.gen3")
                        .font(.subheadline.weight(.medium))
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if total > 0 {
                ProgressView(value: progress)
                    .tint(progress > 0.9 ? .red : (progress > 0.75 ? .orange : .accentColor))
            }

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Used / Total")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(total > 0
                        ? "\(MinkProxyFormatting.formatBytes(used)) / \(MinkProxyFormatting.formatBytes(total))"
                        : "\(MinkProxyFormatting.formatBytes(used)) / Unlimited")
                        .font(.subheadline.monospacedDigit().weight(.medium))
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 2) {
                    Text("Expiry")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(MinkProxyFormatting.formatExpiry(expiryTimeMillis: profile?.expiryTime ?? 0))
                        .font(.subheadline.weight(.medium))
                }
            }

            if let alerts = profile?.pendingAlerts, !alerts.isEmpty {
                Divider()
                ForEach(alerts.prefix(2)) { alert in
                    HStack(spacing: 8) {
                        Image(systemName: alert.severity == "critical" ? "exclamationmark.octagon.fill" : "bell.badge.fill")
                            .foregroundStyle(alert.severity == "critical" ? .red : .orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(alert.title)
                                .font(.caption.weight(.semibold))
                            if !alert.body.isEmpty {
                                Text(alert.body)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
        .padding()
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var routingModeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Routing Mode", systemImage: "arrow.triangle.branch")
                .font(.headline)

            Picker("Routing Mode", selection: Binding(
                get: { viewModel.selectedRoutingMode },
                set: { newMode in
                    Task { await viewModel.switchRoutingMode(newMode) }
                }
            )) {
                ForEach(RoutingMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .accessibilityLabel("Traffic routing mode")

            Text(viewModel.selectedRoutingMode.subtitle)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .padding()
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var nodeSelectorCard: some View {
        let nodes = viewModel.profile?.nodesSummary ?? []
        let filtered = viewModel.profile?.filteredNotices ?? []

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Nodes", systemImage: "server.rack")
                    .font(.headline)
                Spacer()
                Text("\(nodes.count) available")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            nodeRow(
                title: "Auto-Select (Fastest)",
                subtitle: "URL-test healthy nodes automatically",
                badge: "AUTO",
                isHealthy: true,
                isSelected: viewModel.selectedNodeID == nil
            ) {
                Task { await viewModel.selectNode(nil) }
            }

            if nodes.isEmpty {
                Text("No sing-box compatible nodes synced yet. Pull to refresh.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(nodes) { node in
                    HStack(spacing: 8) {
                        nodeRow(
                            title: node.nodeName,
                            subtitle: [node.region, node.protocol.uppercased()]
                                .filter { !$0.isEmpty }
                                .joined(separator: " • "),
                            badge: node.status.uppercased(),
                            isHealthy: node.status == "online" || node.status == "healthy",
                            isSelected: viewModel.selectedNodeID == node.id
                        ) {
                            Task { await viewModel.selectNode(node) }
                        }

                        Menu {
                            Button("Report Unreachable", role: .destructive) {
                                Task { await viewModel.reportNodeUnreachable(node) }
                            }
                        } label: {
                            Image(systemName: "ellipsis.circle")
                                .foregroundStyle(.secondary)
                        }
                        .accessibilityLabel("More actions for \(node.nodeName)")
                    }
                }
            }

            if !filtered.isEmpty {
                DisclosureGroup("Filtered Xray-only nodes (\(filtered.count))", isExpanded: $showFilteredNotices) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(filtered) { item in
                            Text("\(item.nodeName) (\(item.protocol)): \(item.reason)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.top, 4)
                }
                .font(.footnote)
            }
        }
        .padding()
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var ruleSetSyncCard: some View {
        let summary = viewModel.ruleSetSyncSummary

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Rule-Sets (.srs Mirror)", systemImage: "tray.and.arrow.down.fill")
                    .font(.headline)
                Spacer()
                Button {
                    Task { await viewModel.syncRuleSetsFromCurrentContext() }
                } label: {
                    if viewModel.isSyncingRuleSets {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("Sync Now")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isSyncingRuleSets)
            }

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(summary.map { "\($0.totalReadyCount) cached (\($0.downloadedCount) updated)" } ?? "Not pre-fetched yet")
                        .font(.subheadline.weight(.medium))
                    Text("Pre-fetched to App Group • GOMEMLIMIT \(PacketTunnelMemoryHelper.goMemoryLimitString())")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let summary, summary.totalBytes > 0 {
                    Text(MinkProxyFormatting.formatBytes(summary.totalBytes))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            if let failed = summary?.failedTags, !failed.isEmpty {
                Text("Failed: \(failed.keys.sorted().joined(separator: ", "))")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
        .padding()
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private func hybridProfilesCard(action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: "qrcode.viewfinder")
                    .font(.title3)
                    .foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Third-Party Profiles & QR Import")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text("Open native SFI profile library alongside managed mode")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .foregroundStyle(.tertiary)
            }
            .padding()
            .background(cardBackground, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    // MARK: - Subcomponents

    private func nodeRow(
        title: String,
        subtitle: String,
        badge: String,
        isHealthy: Bool,
        isSelected: Bool,
        onTap: @escaping () -> Void
    ) -> some View {
        Button(action: onTap) {
            HStack(spacing: 10) {
                Circle()
                    .fill(isHealthy ? Color.green : Color.orange)
                    .frame(width: 8, height: 8)

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.primary)
                    if !subtitle.isEmpty {
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()

                Text(badge)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.secondary.opacity(0.12), in: Capsule())

                if isSelected {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.tint)
                }
            }
            .padding(.vertical, 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func statusBanner(message: String, systemImage: String, tint: Color) -> some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .foregroundStyle(tint)
            Text(message)
                .font(.footnote)
            Spacer()
        }
        .padding(12)
        .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var isConnectedOrConnecting: Bool {
        viewModel.connectionState == .connected || viewModel.connectionState == .connecting
    }

    private var connectionTint: Color {
        switch viewModel.connectionState {
        case .connected: .green
        case .connecting, .disconnecting: .orange
        case .disconnected: .secondary
        }
    }

    private var activeNodeLabel: String {
        if let selectedID = viewModel.selectedNodeID,
           let node = viewModel.profile?.nodesSummary.first(where: { $0.id == selectedID })
        {
            return "\(node.nodeName) • \(viewModel.selectedRoutingMode.displayName)"
        }
        return "Auto-Select • \(viewModel.selectedRoutingMode.displayName)"
    }

    private func devicesLabel(profile: ClientProfileResponse?) -> String {
        let active = profile?.activeDeviceCount ?? 0
        let limit = profile?.hwidLimit ?? 0
        if limit > 0 {
            return "\(active)/\(limit)"
        }
        return "\(active) devices"
    }

    private var cardBackground: some ShapeStyle {
        #if os(iOS)
            Color(.secondarySystemGroupedBackground)
        #else
            Color.secondary.opacity(0.08)
        #endif
    }
}
