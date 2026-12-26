import SwiftUI

/// Compatibility wrapper using `NavigationStack` on iOS 16+/macOS 13+ and `NavigationView` on iOS 15.
struct MinkNavigationContainer<Content: View>: View {
    @ViewBuilder private let content: () -> Content

    init(@ViewBuilder content: @escaping () -> Content) {
        self.content = content
    }

    var body: some View {
        if #available(iOS 16.0, macOS 13.0, *) {
            NavigationStack {
                content()
            }
        } else {
            NavigationView {
                content()
            }
            #if os(iOS)
            .navigationViewStyle(.stack)
            #endif
        }
    }
}

/// Top-level hybrid container switching cleanly between Control-Plane Onboarding,
/// MinkProxy Custom Dashboard, and upstream `SFI` Profiles / QR Import (`standaloneContent`).
public struct MinkProxyRootContainerView<StandaloneContent: View>: View {
    @ObservedObject private var viewModel: MinkProxyViewModel
    @ViewBuilder private let standaloneContent: () -> StandaloneContent

    @State private var showingUpstreamProfilesSheet = false

    public init(
        viewModel: MinkProxyViewModel,
        @ViewBuilder standaloneContent: @escaping () -> StandaloneContent
    ) {
        self.viewModel = viewModel
        self.standaloneContent = standaloneContent
    }

    public var body: some View {
        Group {
            switch viewModel.operatingMode {
            case .unbound:
                ControlPlaneOnboardingView(viewModel: viewModel)

            case .managed:
                MinkProxyDashboardView(
                    viewModel: viewModel,
                    onOpenUpstreamProfiles: { showingUpstreamProfilesSheet = true }
                )
                .sheet(isPresented: $showingUpstreamProfilesSheet) {
                    MinkNavigationContainer {
                        standaloneContent()
                            .toolbar {
                                ToolbarItem(placement: .confirmationAction) {
                                    Button("Done") { showingUpstreamProfilesSheet = false }
                                }
                            }
                    }
                }

            case .standalone:
                VStack(spacing: 0) {
                    HStack {
                        Label("Standalone Mode", systemImage: "qrcode")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Bind Control Plane") {
                            viewModel.showControlPlaneBinding()
                        }
                        .font(.caption.weight(.semibold))
                    }
                    .padding(.horizontal)
                    .padding(.vertical, 6)

                    standaloneContent()
                }
            }
        }
        .task {
            await viewModel.restoreState()
            if viewModel.operatingMode == .managed && viewModel.profile == nil {
                await viewModel.refreshDashboard(forceConfigRefresh: false)
            }
        }
    }
}
