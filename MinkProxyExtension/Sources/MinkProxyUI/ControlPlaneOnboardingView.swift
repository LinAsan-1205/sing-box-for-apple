import MinkProxyClient
import SwiftUI

/// Native iOS HIG Control-Plane Bind / Onboarding view with a clear hybrid bypass
/// into Standalone / Third-Party Mode (preserving upstream SFI Profile & QR import).
public struct ControlPlaneOnboardingView: View {
    @ObservedObject private var viewModel: MinkProxyViewModel

    public init(viewModel: MinkProxyViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        MinkNavigationContainer {
            ScrollView {
                VStack(spacing: 24) {
                    headerSection
                    formCard
                    if let errorMessage = viewModel.errorMessage, !errorMessage.isEmpty {
                        errorBanner(errorMessage)
                    }
                    actionButtons
                    securityFooter
                }
                .padding()
            }
            .navigationTitle("MinkProxy")
            #if os(iOS)
                .navigationBarTitleDisplayMode(.large)
                .background(Color(.systemGroupedBackground))
            #endif
        }
    }

    private var headerSection: some View {
        VStack(spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 48))
                .foregroundStyle(.tint)
                .accessibilityHidden(true)

            Text("Connect Control Plane")
                .font(.title2.bold())
                .multilineTextAlignment(.center)

            Text("Bind this device to sync encrypted profiles, quota status, and pre-fetched rule-sets.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(.top, 8)
    }

    private var formCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Server URL")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                TextField("https://panel.example.com", text: $viewModel.serverURLInput)
                    .textFieldStyle(.roundedBorder)
                    #if os(iOS)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    #endif
                    .accessibilityLabel("Control-plane server URL")
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Bind Code")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                TextField("BIND-XXXX-XXXX", text: $viewModel.bindCodeInput)
                    .textFieldStyle(.roundedBorder)
                    #if os(iOS)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                    #endif
                    .accessibilityLabel("Device bind code")
            }
        }
        .padding()
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var actionButtons: some View {
        VStack(spacing: 12) {
            Button {
                Task { await viewModel.bindAccount() }
            } label: {
                HStack(spacing: 8) {
                    if viewModel.isBusy {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "link.badge.plus")
                    }
                    Text(viewModel.isBusy ? "Binding Device..." : "Bind Device")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.isBusy)
            .accessibilityHint("Binds this device to the MinkProxy control plane using encrypted X25519 transport")

            Button {
                Task { await viewModel.enterStandaloneMode() }
            } label: {
                Label("Standalone / Third-Party Mode", systemImage: "qrcode.viewfinder")
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
            }
            .buttonStyle(.bordered)
            .disabled(viewModel.isBusy)
            .accessibilityHint("Skip control-plane login and import third-party sing-box subscriptions or QR codes directly")
        }
    }

    private var securityFooter: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "checkmark.seal")
                .foregroundStyle(.secondary)
            Text("Protected by X25519 + HKDF-SHA256 + AES-256-GCM. Tokens and HWID are stored in the shared App Group Keychain.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 4)
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
            Text(message)
                .font(.footnote)
                .foregroundStyle(.primary)
            Spacer()
        }
        .padding(12)
        .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var cardBackground: some ShapeStyle {
        #if os(iOS)
            Color(.secondarySystemGroupedBackground)
        #else
            Color.secondary.opacity(0.08)
        #endif
    }
}
