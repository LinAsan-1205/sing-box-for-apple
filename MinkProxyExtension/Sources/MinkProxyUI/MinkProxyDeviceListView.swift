import MinkProxyClient
import SwiftUI

/// Modal sheet displaying bound HWID devices with self-service revoke and device unbind.
public struct MinkProxyDeviceListView: View {
    @ObservedObject private var viewModel: MinkProxyViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var confirmUnbind = false

    public init(viewModel: MinkProxyViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        MinkNavigationContainer {
            List {
                Section("Bound Devices") {
                    if viewModel.devices.isEmpty {
                        Text("No active devices loaded.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(viewModel.devices) { device in
                            HStack(spacing: 12) {
                                Image(systemName: platformIcon(device.platform))
                                    .foregroundStyle(.tint)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(device.deviceName.isEmpty ? device.platform.uppercased() : device.deviceName)
                                            .font(.subheadline.weight(.semibold))
                                        if device.id == viewModel.credentials?.deviceID {
                                            Text("This Device")
                                                .font(.caption2.weight(.semibold))
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(Color.accentColor.opacity(0.15), in: Capsule())
                                        }
                                    }
                                    Text("\(device.platform) \(device.osVersion) • \(device.hwidPreview)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if device.id != viewModel.credentials?.deviceID && !device.isRevoked {
                                    Button("Revoke", role: .destructive) {
                                        Task { await viewModel.revokeDevice(device.id) }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                        }
                    }
                }

                Section {
                    Button("Unbind This Device", role: .destructive) {
                        confirmUnbind = true
                    }
                } footer: {
                    Text("Unbinding releases this device's HWID slot and removes saved tokens from the App Group Keychain.")
                }
            }
            .navigationTitle("Devices")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .confirmationDialog(
                "Unbind this device from the control plane?",
                isPresented: $confirmUnbind,
                titleVisibility: .visible
            ) {
                Button("Unbind Device", role: .destructive) {
                    Task {
                        await viewModel.unbindAccount()
                        dismiss()
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
        }
    }

    private func platformIcon(_ platform: String) -> String {
        switch platform.lowercased() {
        case "ios": "iphone"
        case "macos": "laptopcomputer"
        case "android": "candybarphone"
        case "windows": "desktopcomputer"
        case "linux": "terminal"
        default: "cpu"
        }
    }
}
