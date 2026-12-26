import Foundation
import Libbox
import Library
import MinkProxyClient
import MinkProxyUI

/// Bridges `MinkProxyUI` control-plane actions to upstream `SFI` `ProfileManager` and `ExtensionProfile`.
final class SFIMinkProxyTunnelBridge: MinkProxyTunnelBridge, @unchecked Sendable {
    private let environments: ExtensionEnvironments

    init(environments: ExtensionEnvironments) {
        self.environments = environments
    }

    func applyPreparedConfig(_ configData: Data, profileName: String) async throws {
        let profilesDirectory = FilePath.sharedDirectory.appendingPathComponent("profiles", isDirectory: true)
        try FileManager.default.createDirectory(at: profilesDirectory, withIntermediateDirectories: true)

        let existing = try await ProfileManager.get(by: profileName)
        let configURL: URL
        if let existing {
            configURL = URL(fileURLWithPath: existing.path)
            try configData.write(to: configURL, options: .atomic)
            existing.lastUpdated = Date()
            try await ProfileManager.update(existing)
            if let profileID = existing.id {
                await SharedPreferences.selectedProfileID.set(profileID)
            }
        } else {
            let nextID = try await ProfileManager.nextID()
            configURL = profilesDirectory.appendingPathComponent("minkproxy-\(nextID).json")
            try configData.write(to: configURL, options: .atomic)
            let profile = Profile(
                name: profileName,
                type: .local,
                path: configURL.path,
                lastUpdated: Date()
            )
            try await ProfileManager.create(profile)
            if let profileID = profile.id {
                await SharedPreferences.selectedProfileID.set(profileID)
            }
        }

        await MainActor.run {
            environments.profileUpdate.send()
        }
    }

    func startTunnel() async throws {
        let profile = await MainActor.run { environments.extensionProfile }
        guard let profile else {
            throw NSError(
                domain: "MinkProxyTunnelBridge",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "VPN profile is not installed yet; install it in upstream SFI Dashboard first."]
            )
        }
        try await profile.start()
    }

    func stopTunnel() async throws {
        let profile = await MainActor.run { environments.extensionProfile }
        try await profile?.stop()
    }

    func selectOutbound(tag: String) async throws {
        try await Task.detached {
            try LibboxNewStandaloneCommandClient()?.selectOutbound("proxy", outboundTag: tag)
        }.value
    }
}

@MainActor
func makeSFIMinkProxyViewModel(environments: ExtensionEnvironments) -> MinkProxyViewModel {
    let credentialStore = KeychainCredentialStore(
        service: AppConfiguration.packageName,
        accessGroup: nil
    )
    let rulesetsDirectory = RuleSetPrefetcher.appGroupRulesetsDirectory(appGroupID: AppConfiguration.appGroupID)
        ?? FilePath.cacheDirectory.appendingPathComponent("minkproxy/rulesets", isDirectory: true)
    let prefetcher = RuleSetPrefetcher(cacheDirectory: rulesetsDirectory)
    let bridge = SFIMinkProxyTunnelBridge(environments: environments)
    return MinkProxyViewModel(
        credentialStore: credentialStore,
        ruleSetPrefetcher: prefetcher,
        tunnelBridge: bridge
    )
}
