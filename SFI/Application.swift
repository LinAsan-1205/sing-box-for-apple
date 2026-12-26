import ApplicationLibrary
import Foundation
import Library
import MinkProxyUI
import Perception
import SwiftUI

@main
struct Application: App {
    @UIApplicationDelegateAdaptor private var appDelegate: ApplicationDelegate
    @StateModel private var environments = ExtensionEnvironments()
    @StateModel private var peerStore = TailscaleSSHPeerStore()
    @StateModel private var tailscaleViewModel = TailscaleStatusViewModel()
    @StateModel private var taildropSendManager = TaildropSendManager()
    @StateModel private var taildropInbox = TaildropInboxViewModel()
    @StateObject private var minkProxyViewModel: MinkProxyViewModel

    init() {
        let env = ExtensionEnvironments()
        _environments = StateModel(wrappedValue: env)
        _minkProxyViewModel = StateObject(wrappedValue: makeSFIMinkProxyViewModel(environments: env))
        Task { @MainActor in
            await ImportedFontStore.shared.bootstrap()
        }
    }

    var body: some Scene {
        WindowGroup {
            MinkProxyRootContainerView(viewModel: minkProxyViewModel) {
                MainView()
                    .tailscaleStatusSubscription(tailscaleViewModel, environments: environments, peerStore: peerStore)
                    .environmentModel(environments)
                    .environmentModel(peerStore)
                    .environmentModel(tailscaleViewModel)
                    .environmentModel(taildropSendManager)
                    .environmentModel(taildropInbox)
            }
        }
    }
}
