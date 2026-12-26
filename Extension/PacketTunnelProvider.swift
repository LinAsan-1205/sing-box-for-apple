import Foundation
import Library
import MinkProxyClient

class PacketTunnelProvider: ExtensionProvider {
    override init() {
        PacketTunnelMemoryHelper.applyGoMemoryLimit(limitMiB: 32)
        super.init()
    }
}
