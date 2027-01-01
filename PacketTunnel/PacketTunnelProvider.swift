import Foundation
import NetworkExtension
import Libbox

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var boxService: LibboxBoxService?

    override func startTunnel(options: [String: NSObject]? = nil) async throws {
        var config = ""
        if let s = options?["config"] as? String { config = s }
        if config.isEmpty, let cfg = providerConfiguration, let s = cfg["config"] as? String { config = s }
        if config.isEmpty { throw NSError(domain: "YunDu", code: 1, userInfo: [NSLocalizedDescriptionKey: "missing config"]) }
        let options = LibboxOverrideOptions()
        boxService = try LibboxNewService(config, nil, options)
        try boxService?.start()
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        try? boxService?.close()
        boxService = nil
        cancelTunnelWithError(nil)
    }
}
