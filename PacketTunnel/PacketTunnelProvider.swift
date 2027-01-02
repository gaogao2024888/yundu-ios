import Foundation
import NetworkExtension
import Libbox

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var commandServer: LibboxCommandServer?
    private var platform: PlatformInterface?

    override func startTunnel(options: [String: NSObject]? = nil) async throws {
        var config = ""
        if let s = options?["config"] as? String { config = s }
        if config.isEmpty, let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let s = proto.providerConfiguration?["config"] as? String { config = s }
        if config.isEmpty {
            throw NSError(domain: "YunDu", code: 1, userInfo: [NSLocalizedDescriptionKey: "missing config"])
        }

        let tmp = NSTemporaryDirectory() + "yundu-" + UUID().uuidString + "/"
        let fm = FileManager.default
        for sub in ["", "work", "temp"] {
            try? fm.createDirectory(atPath: tmp + sub, withIntermediateDirectories: true)
        }
        let opts = LibboxSetupOptions()
        opts.basePath = tmp
        opts.workingPath = tmp + "work"
        opts.tempPath = tmp + "temp"
        opts.logMaxLines = 3000
        opts.debug = false
        opts.crashReportSource = "NetworkExtension"
        opts.appVersion = "1.0"
        opts.appMarketingVersion = "1.0"
        var err: NSError?
        LibboxSetup(opts, &err)
        if let err = err { throw err }

        let p = PlatformInterface(self)
        self.platform = p
        var err2: NSError?
        let server = LibboxNewCommandServer(p, p, &err2)
        if let err2 = err2 { throw err2 }
        guard let server = server else {
            throw NSError(domain: "YunDu", code: 2, userInfo: [NSLocalizedDescriptionKey: "command server nil"])
        }
        self.commandServer = server
        try server.start()
        let oo = LibboxOverrideOptions()
        try server.startOrReloadService(config, options: oo)
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        try? commandServer?.closeService()
        commandServer?.close()
        commandServer = nil
        platform = nil
        cancelTunnelWithError(nil)
    }
}

final class PlatformInterface: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol {
    weak var provider: PacketTunnelProvider?

    init(_ provider: PacketTunnelProvider) {
        self.provider = provider
    }

    // MARK: - LibboxPlatformInterfaceProtocol

    func localDNSTransport() -> (any LibboxLocalDNSTransportProtocol)? { nil }

    func usePlatformAutoDetectInterfaceControl() -> Bool { false }

    func autoDetectInterfaceControl(_ fd: Int32) throws {}

    func openTun(_ options: LibboxTunOptionsProtocol?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        guard let options = options, let ret0_ = ret0_ else { return }
        guard let provider = provider else {
            throw NSError(domain: "YunDu", code: 10, userInfo: [NSLocalizedDescriptionKey: "provider gone"])
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: options.getMTU())
        var v4a: [String] = []
        var v4m: [String] = []
        if let it = options.getInet4Address() {
            while it.hasNext() {
                if let p = it.next() {
                    v4a.append(p.address())
                    v4m.append(p.mask())
                }
            }
        }
        if !v4a.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: v4a, subnetMasks: v4m)
            ipv4.includedRoutes = [NEIPv4Route.default()]
            settings.ipv4Settings = ipv4
        } else {
            let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
            ipv4.includedRoutes = [NEIPv4Route.default()]
            settings.ipv4Settings = ipv4
        }
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])

        let sem = DispatchSemaphore(value: 0)
        var setErr: Error?
        provider.setTunnelNetworkSettings(settings) { e in
            setErr = e
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 10)
        if let setErr = setErr { throw setErr }

        var fd: Int32 = -1
        if let num = provider.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? NSNumber {
            fd = num.int32Value
        }
        if fd < 0 {
            throw NSError(domain: "YunDu", code: 11, userInfo: [NSLocalizedDescriptionKey: "no tun fd"])
        }
        ret0_.pointee = fd
    }

    func findConnectionOwner(_ ipProtocol: Int32, sourceAddress: String?, sourcePort: Int32,
                             destinationAddress: String?, destinationPort: Int32) throws -> LibboxConnectionOwner {
        throw NSError(domain: "YunDu", code: 12, userInfo: [NSLocalizedDescriptionKey: "not supported"])
    }

    func startDefaultInterfaceMonitor(_ listener: LibboxInterfaceUpdateListenerProtocol?) throws {}

    func closeDefaultInterfaceMonitor(_ listener: LibboxInterfaceUpdateListenerProtocol?) throws {}

    func getInterfaces() throws -> LibboxNetworkInterfaceIteratorProtocol {
        throw NSError(domain: "YunDu", code: 13, userInfo: [NSLocalizedDescriptionKey: "not supported"])
    }

    func underNetworkExtension() -> Bool { true }

    func underAppStore() -> Bool { false }

    func includeAllNetworks() -> Bool { false }

    func readWIFIState() -> LibboxWIFIState? { nil }

    func clearDNSCache() {}

    func sendNotification(_ notification: LibboxNotification?) throws {}

    func cancelNotification(_ identifier: String?, typeID: Int32) throws {}

    func startNeighborMonitor(_ listener: LibboxNeighborUpdateListenerProtocol?) throws {}

    func closeNeighborMonitor(_ listener: LibboxNeighborUpdateListenerProtocol?) throws {}

    func registerMyInterface(_ name: String?) {}

    func usePlatformShell() -> Bool { false }

    func checkPlatformShell() throws {}

    func openShellSession(_ user: LibboxPlatformUser?, command: String?,
                          environ: (any LibboxStringIteratorProtocol)?, term: String?,
                          rows: Int32, cols: Int32) throws -> any LibboxShellSessionProtocol {
        throw NSError(domain: "YunDu", code: 14, userInfo: [NSLocalizedDescriptionKey: "not supported"])
    }

    func lookupUser(_ username: String?) throws -> LibboxPlatformUser {
        throw NSError(domain: "YunDu", code: 15, userInfo: [NSLocalizedDescriptionKey: "not supported"])
    }

    func lookupSFTPServer() throws -> String { "" }

    func readSystemSSHHostKey() throws -> String { "" }

    func tailscaleHostname() -> String { "" }

    func usePlatformBridge() -> Bool { false }

    func createBridge(_ options: LibboxBridgeOptions?) throws -> any LibboxBridgeSessionProtocol {
        throw NSError(domain: "YunDu", code: 16, userInfo: [NSLocalizedDescriptionKey: "not supported"])
    }

    // MARK: - LibboxCommandServerHandlerProtocol

    func serviceStop() throws {}

    func serviceReload() throws {}

    func getSystemProxyStatus() throws -> LibboxSystemProxyStatus {
        return LibboxSystemProxyStatus()
    }

    func setSystemProxyEnabled(_ enabled: Bool) throws {}

    func triggerNativeCrash() throws {}

    func writeDebugMessage(_ message: String?) {}

    func connectSSHAgent(_ ret0_: UnsafeMutablePointer<Int32>?) throws {
        ret0_?.pointee = -1
    }
}
