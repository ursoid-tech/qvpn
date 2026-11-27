import Foundation
import NetworkExtension

private final class NativePacketContext {
    weak var provider: PacketTunnelProvider?
    let generation: UUID

    init(provider: PacketTunnelProvider, generation: UUID) {
        self.provider = provider
        self.generation = generation
    }
}

private func nativePacketCallback(
    bytes: UnsafePointer<UInt8>?,
    len: Int,
    afFamily: Int32,
    ctx: UnsafeMutableRawPointer?
) {
    guard let bytes, len > 0, let ctx else { return }
    let context = Unmanaged<NativePacketContext>.fromOpaque(ctx).takeUnretainedValue()
    let data = Data(bytes: bytes, count: len)
    context.provider?.deliverInboundPacket(data, protocolFamily: afFamily, generation: context.generation)
}

private func nativeStateCallback(
    state: Int32,
    detail: UnsafePointer<CChar>?,
    ctx: UnsafeMutableRawPointer?
) {
    guard let ctx else { return }
    let context = Unmanaged<NativePacketContext>.fromOpaque(ctx).takeUnretainedValue()
    let detailStr = detail.map { String(cString: $0) } ?? ""
    context.provider?.handleNativeState(state, detail: detailStr, generation: context.generation)
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    // serialize native handle lifecycle and packet flow
    private let lifecycleQueue = DispatchQueue(label: "io.sleepybishop.qlinqvpn.tunnel")
    // run blocking readiness waits and worker joins off lifecycleQueue so stopTunnel never stalls
    private let waitQueue = DispatchQueue(label: "io.sleepybishop.qlinqvpn.tunnel.wait", qos: .userInitiated)
    private var nativeHandle: OpaquePointer?
    private var nativeContext: NativePacketContext?
    private var generation = UUID()
    private let inboundLock = NSLock()
    private var pendingInboundPackets = 0
    private var currentProfileID: UUID?
    private var isStarting = false
    private var isActive = false

    override func startTunnel(
        options _: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        qlog("startTunnel invoked")
        let selectedID = VPNProfile.loadSelectedID()

        guard let selectedID,
              let profile = VPNProfile.loadAll().first(where: { $0.id == selectedID }),
              !profile.serverConfig.serverAddress.isEmpty
        else {
            completionHandler(QlinqVPNError.missingConfiguration)
            return
        }

        guard let key = KeyStorage.load(for: selectedID), key.count == 32 else {
            completionHandler(QlinqVPNError.missingKey)
            return
        }

        let cfg = profile.serverConfig
        let tempDir = FileManager.default.temporaryDirectory.path

        lifecycleQueue.async {
            guard self.nativeHandle == nil, !self.isStarting else {
                completionHandler(QlinqVPNError.nativeFailure("Tunnel already started"))
                return
            }

            self.isStarting = true
            self.currentProfileID = selectedID
            let gen = UUID()
            self.generation = gen
            let context = NativePacketContext(provider: self, generation: gen)
            self.nativeContext = context
            var errBuf = [CChar](repeating: 0, count: 256)
            let selfPtr = Unmanaged.passUnretained(context).toOpaque()

            let handle = key.withUnsafeBufferPointer { keyPtr in
                qlinq_vpn_ios_start(
                    cfg.serverAddress,
                    cfg.serverPort,
                    keyPtr.baseAddress,
                    cfg.deliveryMode.rawValue,
                    cfg.multipathEnabled,
                    cfg.mtu,
                    tempDir,
                    nativePacketCallback,
                    nativeStateCallback,
                    selfPtr,
                    &errBuf,
                    errBuf.count
                )
            }

            guard let handle else {
                self.isStarting = false
                self.nativeContext = nil
                let detail = String(cString: errBuf)
                DisconnectInfo.save(DisconnectInfo(
                    code: .connectFailed,
                    detail: detail,
                    timestamp: Date(),
                    profileID: selectedID
                ))
                completionHandler(QlinqVPNError.nativeFailure(detail))
                return
            }

            self.nativeHandle = handle
            self.waitQueue.async {
                var waitErrBuf = [CChar](repeating: 0, count: 256)
                var resolvedBuf = [CChar](repeating: 0, count: 128)
                let ready = withExtendedLifetime(context) {
                    qlinq_vpn_ios_wait_ready(
                        handle,
                        10000,
                        &resolvedBuf,
                        resolvedBuf.count,
                        &waitErrBuf,
                        waitErrBuf.count
                    )
                }
                let detail = String(cString: waitErrBuf)
                let resolvedIP = String(cString: resolvedBuf)

                self.lifecycleQueue.async {
                    guard self.nativeHandle == handle, self.generation == gen else {
                        completionHandler(QlinqVPNError.nativeFailure("Tunnel startup was cancelled"))
                        return
                    }

                    guard ready else {
                        self.isStarting = false
                        self.nativeHandle = nil
                        let ctx = self.nativeContext
                        self.nativeContext = nil
                        qlinq_vpn_ios_cancel(handle)
                        DisconnectInfo.save(DisconnectInfo(
                            code: .handshakeFailed,
                            detail: detail,
                            timestamp: Date(),
                            profileID: selectedID
                        ))
                        self.waitQueue.async {
                            withExtendedLifetime(ctx) {
                                qlinq_vpn_ios_stop(handle)
                            }
                            completionHandler(QlinqVPNError.nativeFailure(detail))
                        }
                        return
                    }

                    let remoteAddr = resolvedIP.isEmpty ? cfg.serverAddress : resolvedIP
                    DisconnectInfo.clear()

                    self.applyNetworkSettings(config: cfg, resolvedServerIP: remoteAddr) { error in
                        self.lifecycleQueue.async {
                            guard self.nativeHandle == handle, self.generation == gen else {
                                completionHandler(QlinqVPNError.nativeFailure("Tunnel startup was cancelled"))
                                return
                            }
                            if let error {
                                self.isStarting = false
                                self.nativeHandle = nil
                                let ctx = self.nativeContext
                                self.nativeContext = nil
                                qlinq_vpn_ios_cancel(handle)
                                self.waitQueue.async {
                                    withExtendedLifetime(ctx) {
                                        qlinq_vpn_ios_stop(handle)
                                    }
                                    completionHandler(error)
                                }
                                return
                            }
                            let curState = qlinq_vpn_ios_get_state(handle)
                            if curState == 0 || curState == 4 {
                                self.isStarting = false
                                self.nativeHandle = nil
                                let ctx = self.nativeContext
                                self.nativeContext = nil
                                qlinq_vpn_ios_cancel(handle)
                                let msg = "Tunnel session terminated during setup"
                                DisconnectInfo.save(DisconnectInfo(
                                    code: .connectionLost,
                                    detail: msg,
                                    timestamp: Date(),
                                    profileID: selectedID
                                ))
                                self.waitQueue.async {
                                    withExtendedLifetime(ctx) {
                                        qlinq_vpn_ios_stop(handle)
                                    }
                                    completionHandler(QlinqVPNError.nativeFailure(msg))
                                }
                                return
                            }
                            self.isStarting = false
                            self.isActive = true
                            self.reasserting = (curState == 3)
                            self.readOutboundLoop()
                            completionHandler(nil)
                        }
                    }
                }
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        qlog("stopTunnel reason=\(reason.rawValue)")
        lifecycleQueue.async {
            self.isStarting = false
            self.isActive = false
            self.generation = UUID()
            if reason == .userInitiated || reason == .appUpdate || reason == .none {
                DisconnectInfo.save(DisconnectInfo(
                    code: .stoppedByUser,
                    detail: "Stop reason: \(reason.rawValue)",
                    timestamp: Date(),
                    profileID: self.currentProfileID
                ))
            }
            let h = self.nativeHandle
            let ctx = self.nativeContext
            self.nativeHandle = nil
            self.nativeContext = nil
            if let h {
                qlinq_vpn_ios_cancel(h)
                self.waitQueue.async {
                    withExtendedLifetime(ctx) {
                        qlinq_vpn_ios_stop(h)
                    }
                    completionHandler()
                }
            } else {
                completionHandler()
            }
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        lifecycleQueue.async {
            guard let h = self.nativeHandle else {
                completionHandler(nil)
                return
            }
            var jsonBuf = [CChar](repeating: 0, count: 4096)
            let len = qlinq_vpn_ios_stats_json(h, &jsonBuf, jsonBuf.count)
            completionHandler(len > 0 ? Data(String(cString: jsonBuf).utf8) : nil)
        }
    }

    fileprivate func handleNativeState(_ state: Int32, detail: String, generation: UUID) {
        lifecycleQueue.async {
            guard self.isActive, self.generation == generation,
                  let h = self.nativeHandle else { return }
            switch state {
            case 2:
                if self.reasserting {
                    self.reasserting = false
                }
            case 3:
                if !self.reasserting {
                    self.reasserting = true
                }
            case 0, 4:
                self.isActive = false
                self.reasserting = false
                self.generation = UUID()
                let msg = detail.isEmpty ? "Tunnel connection lost" : detail
                DisconnectInfo.save(DisconnectInfo(
                    code: .connectionLost,
                    detail: msg,
                    timestamp: Date(),
                    profileID: self.currentProfileID
                ))
                let ctx = self.nativeContext
                self.nativeHandle = nil
                self.nativeContext = nil
                qlinq_vpn_ios_cancel(h)
                self.waitQueue.async {
                    withExtendedLifetime(ctx) {
                        qlinq_vpn_ios_stop(h)
                    }
                    self.cancelTunnelWithError(QlinqVPNError.nativeFailure(msg))
                }
            default:
                break
            }
        }
    }

    fileprivate func deliverInboundPacket(_ packet: Data, protocolFamily: Int32, generation: UUID) {
        // bound inbound queue without blocking native worker
        inboundLock.lock()
        guard pendingInboundPackets < 256 else {
            inboundLock.unlock()
            return
        }
        pendingInboundPackets += 1
        inboundLock.unlock()
        lifecycleQueue.async {
            self.inboundLock.lock()
            self.pendingInboundPackets -= 1
            self.inboundLock.unlock()
            guard self.isActive, self.generation == generation else { return }
            self.packetFlow.writePackets([packet], withProtocols: [NSNumber(value: protocolFamily)])
        }
    }

    private func readOutboundLoop() {
        let generation = self.generation
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.lifecycleQueue.async {
                guard self.isActive, self.generation == generation,
                      let h = self.nativeHandle else { return }
                for pkt in packets {
                    pkt.withUnsafeBytes { raw in
                        if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                            _ = qlinq_vpn_ios_send_packet(h, base, pkt.count)
                        }
                    }
                }
                self.readOutboundLoop()
            }
        }
    }

    private func applyNetworkSettings(
        config: ServerConfig,
        resolvedServerIP: String,
        completion: @escaping (Error?) -> Void
    ) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: resolvedServerIP)

        let ipv4 = NEIPv4Settings(addresses: [config.localTunIP], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        if !resolvedServerIP.contains(":") {
            ipv4.excludedRoutes = [
                NEIPv4Route(destinationAddress: resolvedServerIP, subnetMask: "255.255.255.255"),
            ]
        }
        settings.ipv4Settings = ipv4

        let octets = config.localTunIP.split(separator: ".").compactMap { UInt8($0) }
        if octets.count == 4 {
            let localIP6 = String(
                format: "64:ff9b::%02x%02x:%02x%02x",
                octets[0], octets[1], octets[2], octets[3]
            )
            let ipv6 = NEIPv6Settings(addresses: [localIP6], networkPrefixLengths: [128])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            if resolvedServerIP.contains(":") {
                ipv6.excludedRoutes = [
                    NEIPv6Route(destinationAddress: resolvedServerIP, networkPrefixLength: 128),
                ]
            }
            settings.ipv6Settings = ipv6
        }

        if let dns = config.dnsServers, !dns.isEmpty {
            settings.dnsSettings = NEDNSSettings(servers: dns)
        }
        settings.mtu = NSNumber(value: Int(config.mtu))
        setTunnelNetworkSettings(settings, completionHandler: completion)
    }
}

enum QlinqVPNError: Error, LocalizedError {
    case missingConfiguration
    case missingKey
    case nativeFailure(String)

    var errorDescription: String? {
        switch self {
        case .missingConfiguration:
            return "No qlinq-vpn server profile selected"
        case .missingKey:
            return "No 32-byte VPN key found in Keychain"
        case let .nativeFailure(detail):
            return detail.isEmpty ? "Tunnel startup failed" : detail
        }
    }
}
