import Foundation
import NetworkExtension

private func nativePacketCallback(
    bytes: UnsafePointer<UInt8>?,
    len: Int,
    afFamily: Int32,
    ctx: UnsafeMutableRawPointer?
) {
    guard let bytes, len > 0, let ctx else { return }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    let data = Data(bytes: bytes, count: len)
    provider.deliverInboundPacket(data, protocolFamily: afFamily)
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var nativeHandle: OpaquePointer?
    private var currentProfileID: UUID?
    private var isActive = false

    override func startTunnel(
        options _: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        qlog("startTunnel invoked")
        let selectedID = VPNProfile.loadSelectedID()
        currentProfileID = selectedID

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

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }

            var errBuf = [CChar](repeating: 0, count: 256)
            let selfPtr = Unmanaged.passUnretained(self).toOpaque()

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
                    selfPtr,
                    &errBuf,
                    errBuf.count
                )
            }

            guard let handle else {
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
            var resolvedBuf = [CChar](repeating: 0, count: 128)
            let ready = qlinq_vpn_ios_wait_ready(
                handle,
                10000,
                &resolvedBuf,
                resolvedBuf.count,
                &errBuf,
                errBuf.count
            )

            guard ready else {
                let detail = String(cString: errBuf)
                qlinq_vpn_ios_stop(handle)
                self.nativeHandle = nil
                DisconnectInfo.save(DisconnectInfo(
                    code: .handshakeFailed,
                    detail: detail,
                    timestamp: Date(),
                    profileID: selectedID
                ))
                completionHandler(QlinqVPNError.nativeFailure(detail))
                return
            }

            let resolvedIP = String(cString: resolvedBuf)
            let remoteAddr = resolvedIP.isEmpty ? cfg.serverAddress : resolvedIP
            DisconnectInfo.clear()

            self.applyNetworkSettings(config: cfg, resolvedServerIP: remoteAddr) { error in
                if let error {
                    qlinq_vpn_ios_stop(handle)
                    self.nativeHandle = nil
                    completionHandler(error)
                    return
                }
                self.isActive = true
                self.readOutboundLoop()
                completionHandler(nil)
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        qlog("stopTunnel reason=\(reason.rawValue)")
        isActive = false
        if reason == .userInitiated || reason == .appUpdate || reason == .none {
            DisconnectInfo.save(DisconnectInfo(
                code: .stoppedByUser,
                detail: "Stop reason: \(reason.rawValue)",
                timestamp: Date(),
                profileID: currentProfileID
            ))
        }
        if let h = nativeHandle {
            nativeHandle = nil
            qlinq_vpn_ios_stop(h)
        }
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        guard let h = nativeHandle else {
            completionHandler(nil)
            return
        }
        var jsonBuf = [CChar](repeating: 0, count: 4096)
        let len = qlinq_vpn_ios_stats_json(h, &jsonBuf, jsonBuf.count)
        if len > 0 {
            let str = String(cString: jsonBuf)
            completionHandler(Data(str.utf8))
        } else {
            completionHandler(nil)
        }
    }

    func deliverInboundPacket(_ packet: Data, protocolFamily: Int32) {
        guard isActive else { return }
        packetFlow.writePackets([packet], withProtocols: [NSNumber(value: protocolFamily)])
    }

    private func readOutboundLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isActive, let h = self.nativeHandle else { return }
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
