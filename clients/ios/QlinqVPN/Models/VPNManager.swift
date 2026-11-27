import Combine
import Foundation
import NetworkExtension

@MainActor
final class VPNManager: ObservableObject {
    @Published var status: NEVPNStatus = .disconnected
    @Published var connectedDate: Date?
    @Published var lastError: String?
    @Published var lastDisconnect: DisconnectInfo?
    @Published var liveStats: TunnelStatsSnapshot?
    @Published var connectedProfileID: UUID? {
        didSet {
            if connectedProfileID != oldValue {
                Self.persistConnectedProfileID(connectedProfileID)
            }
        }
    }

    private static let connectedProfileKey = "connectedProfileID"
    private static let tunnelBundleID = "io.sleepybishop.ios.qlinqvpn.tunnel"

    private(set) var connectionInitiated = false
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    func loadOrCreate() async throws {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                manager = existing
            } else {
                let m = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = Self.tunnelBundleID
                proto.serverAddress = "qlinq-vpn"
                m.protocolConfiguration = proto
                m.localizedDescription = "qlinq-vpn"
                m.isEnabled = true
                try await m.saveToPreferences()
                try await m.loadFromPreferences()
                manager = m
            }

            if let m = manager, !m.isEnabled {
                m.isEnabled = true
                try await m.saveToPreferences()
                try await m.loadFromPreferences()
            }
        } catch {
            lastError = error.localizedDescription
            throw error
        }

        if let m = manager {
            let s = m.connection.status
            if s == .connected || s == .connecting || s == .reasserting {
                connectedProfileID = Self.loadConnectedProfileID() ?? VPNProfile.loadSelectedID()
            } else if s == .disconnected || s == .invalid {
                lastDisconnect = DisconnectInfo.load()
            }
        }

        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager?.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.updateStatus()
            }
        }
        lastError = nil
        updateStatus()
    }

    func connect() throws {
        guard let manager else {
            let err = QlinqVPNError.nativeFailure("VPN configuration permission is required")
            lastError = err.localizedDescription
            throw err
        }
        lastError = nil
        lastDisconnect = nil
        DisconnectInfo.clear()
        connectionInitiated = true
        do {
            try manager.connection.startVPNTunnel()
        } catch {
            lastError = error.localizedDescription
            connectionInitiated = false
            throw error
        }
    }

    func connect(with profile: VPNProfile) async {
        do {
            if manager == nil {
                try await loadOrCreate()
            }
            try await updateConfig(profile.serverConfig)
            connectedProfileID = profile.id
            try connect()
        } catch {
            lastError = error.localizedDescription
            connectionInitiated = false
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
    }

    func refreshStats() async {
        guard status == .connected || status == .reasserting,
              let session = manager?.connection as? NETunnelProviderSession
        else {
            liveStats = nil
            return
        }
        let response: Data? = await withCheckedContinuation { cont in
            do {
                try session.sendProviderMessage(Data("stats".utf8)) { data in
                    cont.resume(returning: data)
                }
            } catch {
                cont.resume(returning: nil)
            }
        }
        if let response,
           let decoded = try? JSONDecoder().decode(TunnelStatsSnapshot.self, from: response)
        {
            liveStats = decoded
        }
    }

    func updateConfig(_ config: ServerConfig) async throws {
        if manager == nil {
            try await loadOrCreate()
        }
        guard let manager else { return }
        if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol {
            proto.providerBundleIdentifier = Self.tunnelBundleID
            proto.serverAddress = config.serverAddress
        }
        manager.isEnabled = true
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        } catch {
            lastError = error.localizedDescription
            throw error
        }
    }

    private func updateStatus() {
        guard let manager else { return }
        let newStatus = manager.connection.status
        status = newStatus
        if newStatus == .connected || newStatus == .connecting || newStatus == .reasserting {
            if newStatus == .connected {
                connectedDate = connectedDate ?? Date()
            }
            if connectedProfileID == nil {
                connectedProfileID = VPNProfile.loadSelectedID()
            }
        } else if newStatus == .disconnected || newStatus == .invalid {
            connectedDate = nil
            connectedProfileID = nil
            connectionInitiated = false
            liveStats = nil
            lastDisconnect = DisconnectInfo.load()
        }
    }

    private static func persistConnectedProfileID(_ id: UUID?) {
        UserDefaults(suiteName: ServerConfig.appGroupID)?.set(id?.uuidString, forKey: connectedProfileKey)
    }

    private static func loadConnectedProfileID() -> UUID? {
        guard let str = UserDefaults(suiteName: ServerConfig.appGroupID)?.string(forKey: connectedProfileKey) else {
            return nil
        }
        return UUID(uuidString: str)
    }

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }
}
