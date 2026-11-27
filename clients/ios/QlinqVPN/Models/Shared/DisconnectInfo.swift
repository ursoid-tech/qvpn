import Foundation

struct DisconnectInfo: Codable {
    enum Code: String, Codable {
        case stoppedByUser
        case handshakeFailed
        case connectFailed
        case connectionLost
    }

    let code: Code
    let detail: String
    let timestamp: Date
    let profileID: UUID?

    var userMessage: String {
        switch code {
        case .stoppedByUser:
            return "Disconnected"
        case .handshakeFailed:
            return "QUIC / mTLS handshake failed"
        case .connectFailed:
            return "Unable to reach qlinq-vpn server"
        case .connectionLost:
            return "VPN connection lost"
        }
    }

    private static let key = "lastDisconnectInfo"
    private static let defaults = UserDefaults(suiteName: ServerConfig.appGroupID)

    static func save(_ info: DisconnectInfo) {
        guard let data = try? JSONEncoder().encode(info) else { return }
        defaults?.set(data, forKey: key)
    }

    static func load() -> DisconnectInfo? {
        guard let data = defaults?.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(DisconnectInfo.self, from: data)
    }

    static func clear() {
        defaults?.removeObject(forKey: key)
    }
}
