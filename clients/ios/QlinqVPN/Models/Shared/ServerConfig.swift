import Foundation

enum DeliveryMode: String, Codable, CaseIterable, Identifiable {
    case reliable
    case auto
    case fixedrate
    case datagram
    case rateless

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .reliable: return "Reliable"
        case .auto: return "Auto"
        case .fixedrate: return "Fixed-Rate FEC"
        case .datagram: return "Datagram"
        case .rateless: return "Rateless FEC"
        }
    }
}

struct ServerConfig: Codable {
    var serverAddress: String
    var serverPort: UInt16
    var localTunIP: String
    var remoteTunIP: String
    var mtu: UInt16
    var deliveryMode: DeliveryMode
    var multipathEnabled: Bool
    var dnsServers: [String]?

    static let `default` = ServerConfig(
        serverAddress: "",
        serverPort: 4433,
        localTunIP: "192.168.192.1",
        remoteTunIP: "192.168.192.254",
        mtu: 1380,
        deliveryMode: .reliable,
        multipathEnabled: true,
        dnsServers: ["1.1.1.1", "8.8.8.8"]
    )

    static let appGroupID = "group.io.sleepybishop.ios.qlinqvpn"
}
