import Foundation

struct PathStatsSnapshot: Codable, Identifiable {
    let interface: String
    let address: String
    let state: String
    let tx_bytes: UInt64
    let rx_bytes: UInt64
    let packets_sent: UInt64
    let packets_acked: UInt64
    let packets_lost: UInt64
    let rtt_ms: UInt32
    let cwnd_bytes: UInt32
    let bytes_in_flight: UInt32

    var id: String { "\(interface)-\(address)" }
    var totalWireBytes: UInt64 { tx_bytes + rx_bytes }
}

struct TunnelStatsSnapshot: Codable {
    let connected: Bool
    let tx_packets: UInt64
    let tx_bytes: UInt64
    let rx_packets: UInt64
    let rx_bytes: UInt64
    let dropped_packets: UInt64
    let fec_recovered: UInt64
    let fec_decoded: UInt64
    let fec_lost: UInt64
    let reconnects: UInt64
    let rtt_ms: UInt32
    let active_paths: UInt32
    let paths: [PathStatsSnapshot]

    var totalPathWireBytes: UInt64 {
        paths.reduce(0) { $0 + $1.totalWireBytes }
    }

    static func formatBytes(_ b: UInt64) -> String {
        if b >= 1024 * 1024 * 1024 {
            return String(format: "%.2f GiB", Double(b) / (1024.0 * 1024.0 * 1024.0))
        } else if b >= 1024 * 1024 {
            return String(format: "%.2f MiB", Double(b) / (1024.0 * 1024.0))
        } else if b >= 1024 {
            return String(format: "%.1f KiB", Double(b) / 1024.0)
        }
        return "\(b) B"
    }
}
