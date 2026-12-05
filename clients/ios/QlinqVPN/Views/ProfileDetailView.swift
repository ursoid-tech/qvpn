import SwiftUI

struct ProfileDetailView: View {
    @EnvironmentObject var vpnManager: VPNManager
    let profile: VPNProfile
    let readiness: ProfileReadiness
    var disconnectInfo: DisconnectInfo?

    @Environment(\.dismiss) private var dismiss

    private var config: ServerConfig { profile.serverConfig }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label(readiness.message, systemImage: readiness.isReady ? "checkmark.circle" : "info.circle")
                }

                if let disconnectInfo {
                    Section("Last Disconnect") {
                        Text(disconnectInfo.userMessage)
                        Text(disconnectInfo.detail)
                            .font(.system(.caption, design: .monospaced))
                    }
                }

                if vpnManager.connectedProfileID == profile.id, let st = vpnManager.liveStats {
                    Section("Live Multipath Telemetry") {
                        detailRow("Active Paths", "\(st.active_paths) / \(st.paths.count)")
                        detailRow("Min RTT", "\(st.rtt_ms) ms")
                        detailRow("FEC Recovered", "\(st.fec_recovered) (\(st.fec_decoded) decoded, \(st.fec_lost) lost)")
                        let totalWire = max(st.totalPathWireBytes, 1)
                        ForEach(st.paths) { path in
                            let share = st.totalPathWireBytes > 0
                                ? Double(path.totalWireBytes) / Double(totalWire)
                                : 0.0
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text("\(path.interface) (\(path.address))")
                                        .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                                    Spacer()
                                    Text("\(path.state.uppercased()) · \(String(format: "%.1f%%", share * 100.0))")
                                        .font(.system(.caption, design: .monospaced))
                                }
                                ProgressView(value: share)
                                Text("TX \(TunnelStatsSnapshot.formatBytes(path.tx_bytes)) · RX \(TunnelStatsSnapshot.formatBytes(path.rx_bytes)) · RTT \(path.rtt_ms) ms · CWND \(path.cwnd_bytes / 1024) KiB")
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                Section("Server & Transport") {
                    detailRow("Endpoint", "\(config.serverAddress):\(config.serverPort)")
                    detailRow("Delivery Mode", config.deliveryMode.displayName)
                    detailRow("Multipath", config.multipathEnabled ? "Enabled" : "Disabled")
                    detailRow("MTU", "\(config.mtu)")
                }

                Section("Addressing") {
                    detailRow("Local IP", config.localTunIP)
                    detailRow("Remote IP", config.remoteTunIP)
                    detailRow("DNS", config.dnsServers?.joined(separator: ", ") ?? "System default")
                }

                Section("Key") {
                    if let fp = KeyStorage.fingerprint(for: profile.id) {
                        detailRow("Fingerprint", fp)
                    } else {
                        Text("No key loaded").foregroundStyle(.secondary)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color("Surface"))
            .toolbarBackground(Color("Surface"), for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .navigationTitle(profile.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func detailRow(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title).foregroundStyle(.secondary)
            Spacer()
            Text(value).font(.system(.body, design: .monospaced))
        }
    }
}
