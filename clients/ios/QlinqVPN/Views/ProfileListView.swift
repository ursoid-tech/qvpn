import NetworkExtension
import SwiftUI

enum ProfileReadiness {
    case ready
    case noProfile
    case noServer
    case noKey

    var message: String {
        switch self {
        case .ready: return "Ready to connect"
        case .noProfile: return "No profile selected"
        case .noServer: return "Selected profile has no server"
        case .noKey: return "Selected profile has no key"
        }
    }

    var isReady: Bool { self == .ready }
}

struct ProfileListView: View {
    @EnvironmentObject var vpnManager: VPNManager
    @ObservedObject var profileStore: ProfileStore

    @State private var editingProfileID: UUID?
    @State private var showingNewProfile = false
    @State private var showingDetail = false

    private var isTunnelActive: Bool {
        switch vpnManager.status {
        case .connected, .connecting, .reasserting, .disconnecting: return true
        default: return false
        }
    }

    private var readiness: ProfileReadiness {
        guard let p = profileStore.selectedProfile else { return .noProfile }
        if p.serverConfig.serverAddress.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .noServer
        }
        if !KeyStorage.hasKey(for: p.id) { return .noKey }
        return .ready
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                BrandHeader(profileCount: profileStore.profiles.count)
                    .padding(.horizontal)
                    .padding(.vertical, 12)

                if profileStore.profiles.isEmpty {
                    Spacer()
                    Text("No qlinq-vpn profiles configured")
                        .font(.title3.weight(.semibold))
                    Button("Add Profile") { showingNewProfile = true }
                        .buttonStyle(.borderedProminent)
                        .padding(.top, 8)
                    Spacer()
                    if isTunnelActive {
                        connectionBar
                            .padding()
                    }
                } else {
                    List {
                        ForEach(profileStore.profiles) { profile in
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(profile.name).font(.headline)
                                    Text("\(profile.serverConfig.serverAddress):\(profile.serverConfig.serverPort) · \(profile.serverConfig.deliveryMode.displayName)")
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if profile.id == profileStore.selectedID {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundStyle(Color("AccentColor"))
                                }
                            }
                            .listRowBackground(Color("SurfaceElevated"))
                            .contentShape(Rectangle())
                            .onTapGesture {
                                if !isTunnelActive {
                                    profileStore.select(profile.id)
                                }
                            }
                            .swipeActions {
                                Button(role: .destructive) {
                                    profileStore.delete(profile, stopping: vpnManager)
                                } label: {
                                    Label("Delete", systemImage: "trash")
                                }
                                Button {
                                    editingProfileID = profile.id
                                } label: {
                                    Label("Edit", systemImage: "pencil")
                                }
                            }
                        }
                    }
                    .listStyle(.insetGrouped)
                    .scrollContentBackground(.hidden)
                    .safeAreaInset(edge: .bottom) {
                        connectionBar
                            .padding()
                    }
                }
            }
            .background(Color("Surface"))
            .toolbarBackground(Color("Surface"), for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button {
                        showingDetail = true
                    } label: {
                        Image(systemName: "info.circle")
                    }
                    .disabled(profileStore.selectedProfile == nil)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        showingNewProfile = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(isPresented: $showingNewProfile) {
                ProfileEditView(profileStore: profileStore, profileID: nil)
            }
            .sheet(item: $editingProfileID) { id in
                ProfileEditView(profileStore: profileStore, profileID: id)
            }
            .sheet(isPresented: $showingDetail) {
                if let profile = profileStore.selectedProfile {
                    ProfileDetailView(
                        profile: profile,
                        readiness: readiness,
                        disconnectInfo: vpnManager.lastDisconnect
                    )
                }
            }
            .task(id: vpnManager.status) {
                while vpnManager.status == .connected || vpnManager.status == .reasserting,
                      !Task.isCancelled
                {
                    await vpnManager.refreshStats()
                    try? await Task.sleep(nanoseconds: 750_000_000)
                }
            }
        }
    }

    private var connectionBar: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(statusLabel).font(.subheadline.weight(.semibold))
                Spacer()
                if let st = vpnManager.liveStats {
                    Text("\(st.active_paths)/\(st.paths.count) paths · \(st.rtt_ms) ms")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }

            if vpnManager.status == .connected, let st = vpnManager.liveStats {
                Text("TX \(TunnelStatsSnapshot.formatBytes(st.tx_bytes)) · RX \(TunnelStatsSnapshot.formatBytes(st.rx_bytes)) · FEC \(st.fec_recovered) (\(st.fec_decoded) dec)")
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)

                let totalWire = max(st.totalPathWireBytes, 1)
                ForEach(st.paths) { path in
                    let share = st.totalPathWireBytes > 0
                        ? Double(path.totalWireBytes) / Double(totalWire)
                        : 0.0
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text("\(path.interface) (\(path.address))")
                                .font(.system(.caption2, design: .monospaced).weight(.medium))
                            Spacer()
                            Text("\(path.state.uppercased()) · \(String(format: "%.1f%%", share * 100.0))")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        ProgressView(value: share)
                            .tint(Color("AccentColor"))
                        Text("TX \(TunnelStatsSnapshot.formatBytes(path.tx_bytes)) · RX \(TunnelStatsSnapshot.formatBytes(path.rx_bytes)) · RTT \(path.rtt_ms) ms · Lost \(path.packets_lost)")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if let err = vpnManager.lastError {
                Text(err).font(.caption).foregroundStyle(.red)
            }
            Button {
                toggleVPN()
            } label: {
                Text(isTunnelActive ? "Disconnect" : "Connect")
                    .font(.headline)
                    .foregroundStyle(Color("OnPrimaryAction"))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
            }
            .buttonStyle(.borderedProminent)
            .tint(Color("PrimaryAction"))
            .disabled(!readiness.isReady && !isTunnelActive)
        }
        .padding(14)
        .background(Color("SurfaceElevated"), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var statusLabel: String {
        switch vpnManager.status {
        case .connected: return "Connected"
        case .connecting: return "Connecting…"
        case .reasserting: return "Reconnecting…"
        case .disconnecting: return "Disconnecting…"
        default: return readiness.message
        }
    }

    private func toggleVPN() {
        if isTunnelActive {
            vpnManager.disconnect()
        } else if let profile = profileStore.selectedProfile, readiness.isReady {
            Task {
                await vpnManager.connect(with: profile)
            }
        }
    }
}

extension UUID: @retroactive Identifiable {
    public var id: UUID { self }
}
