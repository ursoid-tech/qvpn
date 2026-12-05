import SwiftUI

struct ProfileEditView: View {
    @EnvironmentObject var vpnManager: VPNManager
    @ObservedObject var profileStore: ProfileStore
    @Environment(\.dismiss) private var dismiss

    let profileID: UUID?

    @State private var name = ""
    @State private var serverAddress = ""
    @State private var serverPort = String(ServerConfig.default.serverPort)
    @State private var localTunIP = ServerConfig.default.localTunIP
    @State private var remoteTunIP = ServerConfig.default.remoteTunIP
    @State private var mtu = String(ServerConfig.default.mtu)
    @State private var deliveryMode: DeliveryMode = .fixedrate
    @State private var multipathEnabled = true
    @State private var dnsServers = "1.1.1.1, 8.8.8.8"
    @State private var showingKeyImport = false
    @State private var stagedKey: [UInt8]?
    @State private var saveError: String?

    private var isNew: Bool { profileID == nil }

    private var hasKey: Bool {
        guard let id = profileID else { return false }
        return KeyStorage.hasKey(for: id)
    }

    private var canSave: Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !serverAddress.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile") {
                    TextField("Name", text: $name)
                        .autocorrectionDisabled()
                }

                Section("Server") {
                    TextField("Host or IP", text: $serverAddress)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField("UDP Port", text: $serverPort)
                        .keyboardType(.numberPad)
                }

                Section("qlinq Transport") {
                    Picker("Delivery Mode", selection: $deliveryMode) {
                        ForEach(DeliveryMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    Toggle("Multipath (Wi-Fi + Cellular)", isOn: $multipathEnabled)
                    TextField("Tunnel MTU (1280-1500)", text: $mtu)
                        .keyboardType(.numberPad)
                }

                Section("Tunnel Addressing") {
                    TextField("Local IP", text: $localTunIP)
                        .keyboardType(.decimalPad)
                    TextField("Remote IP", text: $remoteTunIP)
                        .keyboardType(.decimalPad)
                    TextField("DNS Servers", text: $dnsServers)
                        .autocorrectionDisabled()
                }

                Section("Shared 32-Byte Key") {
                    HStack {
                        if let staged = stagedKey {
                            Label("FP: \(KeyStorage.fingerprint(of: staged))", systemImage: "key.fill")
                                .font(.system(.subheadline, design: .monospaced))
                        } else if hasKey, let id = profileID, let fp = KeyStorage.fingerprint(for: id) {
                            Label("FP: \(fp)", systemImage: "checkmark.shield.fill")
                                .font(.system(.subheadline, design: .monospaced))
                        } else {
                            Label("No key configured", systemImage: "exclamationmark.triangle.fill")
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Configure") {
                            showingKeyImport = true
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color("Surface"))
            .toolbarBackground(Color("Surface"), for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .navigationTitle(isNew ? "New Profile" : "Edit Profile")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(!canSave)
                }
            }
            .alert("Cannot save profile", isPresented: Binding(
                get: { saveError != nil },
                set: { if !$0 { saveError = nil } }
            )) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(saveError ?? "")
            }
            .onAppear { loadCurrent() }
            .sheet(isPresented: $showingKeyImport) {
                KeyImportView(stagedKey: $stagedKey)
            }
        }
    }

    private func loadCurrent() {
        guard let id = profileID,
              let profile = profileStore.profiles.first(where: { $0.id == id })
        else { return }
        let c = profile.serverConfig
        name = profile.name
        serverAddress = c.serverAddress
        serverPort = String(c.serverPort)
        localTunIP = c.localTunIP
        remoteTunIP = c.remoteTunIP
        mtu = String(c.mtu)
        deliveryMode = c.deliveryMode
        multipathEnabled = c.multipathEnabled
        dnsServers = c.dnsServers?.joined(separator: ", ") ?? ""
    }

    private func save() {
        let parsedMTU = min(max(UInt16(mtu) ?? 1380, 1280), 1500)
        let dns: [String]? = dnsServers.trimmingCharacters(in: .whitespaces).isEmpty
            ? nil
            : dnsServers.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }

        let config = ServerConfig(
            serverAddress: serverAddress.trimmingCharacters(in: .whitespacesAndNewlines),
            serverPort: UInt16(serverPort) ?? 4433,
            localTunIP: localTunIP,
            remoteTunIP: remoteTunIP,
            mtu: parsedMTU,
            deliveryMode: deliveryMode,
            multipathEnabled: multipathEnabled,
            dnsServers: dns
        )

        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let id = profileID ?? UUID()
        if let key = stagedKey, !KeyStorage.save(key: key, for: id) {
            saveError = "The VPN key could not be saved to Keychain. Check the app's signing and App Group configuration."
            return
        }
        if let existingID = profileID {
            profileStore.update(VPNProfile(id: existingID, name: trimmedName, serverConfig: config))
        } else {
            let p = VPNProfile(id: id, name: trimmedName, serverConfig: config)
            profileStore.add(p)
        }

        if profileStore.selectedID == id {
            Task { try? await vpnManager.updateConfig(config) }
        }
        dismiss()
    }
}
