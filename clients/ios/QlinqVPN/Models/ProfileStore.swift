import Combine
import Foundation

@MainActor
final class ProfileStore: ObservableObject {
    @Published private(set) var profiles: [VPNProfile] = []
    @Published private(set) var selectedID: UUID?

    var selectedProfile: VPNProfile? {
        guard let selectedID else { return nil }
        return profiles.first(where: { $0.id == selectedID })
    }

    init() {
        profiles = VPNProfile.loadAll()
        selectedID = VPNProfile.loadSelectedID() ?? profiles.first?.id
        if let selectedID {
            VPNProfile.saveSelectedID(selectedID)
        }
    }

    func add(_ profile: VPNProfile) {
        profiles.append(profile)
        VPNProfile.saveAll(profiles)
        if selectedID == nil {
            select(profile.id)
        }
    }

    func update(_ profile: VPNProfile) {
        guard let idx = profiles.firstIndex(where: { $0.id == profile.id }) else { return }
        profiles[idx] = profile
        VPNProfile.saveAll(profiles)
    }

    func delete(_ profile: VPNProfile, stopping tunnelManager: VPNManager? = nil) {
        let isLastProfile = profiles.count <= 1 && profiles.contains(where: { $0.id == profile.id })
        if let tunnelManager {
            let active: Bool = switch tunnelManager.status {
            case .connected, .connecting, .reasserting: true
            default: false
            }
            let matchesRunning = tunnelManager.connectedProfileID == profile.id
                || (tunnelManager.connectedProfileID == nil && selectedID == profile.id)
            if active && (matchesRunning || isLastProfile) {
                tunnelManager.disconnect()
            }
        }
        profiles.removeAll { $0.id == profile.id }
        KeyStorage.delete(for: profile.id)
        VPNProfile.saveAll(profiles)
        if selectedID == profile.id {
            select(profiles.first?.id)
        }
    }

    func select(_ id: UUID?) {
        selectedID = id
        VPNProfile.saveSelectedID(id)
    }

    func markConnected(_ id: UUID) {
        guard let idx = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[idx].lastConnected = Date()
        VPNProfile.saveAll(profiles)
    }
}
