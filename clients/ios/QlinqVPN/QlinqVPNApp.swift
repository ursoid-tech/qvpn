import SwiftUI

@main
struct QlinqVPNApp: App {
    @StateObject private var vpnManager = VPNManager()
    @StateObject private var profileStore = ProfileStore()

    var body: some Scene {
        WindowGroup {
            ProfileListView(profileStore: profileStore)
                .environmentObject(vpnManager)
                .task {
                    try? await vpnManager.loadOrCreate()
                }
        }
    }
}
