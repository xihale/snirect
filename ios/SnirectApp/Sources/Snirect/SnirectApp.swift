import SnirectCore
import SwiftUI

@main
struct SnirectApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var vpnManager = VPNManager()

    init() {
        SnirectCoreBridge.configureSharedDataDir()
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpnManager)
        }
        .onChange(of: scenePhase, initial: true) { _, newPhase in
            vpnManager.setSceneActive(newPhase == .active)
        }
    }
}
