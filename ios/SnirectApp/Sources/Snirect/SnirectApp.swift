import SnirectCore
import SwiftUI

@main
struct SnirectApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var vpnManager = VPNManager()
    @StateObject private var languageManager = AppLanguageManager()

    init() {
        Task.detached(priority: .utility) {
            SnirectCoreBridge.configureSharedDataDir()
        }
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpnManager)
                .environmentObject(languageManager)
                .environment(\.locale, languageManager.locale)
        }
        .onChange(of: scenePhase, initial: true) { _, newPhase in
            vpnManager.setSceneActive(newPhase == .active)
        }
    }
}
