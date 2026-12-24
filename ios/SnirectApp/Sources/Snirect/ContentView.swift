import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    @State private var tab: AppTab = .home

    var body: some View {
        TabView(selection: $tab) {
            NavigationStack { HomeView(onViewLogs: openLogs) }
                .tabItem { Label(L10n.string("tab.overview", locale: locale), systemImage: "shield") }
                .tag(AppTab.home)
            NavigationStack { LogsView() }
                .tabItem { Label(L10n.string("tab.logs", locale: locale), systemImage: "list.bullet.rectangle") }
                .tag(AppTab.logs)
            NavigationStack { SettingsView() }
                .tabItem { Label(L10n.string("tab.settings", locale: locale), systemImage: "gearshape") }
                .tag(AppTab.settings)
        }
        .tint(Theme.accent)
        .onChange(of: tab, initial: true) { _, newTab in
            vpn.setLogsVisible(newTab == .logs)
        }
        .alert(L10n.string("alert.error.title", locale: locale), isPresented: Binding(
            get: { vpn.activeError != nil },
            set: { if !$0 { vpn.clearError() } }
        )) {
            if vpn.activeError?.supportsRetryConnect == true {
                Button(L10n.string("action.retryConnect", locale: locale)) {
                    vpn.clearError()
                    vpn.reconnect()
                }
            }
            Button(L10n.string("action.viewLogs", locale: locale)) {
                vpn.clearError()
                openLogs()
            }
            Button(L10n.string("action.ok", locale: locale), role: .cancel) {}
        } message: {
            Text(vpn.errorMessage(locale: locale) ?? "")
        }
        .sheet(isPresented: $vpn.isShowingCATrustGuard) {
            CASetupSheet(isBlockedConnect: true)
        }
    }

    private func openLogs() {
        if tab == .logs {
            Task { await vpn.refreshStatusAndLogs() }
        } else {
            tab = .logs
        }
    }
}
