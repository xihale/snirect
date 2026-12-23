import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var vpn: VPNManager
    @State private var tab: AppTab = .home

    var body: some View {
        TabView(selection: $tab) {
            NavigationStack { HomeView(onViewLogs: openLogs) }
                .tabItem { Label("概览", systemImage: "shield") }
                .tag(AppTab.home)
            NavigationStack { LogsView() }
                .tabItem { Label("日志", systemImage: "list.bullet.rectangle") }
                .tag(AppTab.logs)
            NavigationStack { SettingsView() }
                .tabItem { Label("设置", systemImage: "gearshape") }
                .tag(AppTab.settings)
        }
        .tint(Theme.accent)
        .onChange(of: tab, initial: true) { _, newTab in
            vpn.setLogsVisible(newTab == .logs)
        }
        .alert("出错了", isPresented: Binding(
            get: { vpn.errorMessage != nil },
            set: { if !$0 { vpn.clearError() } }
        )) {
            Button("重试连接") {
                vpn.clearError()
                vpn.reconnect()
            }
            Button("查看日志") {
                vpn.clearError()
                openLogs()
            }
            Button("好", role: .cancel) {}
        } message: {
            Text(vpn.errorMessage ?? "")
        }
        .sheet(isPresented: $vpn.isShowingCATrustGuard) {
            CASetupSheet(isBlockedConnect: true)
        }
    }

    private func openLogs() {
        tab = .logs
        Task { await vpn.refreshStatusAndLogs() }
    }
}
