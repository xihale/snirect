import SnirectCore
import SwiftUI

struct HomeView: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    var onViewLogs: () -> Void = {}
    @State private var showCASetup = false

    private var statusColor: Color {
        if vpn.isProxyHealthy {
            return Theme.success
        }
        if vpn.isProxyDegraded {
            return Theme.warning
        }
        if vpn.hasTunnelError {
            return Theme.danger
        }
        if vpn.isConnected {
            return Theme.secondary
        }
        return Color.primary
    }

    private var shieldSymbol: String {
        if vpn.isProxyHealthy {
            return "checkmark.shield.fill"
        }
        if vpn.isProxyDegraded || vpn.hasTunnelError {
            return "exclamationmark.shield.fill"
        }
        return "shield"
    }

    private var statusSubtitle: String {
        if vpn.isProxyHealthy {
            return vpn.localProxyAddress
        }
        if vpn.isProxyDegraded {
            if !vpn.proxyStatus.addr.isEmpty || vpn.proxyStatus.port > 0 {
                return L10n.format("home.status.proxyStoppedWithAddr", locale: locale, vpn.localProxyAddress)
            }
            return L10n.string("home.status.proxyStopped", locale: locale)
        }
        if vpn.hasTunnelError {
            return L10n.string("home.status.tunnelDisconnected", locale: locale)
        }
        if vpn.isConnected {
            return L10n.string("home.status.checkingProxy", locale: locale)
        }
        return L10n.string("home.status.disabled", locale: locale)
    }

    var body: some View {
        let healthIssue = vpn.tunnelHealthIssue(locale: locale)
        ScrollView {
            VStack(spacing: 24) {
                header
                    .padding(.top, 24)

                if let issue = healthIssue {
                    TunnelHealthBanner(issue: issue, onViewLogs: onViewLogs)
                }

                if vpn.caTrustStatus.needsSetup {
                    CATrustBanner(status: vpn.caTrustStatus) {
                        showCASetup = true
                    }
                }

                if healthIssue == nil && vpn.hasPendingConfigChanges && vpn.isConnected {
                    PendingBanner()
                }

                Button {
                    vpn.toggleVPN()
                } label: {
                    HStack(spacing: 8) {
                        if vpn.isBusy || vpn.isTransitioning {
                            ProgressView().tint(Theme.buttonText)
                        }
                        Text(L10n.string(
                            vpn.isConnectedOrTransitioning ? "action.disconnect" : "action.connect",
                            locale: locale
                        ))
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(vpn.isBusy || vpn.vpnStatus == .disconnecting)

                details
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 32)
        }
        .background(Theme.background)
        .navigationTitle("Snirect")
        .navigationBarTitleDisplayMode(.inline)
        .sensoryFeedback(.success, trigger: vpn.isProxyHealthy)
        .animation(.default, value: vpn.hasPendingConfigChanges)
        .animation(.default, value: healthIssue)
        .animation(.default, value: vpn.caTrustStatus)
        .sheet(isPresented: $showCASetup) {
            CASetupSheet()
        }
    }

    private var header: some View {
        VStack(spacing: 14) {
            ZStack {
                Circle().fill(Theme.card)
                Circle().strokeBorder(Color(uiColor: .separator), lineWidth: 0.5)
                Image(systemName: shieldSymbol)
                    .font(.system(size: 44, weight: .regular))
                    .foregroundStyle(statusColor)
            }
            .frame(width: 112, height: 112)
            .accessibilityHidden(true)

            VStack(spacing: 6) {
                Text(vpn.statusLabel(locale: locale))
                    .font(.largeTitle.weight(.bold))
                    .foregroundStyle(Color.primary)
                Text(statusSubtitle)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(Theme.secondary)
            }
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }

    private var details: some View {
        VStack(spacing: 0) {
            row(L10n.string("home.detail.localProxy", locale: locale), vpn.isProxyHealthy ? vpn.localProxyAddress : "—", mono: true)
            Divider().padding(.leading, 16)
            uptimeRow
            Divider().padding(.leading, 16)
            row(L10n.string("home.detail.upstreamDNS", locale: locale), vpn.settings.dnsSummary(locale: locale))
            Divider().padding(.leading, 16)
            row(L10n.string("home.detail.hostnameCheck", locale: locale), vpn.settings.checkHostnameMode.displayName(locale: locale))
            Divider().padding(.leading, 16)
            row("IPv6", L10n.string(vpn.settings.ipv6 ? "common.on" : "common.off", locale: locale))
            Divider().padding(.leading, 16)
            caStatusRow
        }
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
    }

    @ViewBuilder
    private var uptimeRow: some View {
        let label = L10n.string("home.detail.uptime", locale: locale)
        if vpn.isProxyHealthy {
            TimelineView(.periodic(from: .now, by: 1.0)) { context in
                row(label, vpn.uptimeText(at: context.date), mono: true)
            }
        } else {
            row(label, "—", mono: true)
        }
    }

    @ViewBuilder
    private var caStatusRow: some View {
        if vpn.caTrustStatus.needsSetup {
            Button {
                showCASetup = true
            } label: {
                caStatusRowContent(showChevron: true)
            }
            .buttonStyle(.plain)
        } else {
            caStatusRowContent(showChevron: false)
        }
    }

    private func caStatusRowContent(showChevron: Bool) -> some View {
        HStack(spacing: 6) {
            Text(L10n.string("home.detail.rootCA", locale: locale))
                .foregroundStyle(Color.primary)
            Spacer(minLength: 12)
            if vpn.caTrustStatus == .trusted {
                Image(systemName: "checkmark.circle.fill")
                    .font(.subheadline)
                    .foregroundStyle(Theme.success)
            }
            Text(vpn.caTrustStatus.displayName(locale: locale))
                .font(.body)
                .foregroundStyle(caTrustColor)
                .lineLimit(1)
            if showChevron {
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Theme.secondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
        .contentShape(Rectangle())
    }

    private var caTrustColor: Color {
        switch vpn.caTrustStatus {
        case .trusted: return Theme.success
        case .untrusted, .notGenerated: return Theme.warning
        case .unknown: return Theme.secondary
        }
    }

    private func row(_ title: String, _ value: String, mono: Bool = false) -> some View {
        HStack {
            Text(title).foregroundStyle(Color.primary)
            Spacer(minLength: 12)
            Text(value)
                .font(mono ? .body.monospacedDigit() : .body)
                .foregroundStyle(Theme.secondary)
                .lineLimit(1)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
    }
}

private struct TunnelHealthBanner: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale
    let issue: TunnelHealthIssue
    let onViewLogs: () -> Void

    private var tint: Color {
        issue.isDegraded ? Theme.warning : Theme.danger
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                Circle()
                    .fill(tint.opacity(0.15))
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(tint)
            }
            .frame(width: 32, height: 32)
            .padding(.top, 2)
            .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 6) {
                Text(issue.title)
                    .font(.headline)
                    .foregroundStyle(Color.primary)
                Text(issue.detail)
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 10) {
                    Button(L10n.string("action.retryConnect", locale: locale)) {
                        vpn.reconnect()
                    }
                    .buttonStyle(SecondaryButtonStyle())
                    .disabled(vpn.isBusy)

                    Button(L10n.string("action.viewLogs", locale: locale)) {
                        onViewLogs()
                    }
                    .buttonStyle(SecondaryButtonStyle())
                }
                .padding(.top, 6)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(16)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
    }
}
