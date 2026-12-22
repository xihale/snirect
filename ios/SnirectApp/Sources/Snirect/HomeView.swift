import SnirectCore
import SwiftUI

struct HomeView: View {
    @EnvironmentObject private var vpn: VPNManager
    @State private var showCASetup = false

    private var statusColor: Color {
        vpn.isConnected ? Theme.success : Color.primary
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 28) {
                header
                    .padding(.top, 24)

                if vpn.caTrustStatus.needsSetup {
                    CATrustBanner(status: vpn.caTrustStatus) {
                        showCASetup = true
                    }
                }

                if vpn.hasPendingConfigChanges && vpn.isConnected {
                    PendingBanner()
                }

                Button {
                    vpn.toggleVPN()
                } label: {
                    HStack(spacing: 8) {
                        if vpn.isBusy || vpn.isTransitioning {
                            ProgressView().tint(Theme.buttonText)
                        }
                        Text(vpn.isConnectedOrTransitioning ? "断开连接" : "连接")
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
        .sensoryFeedback(.success, trigger: vpn.isConnected)
        .animation(.default, value: vpn.hasPendingConfigChanges)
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
                Image(systemName: vpn.isConnected ? "checkmark.shield.fill" : "shield")
                    .font(.system(size: 44, weight: .regular))
                    .foregroundStyle(statusColor)
            }
            .frame(width: 112, height: 112)
            .accessibilityHidden(true)

            VStack(spacing: 6) {
                Text(vpn.statusLabel)
                    .font(.largeTitle.weight(.bold))
                    .foregroundStyle(Color.primary)
                Text(vpn.isConnected ? vpn.localProxyAddress : "未启用")
                    .font(.subheadline.monospaced())
                    .foregroundStyle(Theme.secondary)
            }
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }

    private var details: some View {
        VStack(spacing: 0) {
            row("本地代理", vpn.isConnected ? vpn.localProxyAddress : "—", mono: true)
            Divider().padding(.leading, 16)
            row("运行时长", vpn.isConnected ? vpn.uptimeText : "—", mono: true)
            Divider().padding(.leading, 16)
            row("上游 DNS", vpn.settings.dnsSummary)
            Divider().padding(.leading, 16)
            row("主机名校验", vpn.settings.checkHostnameMode.displayName)
            Divider().padding(.leading, 16)
            row("IPv6", vpn.settings.ipv6 ? "开启" : "关闭")
            Divider().padding(.leading, 16)
            caStatusRow
        }
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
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
            Text("Root CA")
                .foregroundStyle(Color.primary)
            Spacer(minLength: 12)
            if vpn.caTrustStatus == .trusted {
                Image(systemName: "checkmark.circle.fill")
                    .font(.subheadline)
                    .foregroundStyle(Theme.success)
            }
            Text(vpn.caTrustStatus.displayName)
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
