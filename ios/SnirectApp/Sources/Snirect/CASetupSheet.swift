import SnirectCore
import SwiftUI

struct CASetupSheet: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.dismiss) private var dismiss

    var isBlockedConnect: Bool = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    header

                    if vpn.caTrustStatus == .trusted {
                        trustedBanner
                    } else if isBlockedConnect {
                        blockedConnectNotice
                    }

                    step1Card
                    step2Card
                    step3Card
                    CATroubleshootingFAQSection()
                }
                .padding(.horizontal, 16)
                .padding(.top, 4)
                .padding(.bottom, 20)
            }
            .background(Theme.background)
            .safeAreaInset(edge: .bottom) {
                bottomBar
            }
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                        .fontWeight(.semibold)
                }
            }
        }
        .presentationDragIndicator(.visible)
        .sensoryFeedback(.success, trigger: vpn.caTrustStatus == .trusted)
        .animation(.default, value: vpn.caTrustStatus)
        .animation(.default, value: vpn.certServerURL != nil)
        .onAppear {
            if vpn.caTrustStatus == .unknown {
                Task { await vpn.refreshCATrustStatus() }
            }
        }
    }

    // MARK: - Header

    private var header: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("安装并信任 Root CA")
                .font(.title2.weight(.bold))
                .foregroundStyle(Color.primary)

            statusPill
        }
        .padding(.bottom, 2)
    }

    private var statusPill: some View {
        HStack(spacing: 6) {
            switch vpn.caTrustStatus {
            case .trusted:
                Image(systemName: "checkmark.seal.fill")
                    .font(.caption.weight(.semibold))
                Text("已信任")
                    .font(.caption.weight(.semibold))
            case .untrusted, .notGenerated:
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.semibold))
                Text(vpn.caTrustStatus.displayName)
                    .font(.caption.weight(.semibold))
            case .unknown:
                ProgressView()
                    .controlSize(.mini)
                Text("正在检测")
                    .font(.caption.weight(.semibold))
            }
        }
        .foregroundStyle(statusPillForeground)
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(statusPillBackground, in: Capsule())
    }

    private var statusPillForeground: Color {
        switch vpn.caTrustStatus {
        case .trusted: return Theme.success
        case .untrusted, .notGenerated: return Theme.warning
        case .unknown: return Theme.secondary
        }
    }

    private var statusPillBackground: Color {
        switch vpn.caTrustStatus {
        case .trusted: return Theme.success.opacity(0.14)
        case .untrusted, .notGenerated: return Theme.warning.opacity(0.14)
        case .unknown: return Color(uiColor: .tertiarySystemGroupedBackground)
        }
    }

    // MARK: - Trusted Confirmation

    private var trustedBanner: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "checkmark.seal.fill")
                .font(.title3)
                .foregroundStyle(Theme.success)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 4) {
                Text("Root CA 已受信任")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                Text(isBlockedConnect
                     ? "HTTPS 代理证书已配置完成，点击下方“立即连接”即可启动隧道。"
                     : "HTTPS 代理证书已配置完成，现在可以返回概览连接并正常浏览网页。")
                    .font(.footnote)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(14)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Theme.success.opacity(0.4), lineWidth: 1)
        )
    }

    private var blockedConnectNotice: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.title3)
                .foregroundStyle(Theme.warning)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 4) {
                Text("连接前请先信任 Root CA")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                Text("当前尚未信任 Snirect Root CA，直接启动隧道会导致浏览器和其他应用的 HTTPS 请求失败。请先完成下方安装与信任步骤，或选择下方“仍然连接”。")
                    .font(.footnote)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(14)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Theme.warning.opacity(0.4), lineWidth: 1)
        )
    }

    // MARK: - Step Cards

    private var step1Card: some View {
        stepCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("1. 下载配置描述文件")
                    .font(.headline)
                    .foregroundStyle(Color.primary)

                Text("点击下方按钮，将通过 Safari 下载 Snirect Root CA 配置描述文件。")
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Button {
                    vpn.installRootCA()
                } label: {
                    Label("下载描述文件", systemImage: "arrow.down.circle")
                }
                .buttonStyle(PrimaryButtonStyle())
                .padding(.top, 2)

                if let serverURL = vpn.certServerURL {
                    Divider()
                        .padding(.top, 2)

                    activeServerStrip(url: serverURL)
                }
            }
        }
    }

    private func activeServerStrip(url: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Circle()
                    .fill(Theme.warning)
                    .frame(width: 7, height: 7)
                Text(url)
                    .font(.caption.monospaced())
                    .foregroundStyle(Theme.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 0)
            }

            HStack(spacing: 8) {
                Button {
                    vpn.openCertServerURL()
                } label: {
                    Label("重新打开 Safari", systemImage: "safari")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.accent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(Theme.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(.plain)

                Spacer(minLength: 8)

                Button {
                    vpn.stopCertServer()
                } label: {
                    Text("停止服务")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.danger)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(Theme.danger.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            Text("本地安装服务将在 5 分钟后自动停止")
                .font(.caption2)
                .foregroundStyle(Theme.secondary)
        }
    }

    private var step2Card: some View {
        stepCard {
            VStack(alignment: .leading, spacing: 8) {
                Text("2. 安装描述文件")
                    .font(.headline)
                    .foregroundStyle(Color.primary)

                step2Description
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var step2Description: Text {
        let prefix = Text("打开系统设置，前往 ")
        let path: Text = Text("设置 > 通用 > VPN与设备管理 > Snirect Root CA")
            .fontWeight(.semibold)
            .foregroundStyle(Color.primary)
        let suffix = Text(" 并点击右上角“安装”。")
        return prefix + path + suffix
    }

    private var step3Card: some View {
        stepCard {
            VStack(alignment: .leading, spacing: 8) {
                Text("3. 开启完全信任")
                    .font(.headline)
                    .foregroundStyle(Color.primary)

                step3Description
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var step3Description: Text {
        let prefix = Text("前往 ")
        let path: Text = Text("设置 > 通用 > 关于本机 > 证书信任设置")
            .fontWeight(.semibold)
            .foregroundStyle(Color.primary)
        let suffix = Text("，找到 Snirect Root CA 并开启完全信任开关。")
        return prefix + path + suffix
    }

    private func stepCard<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        content()
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                    .strokeBorder(Color(uiColor: .separator).opacity(0.5), lineWidth: 0.5)
            )
    }

    // MARK: - Bottom Sticky Bar

    private var bottomBar: some View {
        VStack(spacing: 8) {
            if isBlockedConnect && vpn.caTrustStatus == .trusted {
                Button {
                    continueConnect(bypassCATrustCheck: false)
                } label: {
                    Text("立即连接")
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(vpn.isBusy)
            } else {
                Button {
                    Task { await vpn.refreshCATrustStatus() }
                } label: {
                    HStack(spacing: 6) {
                        if vpn.isCheckingCATrust {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .font(.subheadline.weight(.semibold))
                        }
                        Text(vpn.isCheckingCATrust ? "正在检测…" : "重新检测信任状态")
                            .font(.subheadline.weight(.semibold))
                    }
                    .foregroundStyle(Color.primary)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .background(Theme.card, in: Capsule())
                    .overlay(Capsule().strokeBorder(Color(uiColor: .separator), lineWidth: 0.75))
                }
                .buttonStyle(.plain)
                .disabled(vpn.isCheckingCATrust)

                if isBlockedConnect {
                    Button {
                        continueConnect(bypassCATrustCheck: true)
                    } label: {
                        Text("仍然连接")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Theme.secondary)
                            .frame(maxWidth: .infinity, minHeight: 36)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(vpn.isBusy)
                }

                Text("返回应用时将自动检测证书状态")
                    .font(.caption)
                    .foregroundStyle(Theme.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 12)
        .padding(.bottom, 12)
        .background(Theme.background)
        .overlay(alignment: .top) {
            Divider()
        }
    }

    private func continueConnect(bypassCATrustCheck: Bool) {
        vpn.dismissCATrustGuard()
        dismiss()
        if vpn.isConnectedOrTransitioning {
            vpn.reconnect(bypassCATrustCheck: bypassCATrustCheck)
        } else {
            vpn.setVPNEnabled(true, bypassCATrustCheck: bypassCATrustCheck)
        }
    }
}
