import SnirectCore
import SwiftUI

struct CATroubleshootingFAQItem: Identifiable, Equatable {
    let id: String
    let question: String
    let answer: String

    static let all: [CATroubleshootingFAQItem] = [
        CATroubleshootingFAQItem(
            id: "why-root-ca",
            question: "为什么 Snirect 需要安装 Root CA？",
            answer: "Snirect 通过本地代理改写 SNI 以恢复受限网站的正常访问，因此需要由本地生成的 Root CA 为目标域名动态签发证书。该根证书仅在你的设备本地生成并保存，不会上传到任何服务器；安装并信任后，Safari 及其他应用才能正常建立 HTTPS 连接。"
        ),
        CATroubleshootingFAQItem(
            id: "profile-not-in-settings",
            question: "下载描述文件后，在系统“设置”里找不到怎么办？",
            answer: "请确认是通过系统自带的 Safari 打开下载链接（部分第三方浏览器不会触发系统描述文件下载），并在弹出提示时点击“允许”。下载完成后，前往“设置 > 通用 > VPN与设备管理”查看“已下载的描述文件”；如果仍未出现，可返回安装向导点击“下载描述文件”重新触发，或先停止本地安装服务后再重试（服务会在 5 分钟后自动关闭）。"
        ),
        CATroubleshootingFAQItem(
            id: "https-fails-without-full-trust",
            question: "已经安装了描述文件，为什么访问 HTTPS 仍然失败或提示不受信任？",
            answer: "在 iOS 上安装描述文件只是第一步，系统默认不会自动启用根证书信任。请务必前往“设置 > 通用 > 关于本机 > 证书信任设置”，找到“Snirect Root CA”并手动开启“针对根证书启用完全信任”开关。完成后返回 Snirect 点击“重新检测信任状态”确认变为“已信任”；若曾重复安装过旧证书，建议先在“VPN与设备管理”中移除旧描述文件后重新下载安装。"
        ),
        CATroubleshootingFAQItem(
            id: "certificate-pinned-apps",
            question: "为什么部分 App 在开启代理后仍无法联网或提示证书错误？",
            answer: "部分银行、支付或第三方应用启用了证书固定（Certificate Pinning / SSL Pinning），会拒绝除内置证书以外的所有代理证书，这是应用自身的安全机制所致。遇到此类应用时，可在不需要 Snirect 时临时断开连接，或改用 Safari 网页版访问相关服务。"
        ),
    ]
}

struct CATroubleshootingFAQSection: View {
    @State private var expandedIDs: Set<String> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("常见问题")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Theme.secondary)
                .padding(.horizontal, 4)

            VStack(spacing: 0) {
                ForEach(Array(CATroubleshootingFAQItem.all.enumerated()), id: \.element.id) { index, item in
                    let isExpanded = expandedIDs.contains(item.id)

                    VStack(alignment: .leading, spacing: 0) {
                        Button {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                if isExpanded {
                                    expandedIDs.remove(item.id)
                                } else {
                                    expandedIDs.insert(item.id)
                                }
                            }
                        } label: {
                            HStack(alignment: .center, spacing: 12) {
                                Text(item.question)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(Color.primary)
                                    .multilineTextAlignment(.leading)
                                    .frame(maxWidth: .infinity, alignment: .leading)

                                Image(systemName: "chevron.right")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(Theme.secondary)
                                    .rotationEffect(.degrees(isExpanded ? 90 : 0))
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 14)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(isExpanded ? .isSelected : [])

                        if isExpanded {
                            Text(item.answer)
                                .font(.footnote)
                                .foregroundStyle(Theme.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.horizontal, 16)
                                .padding(.bottom, 14)
                                .transition(.opacity)
                        }
                    }

                    if index < CATroubleshootingFAQItem.all.count - 1 {
                        Divider().padding(.leading, 16)
                    }
                }
            }
            .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                    .strokeBorder(Color(uiColor: .separator).opacity(0.5), lineWidth: 0.5)
            )
        }
    }
}

struct CertificateHelpView: View {
    @EnvironmentObject private var vpn: VPNManager
    @State private var showCASetup = false

    private var statusColor: Color {
        switch vpn.caTrustStatus {
        case .trusted: return Theme.success
        case .untrusted, .notGenerated: return Theme.warning
        case .unknown: return Theme.secondary
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                statusCard
                CATroubleshootingFAQSection()
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 28)
        }
        .background(Theme.background)
        .navigationTitle("证书帮助")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showCASetup) {
            CASetupSheet()
        }
        .onAppear {
            if vpn.caTrustStatus == .unknown {
                Task { await vpn.refreshCATrustStatus() }
            }
        }
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: vpn.caTrustStatus == .trusted ? "checkmark.seal.fill" : "exclamationmark.shield.fill")
                    .font(.title3)
                    .foregroundStyle(statusColor)

                VStack(alignment: .leading, spacing: 2) {
                    Text("Root CA 状态：\(vpn.caTrustStatus.displayName)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color.primary)
                    Text(vpn.caTrustStatus == .trusted
                         ? "根证书已安装并开启完全信任。"
                         : "请按安装向导完成描述文件安装并开启完全信任。")
                        .font(.footnote)
                        .foregroundStyle(Theme.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            HStack(spacing: 10) {
                Button("安装向导") {
                    showCASetup = true
                }
                .buttonStyle(SecondaryButtonStyle())

                Button {
                    Task { await vpn.refreshCATrustStatus() }
                } label: {
                    HStack(spacing: 6) {
                        if vpn.isCheckingCATrust {
                            ProgressView()
                                .controlSize(.mini)
                        }
                        Text(vpn.isCheckingCATrust ? "正在检测…" : "重新检测信任状态")
                    }
                }
                .buttonStyle(SecondaryButtonStyle())
                .disabled(vpn.isCheckingCATrust)
            }
        }
        .padding(16)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Color(uiColor: .separator).opacity(0.5), lineWidth: 0.5)
        )
    }
}
