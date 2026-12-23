import SnirectCore
import SwiftUI

struct CASetupSheet: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale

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
                    Button(L10n.string("action.done", locale: locale)) { dismiss() }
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
            Text(L10n.string("caSetup.title", locale: locale))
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
                Text(vpn.caTrustStatus.displayName(locale: locale))
                    .font(.caption.weight(.semibold))
            case .untrusted, .notGenerated:
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.semibold))
                Text(vpn.caTrustStatus.displayName(locale: locale))
                    .font(.caption.weight(.semibold))
            case .unknown:
                ProgressView()
                    .controlSize(.mini)
                Text(L10n.string("caSetup.status.checking", locale: locale))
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
                Text(L10n.string("caSetup.trusted.title", locale: locale))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                Text(L10n.string(
                    isBlockedConnect ? "caSetup.trusted.subtitleBlocked" : "caSetup.trusted.subtitle",
                    locale: locale
                ))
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
                Text(L10n.string("caSetup.blocked.title", locale: locale))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                Text(L10n.string("caSetup.blocked.subtitle", locale: locale))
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
                Text(L10n.string("caSetup.step1.title", locale: locale))
                    .font(.headline)
                    .foregroundStyle(Color.primary)

                Text(L10n.string("caSetup.step1.description", locale: locale))
                    .font(.subheadline)
                    .foregroundStyle(Theme.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Button {
                    vpn.installRootCA()
                } label: {
                    Label(L10n.string("caSetup.step1.download", locale: locale), systemImage: "arrow.down.circle")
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
                    Label(L10n.string("caSetup.server.reopenSafari", locale: locale), systemImage: "safari")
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
                    Text(L10n.string("caSetup.server.stop", locale: locale))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.danger)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(Theme.danger.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            Text(L10n.string("caSetup.server.autoStop", locale: locale))
                .font(.caption2)
                .foregroundStyle(Theme.secondary)
        }
    }

    private var step2Card: some View {
        stepCard {
            VStack(alignment: .leading, spacing: 8) {
                Text(L10n.string("caSetup.step2.title", locale: locale))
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
        let prefix = Text(L10n.string("caSetup.step2.prefix", locale: locale))
        let path: Text = Text(L10n.string("caSetup.step2.path", locale: locale))
            .fontWeight(.semibold)
            .foregroundStyle(Color.primary)
        let suffix = Text(L10n.string("caSetup.step2.suffix", locale: locale))
        return prefix + path + suffix
    }

    private var step3Card: some View {
        stepCard {
            VStack(alignment: .leading, spacing: 8) {
                Text(L10n.string("caSetup.step3.title", locale: locale))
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
        let prefix = Text(L10n.string("caSetup.step3.prefix", locale: locale))
        let path: Text = Text(L10n.string("caSetup.step3.path", locale: locale))
            .fontWeight(.semibold)
            .foregroundStyle(Color.primary)
        let suffix = Text(L10n.string("caSetup.step3.suffix", locale: locale))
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
                    Text(L10n.string("caSetup.bottom.connectNow", locale: locale))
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
                        Text(L10n.string(
                            vpn.isCheckingCATrust ? "caSetup.bottom.checking" : "caSetup.bottom.recheck",
                            locale: locale
                        ))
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
                        Text(L10n.string("caSetup.bottom.connectAnyway", locale: locale))
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(Theme.secondary)
                            .frame(maxWidth: .infinity, minHeight: 36)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(vpn.isBusy)
                }

                Text(L10n.string("caSetup.bottom.autoCheckHint", locale: locale))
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
