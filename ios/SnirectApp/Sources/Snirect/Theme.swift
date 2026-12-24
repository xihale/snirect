import SnirectCore
import SwiftUI
import UIKit

/// Contrast-checked palette. Every text colour below is ≥ 4.5:1 on the
/// backgrounds it is used on (systemBackground, systemGroupedBackground,
/// secondarySystemGroupedBackground, tertiarySystemGroupedBackground) in both appearances.
enum Theme {
    private static func dynamic(light: UInt32, dark: UInt32) -> Color {
        Color(uiColor: UIColor { $0.userInterfaceStyle == .dark ? UIColor(hex: dark) : UIColor(hex: light) })
    }

    /// Secondary text. Light #56565A (7.0:1 on #FFF, 6.1:1 on #F2F2F7); dark #AEAEB2 (8.6:1 on #000, 7.3:1 on #1C1C1E, 6.2:1 on #2C2C2E).
    static let secondary = dynamic(light: 0x56565A, dark: 0xAEAEB2)
    /// Link / tint. Light #0A5FD6 (5.9:1 on #FFF); dark #64ACFF (8.6:1 on #1C1C1E).
    static let accent = dynamic(light: 0x0A5FD6, dark: 0x64ACFF)
    /// Success. Light #1B7A34 (5.5:1 on #FFF); dark #32D74B (9.6:1 on #1C1C1E).
    static let success = dynamic(light: 0x1B7A34, dark: 0x32D74B)
    /// Warning. Light #8A5300 (6.2:1 on #FFF); dark #FFB340 (11:1 on #1C1C1E).
    static let warning = dynamic(light: 0x8A5300, dark: 0xFFB340)
    /// Danger. Light #C0201A (5.9:1 on #FFF); dark #FF7A72 (7.4:1 on #1C1C1E).
    static let danger = dynamic(light: 0xC0201A, dark: 0xFF7A72)

    static let background = Color(uiColor: .systemGroupedBackground)
    static let card = Color(uiColor: .secondarySystemGroupedBackground)
    /// Filled primary button: label colour on background colour = 21:1 in both modes.
    static let buttonFill = Color(uiColor: .label)
    static let buttonText = Color(uiColor: .systemBackground)

    static let cardRadius: CGFloat = 14
}

extension CATrustStatus {
    var statusColor: Color {
        switch self {
        case .trusted: return Theme.success
        case .untrusted, .notGenerated: return Theme.warning
        case .unknown: return Theme.secondary
        }
    }
}

extension UIColor {
    convenience init(hex: UInt32) {
        self.init(
            red: CGFloat((hex >> 16) & 0xFF) / 255,
            green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255,
            alpha: 1
        )
    }
}

struct PrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.headline)
            .foregroundStyle(Theme.buttonText)
            .frame(maxWidth: .infinity, minHeight: 52)
            .background(Theme.buttonFill.opacity(configuration.isPressed ? 0.8 : (isEnabled ? 1 : 0.55)),
                        in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
    }
}

struct SecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(Color.primary)
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(Color(uiColor: .tertiarySystemGroupedBackground).opacity(configuration.isPressed ? 0.6 : 1),
                        in: Capsule())
            .overlay(Capsule().strokeBorder(Color(uiColor: .separator), lineWidth: 0.5))
    }
}

/// Section header / footer text with accessible contrast (the system default is too faint in Light Mode).
struct SectionTitle: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).foregroundStyle(Theme.secondary)
    }
}

struct PendingBanner: View {
    @EnvironmentObject private var vpn: VPNManager
    @Environment(\.locale) private var locale

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "arrow.triangle.2.circlepath")
                .foregroundStyle(Theme.warning)
            Text(L10n.string("banner.pending.message", locale: locale))
                .font(.subheadline)
                .foregroundStyle(Color.primary)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(L10n.string("action.reconnect", locale: locale)) { vpn.reconnect() }
                .buttonStyle(SecondaryButtonStyle())
                .disabled(vpn.isBusy)
        }
        .padding(14)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
    }
}

struct CATrustBanner: View {
    @Environment(\.locale) private var locale
    let status: CATrustStatus
    let onSetup: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Theme.warning)
            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.string(
                    status == .notGenerated ? "banner.ca.notConfigured" : "banner.ca.notTrusted",
                    locale: locale
                ))
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.primary)
                Text(L10n.string("banner.ca.subtitle", locale: locale))
                    .font(.caption)
                    .foregroundStyle(Theme.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Button(L10n.string("banner.ca.setup", locale: locale), action: onSetup)
                .buttonStyle(SecondaryButtonStyle())
        }
        .padding(14)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                .strokeBorder(Theme.warning.opacity(0.4), lineWidth: 1)
        )
    }
}

enum AppTab: Hashable { case home, logs, settings }
