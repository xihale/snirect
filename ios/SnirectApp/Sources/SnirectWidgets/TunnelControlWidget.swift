import AppIntents
import Foundation
import SnirectCore
import SwiftUI
import WidgetKit

enum WidgetsL10n {
    static func string(_ key: String, locale: Locale = AppLanguagePreference.resolvedLocale) -> String {
        SnirectLocalization.string(key, bundle: .module, locale: locale)
    }
}

@available(iOS 18.0, *)
struct TunnelControlValueProvider: ControlValueProvider {
    var previewValue: Bool { false }

    func currentValue() async throws -> Bool {
        let state = await TunnelController.shared.currentState()
        return state.isActive
    }
}

@available(iOS 18.0, *)
struct SetTunnelEnabledControlIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Toggle Snirect"
    static var description = IntentDescription("Start or stop the Snirect proxy tunnel.")
    static var openAppWhenRun: Bool = false

    @Parameter(title: "Running")
    var value: Bool

    init() {}

    init(value: Bool) {
        self.value = value
    }

    func perform() async throws -> some IntentResult {
        _ = try await TunnelController.shared.setEnabled(value)
        return .result()
    }
}

@available(iOS 18.0, *)
struct TunnelControlWidget: ControlWidget {
    static let kind = SnirectConstants.tunnelControlWidgetKind

    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(
            kind: Self.kind,
            provider: TunnelControlValueProvider()
        ) { isRunning in
            ControlWidgetToggle(
                "Snirect",
                isOn: isRunning,
                action: SetTunnelEnabledControlIntent()
            ) { isOn in
                Label(
                    isOn
                        ? WidgetsL10n.string("control.state.on")
                        : WidgetsL10n.string("control.state.off"),
                    systemImage: isOn ? "checkmark.shield.fill" : "shield"
                )
            }
        }
        .displayName("Snirect")
        .description("Toggle the Snirect proxy tunnel.")
    }
}
