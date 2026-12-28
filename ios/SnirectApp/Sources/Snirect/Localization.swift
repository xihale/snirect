import Foundation
import SnirectCore

@MainActor
final class AppLanguageManager: ObservableObject {
    typealias ControlReloader = () -> Void

    private let defaults: UserDefaults?
    private let controlReloader: ControlReloader

    @Published var language: AppLanguage {
        didSet {
            guard language != oldValue else { return }
            AppLanguagePreference.save(language, to: defaults)
            controlReloader()
        }
    }

    init(
        defaults: UserDefaults? = nil,
        controlReloader: @escaping ControlReloader = { TunnelControlReloader.reloadTunnelControl() }
    ) {
        self.defaults = defaults
        self.controlReloader = controlReloader
        self.language = AppLanguagePreference.load(from: defaults)
    }

    var locale: Locale {
        language.resolvedLocale
    }
}

enum L10n {
    static func string(_ key: String, locale: Locale = AppLanguagePreference.resolvedLocale) -> String {
        SnirectLocalization.string(key, bundle: .module, locale: locale)
    }

    static func format(
        _ key: String,
        locale: Locale = AppLanguagePreference.resolvedLocale,
        _ arguments: CVarArg...
    ) -> String {
        let template = string(key, locale: locale)
        return String(format: template, locale: locale, arguments: arguments)
    }
}
