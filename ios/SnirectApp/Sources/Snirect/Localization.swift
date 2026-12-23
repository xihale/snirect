import Foundation
import SnirectCore

@MainActor
final class AppLanguageManager: ObservableObject {
    @Published var language: AppLanguage {
        didSet {
            guard language != oldValue else { return }
            AppLanguagePreference.save(language)
        }
    }

    init() {
        self.language = AppLanguagePreference.load()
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
