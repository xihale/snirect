import Foundation

public enum AppLanguage: String, CaseIterable, Identifiable, Sendable {
    case system = "system"
    case english = "en"
    case simplifiedChinese = "zh-Hans"

    public var id: String { rawValue }

    /// Explicit locale override when a specific language is selected, or `nil` when following system settings.
    public var localeOverride: Locale? {
        switch self {
        case .system:
            return nil
        case .english:
            return Locale(identifier: "en")
        case .simplifiedChinese:
            return Locale(identifier: "zh-Hans")
        }
    }

    /// Effective locale used for view environment injection and string resolution.
    public var resolvedLocale: Locale {
        localeOverride ?? .autoupdatingCurrent
    }

    public var displayName: String {
        displayName(locale: AppLanguagePreference.resolvedLocale)
    }

    public func displayName(locale: Locale) -> String {
        switch self {
        case .system:
            return CoreL10n.string("language.system", locale: locale)
        case .english:
            return "English"
        case .simplifiedChinese:
            return "简体中文"
        }
    }
}

public enum AppLanguagePreference {
    public static let storageKey = "snirect.appLanguage.v1"

    public static func load(from defaults: UserDefaults = .standard) -> AppLanguage {
        guard let raw = defaults.string(forKey: storageKey),
              let language = AppLanguage(rawValue: raw)
        else {
            return .system
        }
        return language
    }

    public static func save(_ language: AppLanguage, to defaults: UserDefaults = .standard) {
        defaults.set(language.rawValue, forKey: storageKey)
    }

    public static var current: AppLanguage {
        load()
    }

    public static var resolvedLocale: Locale {
        current.resolvedLocale
    }
}

public enum SnirectLocalization {
    public static func string(
        _ key: String,
        bundle: Bundle,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> String {
        let preferred = preferredLocalization(in: bundle, for: locale)
        if let path = bundle.path(forResource: preferred, ofType: "lproj"),
           let lprojBundle = Bundle(path: path)
        {
            let value = lprojBundle.localizedString(forKey: key, value: nil, table: nil)
            if value != key {
                return value
            }
        }

        if preferred != "en",
           let enPath = bundle.path(forResource: "en", ofType: "lproj"),
           let enBundle = Bundle(path: enPath)
        {
            let value = enBundle.localizedString(forKey: key, value: nil, table: nil)
            if value != key {
                return value
            }
        }

        let resource = LocalizedStringResource(
            String.LocalizationValue(key),
            locale: locale,
            bundle: .atURL(bundle.bundleURL)
        )
        return String(localized: resource)
    }

    public static func format(
        _ key: String,
        bundle: Bundle,
        locale: Locale = AppLanguagePreference.resolvedLocale,
        _ arguments: CVarArg...
    ) -> String {
        let template = string(key, bundle: bundle, locale: locale)
        return String(format: template, locale: locale, arguments: arguments)
    }

    private static func preferredLocalization(in bundle: Bundle, for locale: Locale) -> String {
        let available = bundle.localizations.filter { $0 != "Base" }
        let preferences: [String]
        if locale == .autoupdatingCurrent {
            preferences = Locale.preferredLanguages.isEmpty ? [Locale.current.identifier] : Locale.preferredLanguages
        } else {
            preferences = [locale.identifier]
        }

        if !available.isEmpty,
           let matched = Bundle.preferredLocalizations(from: available, forPreferences: preferences).first
        {
            return matched
        }

        let lower = (preferences.first ?? locale.identifier).lowercased()
        if lower.hasPrefix("zh-hans")
            || lower.hasPrefix("zh_hans")
            || lower.hasPrefix("zh-cn")
            || lower.hasPrefix("zh_cn")
            || lower == "zh"
        {
            return "zh-Hans"
        }
        return "en"
    }
}

enum CoreL10n {
    static func string(_ key: String, locale: Locale = AppLanguagePreference.resolvedLocale) -> String {
        SnirectLocalization.string(key, bundle: .module, locale: locale)
    }

    static func format(
        _ key: String,
        locale: Locale = AppLanguagePreference.resolvedLocale,
        _ arguments: CVarArg...
    ) -> String {
        let template = string(key, bundle: .module, locale: locale)
        return String(format: template, locale: locale, arguments: arguments)
    }
}
