import Foundation

public enum CheckHostnameMode: String, CaseIterable, Codable, Identifiable, Sendable {
    case strict
    case loose
    case off

    public var id: String { rawValue }

    public var displayName: String {
        displayName(locale: AppLanguagePreference.resolvedLocale)
    }

    public func displayName(locale: Locale) -> String {
        switch self {
        case .strict: return CoreL10n.string("hostnameMode.strict.name", locale: locale)
        case .loose: return CoreL10n.string("hostnameMode.loose.name", locale: locale)
        case .off: return CoreL10n.string("hostnameMode.off.name", locale: locale)
        }
    }

    public var subtitle: String {
        subtitle(locale: AppLanguagePreference.resolvedLocale)
    }

    public func subtitle(locale: Locale) -> String {
        switch self {
        case .strict: return CoreL10n.string("hostnameMode.strict.subtitle", locale: locale)
        case .loose: return CoreL10n.string("hostnameMode.loose.subtitle", locale: locale)
        case .off: return CoreL10n.string("hostnameMode.off.subtitle", locale: locale)
        }
    }
}

public enum CoreLogLevel: String, CaseIterable, Codable, Identifiable, Sendable {
    case debug
    case info
    case warn
    case error

    public var id: String { rawValue }

    public var displayName: String {
        rawValue.uppercased()
    }
}

public struct DNSPreset: Identifiable, Sendable {
    public let id: String
    private let nameKey: String
    private let subtitleKey: String
    public let nameservers: [String]
    public let bootstrapDNS: [String]

    public var name: String {
        name(locale: AppLanguagePreference.resolvedLocale)
    }

    public func name(locale: Locale) -> String {
        CoreL10n.string(nameKey, locale: locale)
    }

    public var subtitle: String {
        subtitle(locale: AppLanguagePreference.resolvedLocale)
    }

    public func subtitle(locale: Locale) -> String {
        CoreL10n.string(subtitleKey, locale: locale)
    }

    public static let all: [DNSPreset] = [
        DNSPreset(
            id: "default",
            nameKey: "dnsPreset.default.name",
            subtitleKey: "dnsPreset.default.subtitle",
            nameservers: SnirectSettings.defaultNameservers,
            bootstrapDNS: SnirectSettings.defaultBootstrapDNS
        ),
        DNSPreset(
            id: "alidns",
            nameKey: "dnsPreset.alidns.name",
            subtitleKey: "dnsPreset.alidns.subtitle",
            nameservers: ["https://dns.alidns.com/dns-query", "tls://223.5.5.5"],
            bootstrapDNS: ["tls://223.5.5.5"]
        ),
        DNSPreset(
            id: "dnspod",
            nameKey: "dnsPreset.dnspod.name",
            subtitleKey: "dnsPreset.dnspod.subtitle",
            nameservers: ["https://doh.pub/dns-query", "tls://1.12.12.12"],
            bootstrapDNS: ["119.29.29.29"]
        ),
        DNSPreset(
            id: "cloudflare",
            nameKey: "dnsPreset.cloudflare.name",
            subtitleKey: "dnsPreset.cloudflare.subtitle",
            nameservers: ["https://cloudflare-dns.com/dns-query", "tls://1.1.1.1"],
            bootstrapDNS: ["1.1.1.1"]
        ),
    ]
}

public struct SnirectSettings: Codable, Equatable, Sendable {
    public static let defaultNameservers = [
        "https://dnschina1.soraharu.com/dns-query",
        "tls://223.5.5.5",
    ]
    public static let defaultBootstrapDNS = [
        "tls://223.5.5.5",
    ]
    public static let loopbackBypassEntries = [
        "127.0.0.1",
        "localhost",
    ]
    public static let lanBypassEntries = [
        "*.local",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ]

    public var nameservers: [String]
    public var bootstrapDNS: [String]
    public var checkHostname: String
    public var ipv6: Bool
    public var logLevel: String
    public var port: Int
    public var bypassDomains: [String]
    public var bypassLAN: Bool
    public var customRulesJSON: String
    public var excludeDomains: [String]
    public var ruleUpdateURLs: [String]

    enum CodingKeys: String, CodingKey {
        case nameservers
        case bootstrapDNS = "bootstrap_dns"
        case checkHostname = "check_hostname"
        case ipv6
        case logLevel = "log_level"
        case port
        case bypassDomains = "bypass_domains"
        case bypassLAN = "bypass_lan"
        case customRulesJSON = "custom_rules_json"
        case excludeDomains = "exclude_domains"
        case ruleUpdateURLs = "rule_update_urls"
    }

    public init(
        nameservers: [String] = SnirectSettings.defaultNameservers,
        bootstrapDNS: [String] = SnirectSettings.defaultBootstrapDNS,
        checkHostname: String = CheckHostnameMode.loose.rawValue,
        ipv6: Bool = false,
        logLevel: String = CoreLogLevel.info.rawValue,
        port: Int = 0,
        bypassDomains: [String] = [],
        bypassLAN: Bool = true,
        customRulesJSON: String = "",
        excludeDomains: [String] = [],
        ruleUpdateURLs: [String] = []
    ) {
        self.nameservers = nameservers
        self.bootstrapDNS = bootstrapDNS
        self.checkHostname = checkHostname
        self.ipv6 = ipv6
        self.logLevel = logLevel
        self.port = port
        self.bypassDomains = bypassDomains
        self.bypassLAN = bypassLAN
        self.customRulesJSON = customRulesJSON
        self.excludeDomains = excludeDomains
        self.ruleUpdateURLs = ruleUpdateURLs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        nameservers = try c.decodeIfPresent([String].self, forKey: .nameservers) ?? Self.defaultNameservers
        bootstrapDNS = try c.decodeIfPresent([String].self, forKey: .bootstrapDNS) ?? Self.defaultBootstrapDNS
        checkHostname = try c.decodeIfPresent(String.self, forKey: .checkHostname) ?? CheckHostnameMode.loose.rawValue
        ipv6 = try c.decodeIfPresent(Bool.self, forKey: .ipv6) ?? false
        logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? CoreLogLevel.info.rawValue
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
        bypassDomains = try c.decodeIfPresent([String].self, forKey: .bypassDomains) ?? []
        bypassLAN = try c.decodeIfPresent(Bool.self, forKey: .bypassLAN) ?? true
        customRulesJSON = try c.decodeIfPresent(String.self, forKey: .customRulesJSON) ?? ""
        excludeDomains = try c.decodeIfPresent([String].self, forKey: .excludeDomains) ?? []
        ruleUpdateURLs = try c.decodeIfPresent([String].self, forKey: .ruleUpdateURLs) ?? []
    }

    public var checkHostnameMode: CheckHostnameMode {
        get { CheckHostnameMode(rawValue: checkHostname) ?? .loose }
        set { checkHostname = newValue.rawValue }
    }

    public var coreLogLevel: CoreLogLevel {
        get { CoreLogLevel(rawValue: logLevel.lowercased()) ?? .info }
        set { logLevel = newValue.rawValue }
    }

    public var dnsSummary: String {
        dnsSummary(locale: AppLanguagePreference.resolvedLocale)
    }

    public func dnsSummary(locale: Locale) -> String {
        guard !nameservers.isEmpty else {
            return CoreL10n.string("dns.summary.default", locale: locale)
        }
        let hasDoH = nameservers.contains { $0.lowercased().hasPrefix("https://") }
        let hasDoT = nameservers.contains { $0.lowercased().hasPrefix("tls://") }
        let hasDoQ = nameservers.contains { $0.lowercased().hasPrefix("quic://") }
        let proto: String
        if hasDoH {
            proto = "DoH"
        } else if hasDoT {
            proto = "DoT"
        } else if hasDoQ {
            proto = "DoQ"
        } else {
            proto = "UDP"
        }
        let key = nameservers.count == 1 ? "dns.summary.count.one" : "dns.summary.count.other"
        return CoreL10n.format(key, locale: locale, proto, Int64(nameservers.count))
    }

    public var bypassSummary: String {
        bypassSummary(locale: AppLanguagePreference.resolvedLocale)
    }

    public func bypassSummary(locale: Locale) -> String {
        if bypassLAN {
            if bypassDomains.isEmpty {
                return CoreL10n.string("bypass.summary.lanOnly", locale: locale)
            }
            let key = bypassDomains.count == 1
                ? "bypass.summary.lanAndCount.one"
                : "bypass.summary.lanAndCount.other"
            return CoreL10n.format(key, locale: locale, Int64(bypassDomains.count))
        }
        let key = bypassDomains.count == 1
            ? "bypass.summary.count.one"
            : "bypass.summary.count.other"
        return CoreL10n.format(key, locale: locale, Int64(bypassDomains.count))
    }

    public func parsedCustomRulesOverlay() -> CustomRulesOverlay {
        CustomRulesCodec.decodeStoredOverlay(customRulesJSON)
    }

    public var customRulesCount: Int {
        let overlay = parsedCustomRulesOverlay()
        return overlay.alterHostname.count + overlay.hosts.count + excludeDomains.count
    }

    public var rulesSummary: String {
        rulesSummary(locale: AppLanguagePreference.resolvedLocale)
    }

    public func rulesSummary(locale: Locale) -> String {
        let count = customRulesCount
        if count == 0 {
            return CoreL10n.string("rules.summary.builtin", locale: locale)
        }
        let key = count == 1 ? "rules.summary.count.one" : "rules.summary.count.other"
        return CoreL10n.format(key, locale: locale, Int64(count))
    }

    /// Encodes the rule-only reload payload consumed by `SnirectReloadRules`.
    public func ruleReloadConfigJSON() -> String {
        struct Payload: Encodable {
            let customRulesJSON: String
            let excludeDomains: [String]
            let ruleUpdateURLs: [String]

            enum CodingKeys: String, CodingKey {
                case customRulesJSON = "custom_rules_json"
                case excludeDomains = "exclude_domains"
                case ruleUpdateURLs = "rule_update_urls"
            }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let payload = Payload(
            customRulesJSON: customRulesJSON,
            excludeDomains: excludeDomains,
            ruleUpdateURLs: ruleUpdateURLs
        )
        guard let data = try? encoder.encode(payload),
              let json = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return json
    }

    /// Builds the `NEProxySettings.exceptionList` entries.
    /// Always keeps loopback entries (`127.0.0.1`, `localhost`) to prevent proxy loops,
    /// conditionally adds LAN ranges when `bypassLAN` is enabled, and appends
    /// normalized, deduplicated user `bypassDomains`.
    public var proxyExceptionList: [String] {
        var result: [String] = []
        var seen: Set<String> = []

        func appendUnique(_ entry: String) {
            let key = entry.lowercased()
            guard !key.isEmpty, seen.insert(key).inserted else { return }
            result.append(entry)
        }

        for entry in Self.loopbackBypassEntries {
            appendUnique(entry)
        }
        if bypassLAN {
            for entry in Self.lanBypassEntries {
                appendUnique(entry)
            }
        }
        for raw in bypassDomains {
            if let normalized = SettingsValidator.validateBypassDomain(raw).normalized {
                appendUnique(normalized)
            }
        }
        return result
    }

    public func toConfigJSON() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(self),
              let json = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return json
    }

    // MARK: - App Group Persistence

    private static let storageKey = "snirect.settings.v1"

    private static var sharedDefaults: UserDefaults {
        UserDefaults(suiteName: SnirectConstants.appGroupID) ?? .standard
    }

    public static func load(from defaults: UserDefaults? = nil) -> SnirectSettings {
        let store = defaults ?? sharedDefaults
        guard let data = store.data(forKey: storageKey),
              let decoded = try? JSONDecoder().decode(SnirectSettings.self, from: data)
        else {
            return SnirectSettings()
        }
        return decoded
    }

    public func save(to defaults: UserDefaults? = nil) {
        guard let data = try? JSONEncoder().encode(self) else { return }
        (defaults ?? Self.sharedDefaults).set(data, forKey: Self.storageKey)
    }

    // MARK: - Versioned JSON Backup & Reset

    public func exportBackupData(exportedAt: Date = Date()) throws -> Data {
        try SettingsBackupCodec.encode(self, exportedAt: exportedAt)
    }

    public func exportBackupJSON(exportedAt: Date = Date()) throws -> String {
        let data = try exportBackupData(exportedAt: exportedAt)
        guard let json = String(data: data, encoding: .utf8) else {
            throw SettingsBackupError.malformedJSON("无法编码 UTF-8 字符串")
        }
        return json
    }

    public static func previewBackup(
        from data: Data,
        mergingInto base: SnirectSettings = SnirectSettings()
    ) throws -> SettingsBackupImportPreview {
        try SettingsBackupCodec.previewAndValidate(data: data, mergingInto: base)
    }

    public static func importBackup(
        from data: Data,
        mergingInto base: SnirectSettings = SnirectSettings()
    ) throws -> SnirectSettings {
        try previewBackup(from: data, mergingInto: base).settings
    }

    @discardableResult
    public static func resetToDefaults(in defaults: UserDefaults? = nil) -> SnirectSettings {
        let defaultsValue = SnirectSettings()
        defaultsValue.save(to: defaults)
        return defaultsValue
    }
}
