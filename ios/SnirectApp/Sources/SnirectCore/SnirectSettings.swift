import Foundation

public enum CheckHostnameMode: String, CaseIterable, Codable, Identifiable, Sendable {
    case strict
    case loose
    case off

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .strict: return "严格"
        case .loose: return "宽松"
        case .off: return "关闭"
        }
    }

    public var subtitle: String {
        switch self {
        case .strict: return "校验上游证书与目标主机名完全匹配"
        case .loose: return "允许规则映射域名的有效证书（默认）"
        case .off: return "跳过主机名校验，存在中间人风险"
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
    public let name: String
    public let subtitle: String
    public let nameservers: [String]
    public let bootstrapDNS: [String]

    public static let all: [DNSPreset] = [
        DNSPreset(
            id: "default",
            name: "默认",
            subtitle: "Soraharu DoH + 阿里 DoT",
            nameservers: SnirectSettings.defaultNameservers,
            bootstrapDNS: SnirectSettings.defaultBootstrapDNS
        ),
        DNSPreset(
            id: "alidns",
            name: "阿里 DNS",
            subtitle: "dns.alidns.com (DoH / DoT)",
            nameservers: ["https://dns.alidns.com/dns-query", "tls://223.5.5.5"],
            bootstrapDNS: ["tls://223.5.5.5"]
        ),
        DNSPreset(
            id: "dnspod",
            name: "腾讯 DNSPod",
            subtitle: "doh.pub (DoH)",
            nameservers: ["https://doh.pub/dns-query", "tls://1.12.12.12"],
            bootstrapDNS: ["119.29.29.29"]
        ),
        DNSPreset(
            id: "cloudflare",
            name: "Cloudflare",
            subtitle: "1.1.1.1 (DoH / DoT)",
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

    public var nameservers: [String]
    public var bootstrapDNS: [String]
    public var checkHostname: String
    public var ipv6: Bool
    public var logLevel: String
    public var port: Int

    enum CodingKeys: String, CodingKey {
        case nameservers
        case bootstrapDNS = "bootstrap_dns"
        case checkHostname = "check_hostname"
        case ipv6
        case logLevel = "log_level"
        case port
    }

    public init(
        nameservers: [String] = SnirectSettings.defaultNameservers,
        bootstrapDNS: [String] = SnirectSettings.defaultBootstrapDNS,
        checkHostname: String = CheckHostnameMode.loose.rawValue,
        ipv6: Bool = false,
        logLevel: String = CoreLogLevel.info.rawValue,
        port: Int = 0
    ) {
        self.nameservers = nameservers
        self.bootstrapDNS = bootstrapDNS
        self.checkHostname = checkHostname
        self.ipv6 = ipv6
        self.logLevel = logLevel
        self.port = port
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        nameservers = try c.decodeIfPresent([String].self, forKey: .nameservers) ?? Self.defaultNameservers
        bootstrapDNS = try c.decodeIfPresent([String].self, forKey: .bootstrapDNS) ?? Self.defaultBootstrapDNS
        checkHostname = try c.decodeIfPresent(String.self, forKey: .checkHostname) ?? CheckHostnameMode.loose.rawValue
        ipv6 = try c.decodeIfPresent(Bool.self, forKey: .ipv6) ?? false
        logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? CoreLogLevel.info.rawValue
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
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
        guard !nameservers.isEmpty else { return "默认" }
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
        return "\(proto) · \(nameservers.count) 项"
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
