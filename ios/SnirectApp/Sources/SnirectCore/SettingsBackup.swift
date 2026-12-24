import Foundation

public enum SettingsBackupLimits {
    public static let currentSchemaVersion = 1
    public static let maxBackupBytes = 1_048_576 // 1 MiB
    public static let defaultFilename = "snirect-settings-backup"
}

public enum SettingsBackupError: LocalizedError, Equatable, Sendable {
    case fileTooLarge(actualBytes: Int, maxBytes: Int)
    case emptyPayload
    case malformedJSON(String)
    case missingSchemaVersion
    case unsupportedSchemaVersion(Int)
    case invalidField(String)
    case noSettingsToRestore

    public var errorDescription: String? {
        switch self {
        case let .fileTooLarge(actual, max):
            return "备份文件过大（\(actual) 字节），超过 \(max / 1024 / 1024) MiB 限制。"
        case .emptyPayload:
            return "备份文件内容为空。"
        case let .malformedJSON(detail):
            return "备份文件不是有效的 JSON 格式：\(detail)"
        case .missingSchemaVersion:
            return "备份文件缺少必需的 schema_version 字段。"
        case let .unsupportedSchemaVersion(version):
            return "不支持的备份版本 schema_version=\(version)（当前最高支持 \(SettingsBackupLimits.currentSchemaVersion)）。"
        case let .invalidField(detail):
            return detail
        case .noSettingsToRestore:
            return "备份文件中未包含可恢复的设置项。"
        }
    }
}

public struct SettingsBackupImportPreview: Equatable, Sendable {
    public let schemaVersion: Int
    public let sourcePlatform: String?
    public let settings: SnirectSettings
    public let restoredFields: [String]

    public init(
        schemaVersion: Int,
        sourcePlatform: String?,
        settings: SnirectSettings,
        restoredFields: [String]
    ) {
        self.schemaVersion = schemaVersion
        self.sourcePlatform = sourcePlatform
        self.settings = settings
        self.restoredFields = restoredFields
    }
}

enum CheckHostnameBackupValue: Codable, Equatable, Sendable {
    case bool(Bool)
    case string(String)

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let boolVal = try? container.decode(Bool.self) {
            self = .bool(boolVal)
            return
        }
        if let stringVal = try? container.decode(String.self) {
            self = .string(stringVal)
            return
        }
        throw DecodingError.typeMismatch(
            String.self,
            DecodingError.Context(
                codingPath: decoder.codingPath,
                debugDescription: "check_hostname must be a boolean or string (strict/loose/off)"
            )
        )
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case let .bool(value):
            try container.encode(value)
        case let .string(value):
            try container.encode(value)
        }
    }
}

struct SharedSettingsBackup: Codable, Equatable, Sendable {
    let nameservers: [String]?
    let bootstrapDNS: [String]?
    let logLevel: String?
    let ipv6: Bool?
    let checkHostname: CheckHostnameBackupValue?
    let customRulesJSON: String?
    let excludeDomains: [String]?
    let ruleUpdateURLs: [String]?

    enum CodingKeys: String, CodingKey {
        case nameservers
        case bootstrapDNS = "bootstrap_dns"
        case logLevel = "log_level"
        case ipv6
        case checkHostname = "check_hostname"
        case customRulesJSON = "custom_rules_json"
        case excludeDomains = "exclude_domains"
        case ruleUpdateURLs = "rule_update_urls"
    }
}

struct IOSSettingsBackup: Codable, Equatable, Sendable {
    let port: Int?
    let bypassDomains: [String]?
    let bypassLAN: Bool?
    let onDemandEnabled: Bool?
    let onDemandInterface: String?
    let onDemandSSIDMode: String?
    let onDemandSSIDs: [String]?

    enum CodingKeys: String, CodingKey {
        case port
        case bypassDomains = "bypass_domains"
        case bypassLAN = "bypass_lan"
        case onDemandEnabled = "on_demand_enabled"
        case onDemandInterface = "on_demand_interface"
        case onDemandSSIDMode = "on_demand_ssid_mode"
        case onDemandSSIDs = "on_demand_ssids"
    }
}

struct SettingsBackupPayload: Codable, Equatable, Sendable {
    let schemaVersion: Int?
    let platform: String?
    let exportedAt: String?
    let shared: SharedSettingsBackup?
    let ios: IOSSettingsBackup?

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case platform
        case exportedAt = "exported_at"
        case shared
        case ios
    }
}

public enum SettingsBackupCodec {
    public static func encode(
        _ settings: SnirectSettings,
        exportedAt: Date = Date()
    ) throws -> Data {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]

        let payload = SettingsBackupPayload(
            schemaVersion: SettingsBackupLimits.currentSchemaVersion,
            platform: "ios",
            exportedAt: formatter.string(from: exportedAt),
            shared: SharedSettingsBackup(
                nameservers: settings.nameservers,
                bootstrapDNS: settings.bootstrapDNS,
                logLevel: settings.coreLogLevel.rawValue,
                ipv6: settings.ipv6,
                checkHostname: .string(settings.checkHostnameMode.rawValue),
                customRulesJSON: settings.customRulesJSON,
                excludeDomains: settings.excludeDomains,
                ruleUpdateURLs: settings.ruleUpdateURLs
            ),
            ios: IOSSettingsBackup(
                port: settings.port,
                bypassDomains: settings.bypassDomains,
                bypassLAN: settings.bypassLAN,
                onDemandEnabled: settings.onDemandEnabled,
                onDemandInterface: settings.onDemandInterface.rawValue,
                onDemandSSIDMode: settings.onDemandSSIDMode.rawValue,
                onDemandSSIDs: settings.onDemandSSIDs
            )
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(payload)
    }

    public static func previewAndValidate(
        data: Data,
        mergingInto base: SnirectSettings = SnirectSettings(),
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) throws -> SettingsBackupImportPreview {
        if data.count > SettingsBackupLimits.maxBackupBytes {
            throw SettingsBackupError.fileTooLarge(
                actualBytes: data.count,
                maxBytes: SettingsBackupLimits.maxBackupBytes
            )
        }
        guard !data.isEmpty else {
            throw SettingsBackupError.emptyPayload
        }

        let payload: SettingsBackupPayload
        do {
            payload = try JSONDecoder().decode(SettingsBackupPayload.self, from: data)
        } catch {
            throw SettingsBackupError.malformedJSON(error.localizedDescription)
        }

        guard let version = payload.schemaVersion else {
            throw SettingsBackupError.missingSchemaVersion
        }
        guard version == SettingsBackupLimits.currentSchemaVersion else {
            throw SettingsBackupError.unsupportedSchemaVersion(version)
        }

        var next = base
        var restoredFields: [String] = []

        if let shared = payload.shared {
            if let nameservers = shared.nameservers {
                var validated: [String] = []
                var seenLower: Set<String> = []
                for entry in nameservers {
                    let result = SettingsValidator.validateDNSUpstream(entry)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            "上游 DNS「\(entry)」无效：\(result.errorMessage ?? "格式错误")"
                        )
                    }
                    let key = normalized.lowercased()
                    if seenLower.contains(key) {
                        throw SettingsBackupError.invalidField("上游 DNS 包含重复项：\(normalized)")
                    }
                    seenLower.insert(key)
                    validated.append(normalized)
                }
                next.nameservers = validated
                restoredFields.append("上游 DNS（\(validated.count) 项）")
            }

            if let bootstrapDNS = shared.bootstrapDNS {
                var validated: [String] = []
                for entry in bootstrapDNS {
                    let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.isEmpty || trimmed.contains(",") {
                        throw SettingsBackupError.invalidField("引导 DNS「\(entry)」无效：不能为空或包含逗号")
                    }
                    let result = SettingsValidator.validateDNSUpstream(trimmed)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            "引导 DNS「\(entry)」无效：\(result.errorMessage ?? "格式错误")"
                        )
                    }
                    validated.append(normalized)
                }
                next.bootstrapDNS = validated
                restoredFields.append("引导 DNS（\(validated.count) 项）")
            }

            if let rawLogLevel = shared.logLevel {
                let normalized = rawLogLevel.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard let parsed = CoreLogLevel(rawValue: normalized) else {
                    throw SettingsBackupError.invalidField(
                        "日志级别「\(rawLogLevel)」无效，应为 debug、info、warn 或 error。"
                    )
                }
                next.coreLogLevel = parsed
                restoredFields.append("日志级别（\(parsed.displayName)）")
            }

            if let ipv6 = shared.ipv6 {
                next.ipv6 = ipv6
                restoredFields.append("IPv6（\(ipv6 ? "开启" : "关闭")）")
            }

            if let checkHostname = shared.checkHostname {
                let mode: CheckHostnameMode
                switch checkHostname {
                case let .bool(enabled):
                    mode = enabled ? .loose : .off
                case let .string(raw):
                    let normalized = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard let parsed = CheckHostnameMode(rawValue: normalized) else {
                        throw SettingsBackupError.invalidField(
                            "主机名校验模式「\(raw)」无效，应为 strict、loose 或 off。"
                        )
                    }
                    mode = parsed
                }
                next.checkHostnameMode = mode
                restoredFields.append("主机名校验（\(mode.displayName)）")
            }

            if let rawCustomRulesJSON = shared.customRulesJSON {
                let trimmed = rawCustomRulesJSON.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    next.customRulesJSON = ""
                } else {
                    let rawData = Data(trimmed.utf8)
                    do {
                        _ = try CustomRulesCodec.parseAndValidate(data: rawData)
                    } catch {
                        throw SettingsBackupError.invalidField(
                            "自定义规则 JSON 无效：\(error.localizedDescription)"
                        )
                    }
                    next.customRulesJSON = trimmed
                    restoredFields.append("自定义规则")
                }
            }

            if let excludeDomains = shared.excludeDomains {
                var validated: [String] = []
                var seen: Set<String> = []
                for entry in excludeDomains {
                    let result = SettingsValidator.validateRuleHostPattern(entry)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            "排除域名「\(entry)」无效：\(result.errorMessage ?? "格式错误")"
                        )
                    }
                    if seen.insert(normalized).inserted {
                        validated.append(normalized)
                    }
                }
                next.excludeDomains = validated
                if !validated.isEmpty {
                    restoredFields.append("排除域名（\(validated.count) 项）")
                }
            }

            if let ruleUpdateURLs = shared.ruleUpdateURLs {
                var validated: [String] = []
                var seen: Set<String> = []
                for entry in ruleUpdateURLs {
                    let result = SettingsValidator.validateRuleUpdateURL(entry)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            "规则更新源「\(entry)」无效：\(result.errorMessage ?? "格式错误")"
                        )
                    }
                    if seen.insert(normalized).inserted {
                        validated.append(normalized)
                    }
                }
                next.ruleUpdateURLs = validated
                if !validated.isEmpty {
                    restoredFields.append("规则更新源（\(validated.count) 项）")
                }
            }
        }

        if let ios = payload.ios {
            if let port = ios.port {
                let result = SettingsValidator.validatePort(String(port))
                guard result.isValid, let validatedPort = result.port else {
                    throw SettingsBackupError.invalidField(
                        "代理端口「\(port)」无效：\(result.errorMessage ?? "端口超出范围")"
                    )
                }
                next.port = validatedPort
                restoredFields.append("代理端口（\(validatedPort == 0 ? "自动" : String(validatedPort))）")
            }

            if let rawBypassDomains = ios.bypassDomains {
                var validated: [String] = []
                var seen: Set<String> = []
                for entry in rawBypassDomains {
                    let result = SettingsValidator.validateBypassDomain(entry, locale: locale)
                    guard result.isValid, let normalized = result.normalized else {
                        let reason = result.errorMessage
                            ?? CoreL10n.string("backup.error.genericFormat", locale: locale)
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format("backup.error.bypassDomainInvalid", locale: locale, entry, reason)
                        )
                    }
                    guard seen.insert(normalized).inserted else {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format("backup.error.bypassDomainDuplicate", locale: locale, normalized)
                        )
                    }
                    validated.append(normalized)
                }
                next.bypassDomains = validated
                let fieldKey = validated.count == 1
                    ? "backup.field.bypassDomains.one"
                    : "backup.field.bypassDomains.other"
                restoredFields.append(CoreL10n.format(fieldKey, locale: locale, Int64(validated.count)))
            }

            if let bypassLAN = ios.bypassLAN {
                next.bypassLAN = bypassLAN
                let stateLabel = CoreL10n.string(
                    bypassLAN ? "backup.value.enabled" : "backup.value.disabled",
                    locale: locale
                )
                restoredFields.append(
                    CoreL10n.format("backup.field.bypassLAN", locale: locale, stateLabel)
                )
            }

            if let onDemandEnabled = ios.onDemandEnabled {
                next.onDemandEnabled = onDemandEnabled
                restoredFields.append("按需连接（\(onDemandEnabled ? "开启" : "关闭")）")
            }

            if let rawInterface = ios.onDemandInterface {
                guard let parsed = OnDemandInterface(backupRawValue: rawInterface) else {
                    throw SettingsBackupError.invalidField(
                        "按需连接网络类型「\(rawInterface)」无效，应为 any、wifiOnly 或 cellularOnly。"
                    )
                }
                next.onDemandInterface = parsed
                restoredFields.append("按需连接网络（\(parsed.displayName)）")
            }

            if let rawSSIDMode = ios.onDemandSSIDMode {
                guard let parsed = OnDemandSSIDMode(backupRawValue: rawSSIDMode) else {
                    throw SettingsBackupError.invalidField(
                        "按需连接 Wi-Fi 规则「\(rawSSIDMode)」无效，应为 any、onlySpecific 或 exceptSpecific。"
                    )
                }
                next.onDemandSSIDMode = parsed
                restoredFields.append("按需连接 Wi-Fi 规则（\(parsed.displayName)）")
            }

            if let rawSSIDs = ios.onDemandSSIDs {
                var validated: [String] = []
                var seen: Set<String> = []
                for entry in rawSSIDs {
                    let result = SettingsValidator.validateSSID(entry, existingSSIDs: seen)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            "按需连接 Wi-Fi SSID「\(entry)」无效：\(result.errorMessage ?? "格式错误")"
                        )
                    }
                    seen.insert(normalized)
                    validated.append(normalized)
                }
                next.onDemandSSIDs = validated
                restoredFields.append("按需连接 Wi-Fi SSID（\(validated.count) 项）")
            }
        }

        guard !restoredFields.isEmpty else {
            throw SettingsBackupError.noSettingsToRestore
        }

        let normalizedPlatform = payload.platform?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let sourcePlatform = (normalizedPlatform?.isEmpty == false) ? normalizedPlatform : nil

        return SettingsBackupImportPreview(
            schemaVersion: version,
            sourcePlatform: sourcePlatform,
            settings: next,
            restoredFields: restoredFields
        )
    }
}
