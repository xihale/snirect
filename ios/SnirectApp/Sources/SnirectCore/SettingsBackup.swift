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
        localizedDescription(locale: AppLanguagePreference.resolvedLocale)
    }

    public func localizedDescription(
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> String {
        switch self {
        case let .fileTooLarge(actual, max):
            return CoreL10n.format(
                "backup.error.fileTooLarge",
                locale: locale,
                Int64(actual),
                Int64(max / 1024 / 1024)
            )
        case .emptyPayload:
            return CoreL10n.string("backup.error.emptyPayload", locale: locale)
        case let .malformedJSON(detail):
            return CoreL10n.format("backup.error.malformedJSON", locale: locale, detail)
        case .missingSchemaVersion:
            return CoreL10n.string("backup.error.missingSchemaVersion", locale: locale)
        case let .unsupportedSchemaVersion(version):
            return CoreL10n.format(
                "backup.error.unsupportedSchemaVersion",
                locale: locale,
                Int64(version),
                Int64(SettingsBackupLimits.currentSchemaVersion)
            )
        case let .invalidField(detail):
            return detail
        case .noSettingsToRestore:
            return CoreL10n.string("backup.error.noSettingsToRestore", locale: locale)
        }
    }
}

public struct SettingsBackupImportPreview: Equatable, Sendable {
    public let schemaVersion: Int
    public let sourcePlatform: String?
    public let settings: SnirectSettings
    public let restoredFields: [String]
    public let clearedFields: [String]

    public init(
        schemaVersion: Int,
        sourcePlatform: String?,
        settings: SnirectSettings,
        restoredFields: [String],
        clearedFields: [String] = []
    ) {
        self.schemaVersion = schemaVersion
        self.sourcePlatform = sourcePlatform
        self.settings = settings
        self.restoredFields = restoredFields
        self.clearedFields = clearedFields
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
        var clearedFields: [String] = []
        let genericFormatError = CoreL10n.string("validator.dns.genericFormatError", locale: locale)

        if let shared = payload.shared {
            if let nameservers = shared.nameservers {
                var validated: [String] = []
                var seenLower: Set<String> = []
                for entry in nameservers {
                    let result = SettingsValidator.validateDNSUpstream(entry, locale: locale)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format(
                                "backup.fieldError.upstreamDNSInvalid",
                                locale: locale,
                                entry,
                                result.errorMessage ?? genericFormatError
                            )
                        )
                    }
                    let key = normalized.lowercased()
                    if seenLower.contains(key) {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format("backup.fieldError.upstreamDNSDuplicate", locale: locale, normalized)
                        )
                    }
                    seenLower.insert(key)
                    validated.append(normalized)
                }
                next.nameservers = validated
                let countKey = validated.count == 1
                    ? "backup.field.upstreamDNS.one"
                    : "backup.field.upstreamDNS.other"
                restoredFields.append(CoreL10n.format(countKey, locale: locale, Int64(validated.count)))
                if validated.isEmpty && !base.nameservers.isEmpty {
                    let clearedKey = base.nameservers.count == 1
                        ? "backup.cleared.upstreamDNS.one"
                        : "backup.cleared.upstreamDNS.other"
                    clearedFields.append(
                        CoreL10n.format(clearedKey, locale: locale, Int64(base.nameservers.count))
                    )
                }
            }

            if let bootstrapDNS = shared.bootstrapDNS {
                var validated: [String] = []
                for entry in bootstrapDNS {
                    let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.isEmpty || trimmed.contains(",") {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format("backup.fieldError.bootstrapDNSEmptyOrComma", locale: locale, entry)
                        )
                    }
                    let result = SettingsValidator.validateDNSUpstream(trimmed, locale: locale)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format(
                                "validator.dns.bootstrapInvalid",
                                locale: locale,
                                entry,
                                result.errorMessage ?? genericFormatError
                            )
                        )
                    }
                    validated.append(normalized)
                }
                next.bootstrapDNS = validated
                let countKey = validated.count == 1
                    ? "backup.field.bootstrapDNS.one"
                    : "backup.field.bootstrapDNS.other"
                restoredFields.append(CoreL10n.format(countKey, locale: locale, Int64(validated.count)))
                if validated.isEmpty && !base.bootstrapDNS.isEmpty {
                    let clearedKey = base.bootstrapDNS.count == 1
                        ? "backup.cleared.bootstrapDNS.one"
                        : "backup.cleared.bootstrapDNS.other"
                    clearedFields.append(
                        CoreL10n.format(clearedKey, locale: locale, Int64(base.bootstrapDNS.count))
                    )
                }
            }

            if let rawLogLevel = shared.logLevel {
                let normalized = rawLogLevel.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard let parsed = CoreLogLevel(rawValue: normalized) else {
                    throw SettingsBackupError.invalidField(
                        CoreL10n.format("backup.fieldError.logLevelInvalid", locale: locale, rawLogLevel)
                    )
                }
                next.coreLogLevel = parsed
                restoredFields.append(
                    CoreL10n.format("backup.field.logLevel", locale: locale, parsed.displayName)
                )
            }

            if let ipv6 = shared.ipv6 {
                next.ipv6 = ipv6
                let toggleLabel = CoreL10n.string(ipv6 ? "backup.value.on" : "backup.value.off", locale: locale)
                restoredFields.append(
                    CoreL10n.format("backup.field.ipv6", locale: locale, toggleLabel)
                )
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
                            CoreL10n.format("backup.fieldError.checkHostnameInvalid", locale: locale, raw)
                        )
                    }
                    mode = parsed
                }
                next.checkHostnameMode = mode
                restoredFields.append(
                    CoreL10n.format("backup.field.hostnameCheck", locale: locale, mode.displayName(locale: locale))
                )
            }

            if let rawCustomRulesJSON = shared.customRulesJSON {
                let trimmed = rawCustomRulesJSON.trimmingCharacters(in: .whitespacesAndNewlines)
                let incomingIsEmpty: Bool
                if trimmed.isEmpty {
                    next.customRulesJSON = ""
                    incomingIsEmpty = true
                } else {
                    let rawData = Data(trimmed.utf8)
                    let parsed: CustomRulesImportResult
                    do {
                        parsed = try CustomRulesCodec.parseAndValidate(data: rawData, locale: locale)
                    } catch {
                        let detail = (error as? CustomRulesError)?.localizedDescription(locale: locale)
                            ?? error.localizedDescription
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format("backup.fieldError.customRulesInvalid", locale: locale, detail)
                        )
                    }
                    next.customRulesJSON = trimmed
                    incomingIsEmpty = parsed.overlay.isEmpty
                }

                if incomingIsEmpty {
                    restoredFields.append(CoreL10n.string("backup.field.customRulesCleared", locale: locale))
                    let baseTrimmed = base.customRulesJSON.trimmingCharacters(in: .whitespacesAndNewlines)
                    let baseRuleCount = base.parsedCustomRulesOverlay().totalRuleCount
                    if baseRuleCount > 0 {
                        let clearedKey = baseRuleCount == 1
                            ? "backup.cleared.customRules.one"
                            : "backup.cleared.customRules.other"
                        clearedFields.append(CoreL10n.format(clearedKey, locale: locale, Int64(baseRuleCount)))
                    } else if !baseTrimmed.isEmpty {
                        clearedFields.append(CoreL10n.string("backup.cleared.customRules.generic", locale: locale))
                    }
                } else {
                    restoredFields.append(CoreL10n.string("backup.field.customRules", locale: locale))
                }
            }

            if let excludeDomains = shared.excludeDomains {
                var validated: [String] = []
                var seen: Set<String> = []
                for entry in excludeDomains {
                    let result = SettingsValidator.validateRuleHostPattern(entry, locale: locale)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format(
                                "backup.fieldError.excludeDomainInvalid",
                                locale: locale,
                                entry,
                                result.errorMessage ?? genericFormatError
                            )
                        )
                    }
                    if seen.insert(normalized).inserted {
                        validated.append(normalized)
                    }
                }
                next.excludeDomains = validated
                let countKey = validated.count == 1
                    ? "backup.field.excludeDomains.one"
                    : "backup.field.excludeDomains.other"
                restoredFields.append(CoreL10n.format(countKey, locale: locale, Int64(validated.count)))
                if validated.isEmpty && !base.excludeDomains.isEmpty {
                    let clearedKey = base.excludeDomains.count == 1
                        ? "backup.cleared.excludeDomains.one"
                        : "backup.cleared.excludeDomains.other"
                    clearedFields.append(
                        CoreL10n.format(clearedKey, locale: locale, Int64(base.excludeDomains.count))
                    )
                }
            }

            if let ruleUpdateURLs = shared.ruleUpdateURLs {
                var validated: [String] = []
                var seen: Set<String> = []
                for entry in ruleUpdateURLs {
                    let result = SettingsValidator.validateRuleUpdateURL(entry, locale: locale)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format(
                                "backup.fieldError.ruleUpdateURLInvalid",
                                locale: locale,
                                entry,
                                result.errorMessage ?? genericFormatError
                            )
                        )
                    }
                    if seen.insert(normalized).inserted {
                        validated.append(normalized)
                    }
                }
                next.ruleUpdateURLs = validated
                let countKey = validated.count == 1
                    ? "backup.field.ruleUpdateURLs.one"
                    : "backup.field.ruleUpdateURLs.other"
                restoredFields.append(CoreL10n.format(countKey, locale: locale, Int64(validated.count)))
                if validated.isEmpty && !base.ruleUpdateURLs.isEmpty {
                    let clearedKey = base.ruleUpdateURLs.count == 1
                        ? "backup.cleared.ruleUpdateURLs.one"
                        : "backup.cleared.ruleUpdateURLs.other"
                    clearedFields.append(
                        CoreL10n.format(clearedKey, locale: locale, Int64(base.ruleUpdateURLs.count))
                    )
                }
            }
        }

        if let ios = payload.ios {
            if let port = ios.port {
                let result = SettingsValidator.validatePort(String(port), locale: locale)
                guard result.isValid, let validatedPort = result.port else {
                    let fallback = CoreL10n.string("validator.port.invalid", locale: locale)
                    throw SettingsBackupError.invalidField(
                        CoreL10n.format(
                            "backup.fieldError.portInvalid",
                            locale: locale,
                            String(port),
                            result.errorMessage ?? fallback
                        )
                    )
                }
                next.port = validatedPort
                let portLabel = validatedPort == 0
                    ? CoreL10n.string("backup.value.auto", locale: locale)
                    : String(validatedPort)
                restoredFields.append(
                    CoreL10n.format("backup.field.proxyPort", locale: locale, portLabel)
                )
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
                if validated.isEmpty && !base.bypassDomains.isEmpty {
                    let clearedKey = base.bypassDomains.count == 1
                        ? "backup.cleared.bypassDomains.one"
                        : "backup.cleared.bypassDomains.other"
                    clearedFields.append(
                        CoreL10n.format(clearedKey, locale: locale, Int64(base.bypassDomains.count))
                    )
                }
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
                let toggleLabel = CoreL10n.string(onDemandEnabled ? "backup.value.on" : "backup.value.off", locale: locale)
                restoredFields.append(
                    CoreL10n.format("backup.field.onDemand", locale: locale, toggleLabel)
                )
            }

            if let rawInterface = ios.onDemandInterface {
                guard let parsed = OnDemandInterface(backupRawValue: rawInterface) else {
                    throw SettingsBackupError.invalidField(
                        CoreL10n.format("backup.fieldError.onDemandInterfaceInvalid", locale: locale, rawInterface)
                    )
                }
                next.onDemandInterface = parsed
                restoredFields.append(
                    CoreL10n.format("backup.field.onDemandInterface", locale: locale, parsed.displayName(locale: locale))
                )
            }

            if let rawSSIDMode = ios.onDemandSSIDMode {
                guard let parsed = OnDemandSSIDMode(backupRawValue: rawSSIDMode) else {
                    throw SettingsBackupError.invalidField(
                        CoreL10n.format("backup.fieldError.onDemandSSIDModeInvalid", locale: locale, rawSSIDMode)
                    )
                }
                next.onDemandSSIDMode = parsed
                restoredFields.append(
                    CoreL10n.format("backup.field.onDemandSSIDMode", locale: locale, parsed.displayName(locale: locale))
                )
            }

            if let rawSSIDs = ios.onDemandSSIDs {
                var validated: [String] = []
                var seen: Set<String> = []
                for entry in rawSSIDs {
                    let result = SettingsValidator.validateSSID(entry, existingSSIDs: seen, locale: locale)
                    guard result.isValid, let normalized = result.normalized else {
                        throw SettingsBackupError.invalidField(
                            CoreL10n.format(
                                "backup.fieldError.onDemandSSIDInvalid",
                                locale: locale,
                                entry,
                                result.errorMessage ?? genericFormatError
                            )
                        )
                    }
                    seen.insert(normalized)
                    validated.append(normalized)
                }
                next.onDemandSSIDs = validated
                let countKey = validated.count == 1
                    ? "backup.field.onDemandSSIDs.one"
                    : "backup.field.onDemandSSIDs.other"
                restoredFields.append(CoreL10n.format(countKey, locale: locale, Int64(validated.count)))
                if validated.isEmpty && !base.onDemandSSIDs.isEmpty {
                    let clearedKey = base.onDemandSSIDs.count == 1
                        ? "backup.cleared.onDemandSSIDs.one"
                        : "backup.cleared.onDemandSSIDs.other"
                    clearedFields.append(
                        CoreL10n.format(clearedKey, locale: locale, Int64(base.onDemandSSIDs.count))
                    )
                }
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
            restoredFields: restoredFields,
            clearedFields: clearedFields
        )
    }
}
