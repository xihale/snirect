import Foundation

public enum CustomRulesLimits {
    public static let maxPayloadBytes = SettingsBackupLimits.maxBackupBytes // 1 MiB
    public static let defaultFilename = "snirect-custom-rules"
    public static let upstreamCacheFilename = "rules_upstream.json"

    public static let defaultUpstreamURLs: [String] = [
        "https://raw.githubusercontent.com/SpaceTimee/Cealing-Host/main/Cealing-Host.json",
        "https://gitlab.com/SpaceTimee/Cealing-Host/-/raw/main/Cealing-Host.json",
        "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json",
    ]
}

public enum CustomRulesError: LocalizedError, Equatable, Sendable {
    case payloadTooLarge(actualBytes: Int, maxBytes: Int)
    case emptyPayload
    case malformedJSON(String)
    case invalidEntry(String)

    public var errorDescription: String? {
        localizedDescription(locale: AppLanguagePreference.resolvedLocale)
    }

    public func localizedDescription(locale: Locale) -> String {
        switch self {
        case let .payloadTooLarge(actual, max):
            return CoreL10n.format(
                "validator.rule.payloadTooLarge",
                locale: locale,
                Int64(actual),
                Int64(max / 1024 / 1024)
            )
        case .emptyPayload:
            return CoreL10n.string("validator.rule.emptyPayload", locale: locale)
        case let .malformedJSON(detail):
            return CoreL10n.format("validator.rule.malformedJSON", locale: locale, detail)
        case let .invalidEntry(detail):
            return detail
        }
    }
}

/// Structured representation of Snirect custom rules overlay (`alter_hostname`, `hosts`, `exclude`).
/// Never stores or exports `cert_verify` or `ignore_expiry` from Cealing-Host imports so built-in
/// certificate verification pins stay intact.
public struct CustomRulesOverlay: Codable, Equatable, Sendable {
    public var alterHostname: [String: String]
    public var hosts: [String: String]
    public var exclude: [String]

    enum CodingKeys: String, CodingKey {
        case alterHostname = "alter_hostname"
        case hosts
        case exclude
    }

    public init(
        alterHostname: [String: String] = [:],
        hosts: [String: String] = [:],
        exclude: [String] = []
    ) {
        self.alterHostname = alterHostname
        self.hosts = hosts
        self.exclude = exclude
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        alterHostname = try c.decodeIfPresent([String: String].self, forKey: .alterHostname) ?? [:]
        hosts = try c.decodeIfPresent([String: String].self, forKey: .hosts) ?? [:]
        exclude = try c.decodeIfPresent([String].self, forKey: .exclude) ?? []
    }

    public var isEmpty: Bool {
        alterHostname.isEmpty && hosts.isEmpty && exclude.isEmpty
    }

    public var totalRuleCount: Int {
        alterHostname.count + hosts.count + exclude.count
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        if !alterHostname.isEmpty {
            try c.encode(alterHostname, forKey: .alterHostname)
        }
        if !hosts.isEmpty {
            try c.encode(hosts, forKey: .hosts)
        }
        if !exclude.isEmpty {
            try c.encode(exclude, forKey: .exclude)
        }
    }
}

public enum CustomRulesImportFormat: String, Equatable, Sendable {
    case snirectOverlay
    case cealingHost
}

public enum CustomRulesImportMode: String, CaseIterable, Identifiable, Equatable, Sendable {
    case replaceAll
    case merge

    public var id: String { rawValue }
}

public struct CustomRulesImportApplication: Equatable, Sendable {
    public let customRulesJSON: String
    public let excludeDomains: [String]
    public let overlay: CustomRulesOverlay

    public init(
        customRulesJSON: String,
        excludeDomains: [String],
        overlay: CustomRulesOverlay
    ) {
        self.customRulesJSON = customRulesJSON
        self.excludeDomains = excludeDomains
        self.overlay = overlay
    }
}

public struct CustomRulesImportResult: Equatable, Sendable {
    public let format: CustomRulesImportFormat
    public let overlay: CustomRulesOverlay

    public init(format: CustomRulesImportFormat, overlay: CustomRulesOverlay) {
        self.format = format
        self.overlay = overlay
    }
}

public enum CustomRulesCodec {
    /// Parses and validates either a Snirect overlay JSON object or a Cealing-Host JSON array.
    /// Enforces the 1 MiB payload cap matching `SettingsBackupLimits.maxBackupBytes`.
    public static func parseAndValidate(
        data: Data,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) throws -> CustomRulesImportResult {
        if data.count > CustomRulesLimits.maxPayloadBytes {
            throw CustomRulesError.payloadTooLarge(
                actualBytes: data.count,
                maxBytes: CustomRulesLimits.maxPayloadBytes
            )
        }
        guard let rawText = String(data: data, encoding: .utf8) else {
            throw CustomRulesError.malformedJSON("UTF-8")
        }
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw CustomRulesError.emptyPayload
        }

        let trimmedData = Data(trimmed.utf8)
        if trimmed.hasPrefix("[") {
            let overlay = try parseCealingHostJSON(trimmedData, locale: locale)
            return CustomRulesImportResult(format: .cealingHost, overlay: overlay)
        }
        if trimmed.hasPrefix("{") {
            let overlay = try parseOverlayJSON(trimmedData, locale: locale)
            return CustomRulesImportResult(format: .snirectOverlay, overlay: overlay)
        }
        throw CustomRulesError.malformedJSON(
            CoreL10n.string("validator.rule.expectedObjectOrArray", locale: locale)
        )
    }

    /// Decodes a stored `customRulesJSON` string into an overlay. Empty strings return an empty overlay.
    public static func decodeStoredOverlay(_ rawJSON: String) -> CustomRulesOverlay {
        let trimmed = rawJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let result = try? parseAndValidate(data: Data(trimmed.utf8))
        else {
            return CustomRulesOverlay()
        }
        return result.overlay
    }

    /// Encodes `alter_hostname` and `hosts` into a compact, deterministic JSON string for `SnirectSettings.customRulesJSON`.
    /// Returns `""` when both maps are empty.
    public static func encodeForSettings(
        alterHostname: [String: String],
        hosts: [String: String],
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) throws -> String {
        let overlay = CustomRulesOverlay(alterHostname: alterHostname, hosts: hosts, exclude: [])
        try validateOverlay(overlay, locale: locale)
        if overlay.isEmpty {
            return ""
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(overlay)
        if data.count > CustomRulesLimits.maxPayloadBytes {
            throw CustomRulesError.payloadTooLarge(
                actualBytes: data.count,
                maxBytes: CustomRulesLimits.maxPayloadBytes
            )
        }
        guard let json = String(data: data, encoding: .utf8) else {
            throw CustomRulesError.malformedJSON("UTF-8")
        }
        return json
    }

    /// Exports a pretty-printed Snirect custom rules overlay JSON file combining custom rules and excluded domains.
    public static func exportJSONData(
        customRulesJSON: String,
        excludeDomains: [String],
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) throws -> Data {
        let base = decodeStoredOverlay(customRulesJSON)
        var mergedExcludes: [String] = []
        var seen: Set<String> = []
        for raw in base.exclude + excludeDomains {
            let v = SettingsValidator.validateRuleHostPattern(raw, locale: locale)
            if let norm = v.normalized, seen.insert(norm).inserted {
                mergedExcludes.append(norm)
            }
        }
        let exportOverlay = CustomRulesOverlay(
            alterHostname: base.alterHostname,
            hosts: base.hosts,
            exclude: mergedExcludes
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(exportOverlay)
        if data.count > CustomRulesLimits.maxPayloadBytes {
            throw CustomRulesError.payloadTooLarge(
                actualBytes: data.count,
                maxBytes: CustomRulesLimits.maxPayloadBytes
            )
        }
        return data
    }

    /// Computes the resulting `customRulesJSON` and `excludeDomains` for a rule import under the selected mode.
    /// - `.replaceAll`: overwrites both `customRulesJSON` and `excludeDomains` (clearing `excludeDomains` when the import has none).
    /// - `.merge`: upserts `alterHostname` and `hosts` into existing rules and appends deduplicated `exclude` entries.
    public static func applyImport(
        existingCustomRulesJSON: String,
        existingExcludeDomains: [String],
        imported: CustomRulesOverlay,
        mode: CustomRulesImportMode,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) throws -> CustomRulesImportApplication {
        let nextAlter: [String: String]
        let nextHosts: [String: String]
        let nextExclude: [String]

        switch mode {
        case .replaceAll:
            nextAlter = imported.alterHostname
            nextHosts = imported.hosts
            var deduplicated: [String] = []
            var seen: Set<String> = []
            for pattern in imported.exclude where seen.insert(pattern.lowercased()).inserted {
                deduplicated.append(pattern)
            }
            nextExclude = deduplicated

        case .merge:
            let existing = decodeStoredOverlay(existingCustomRulesJSON)
            var mergedAlter = existing.alterHostname
            for (pattern, sni) in imported.alterHostname {
                mergedAlter[pattern] = sni
            }
            var mergedHosts = existing.hosts
            for (pattern, target) in imported.hosts {
                mergedHosts[pattern] = target
            }
            var mergedExclude = existingExcludeDomains
            var seen = Set(existingExcludeDomains.map { $0.lowercased() })
            for pattern in imported.exclude where seen.insert(pattern.lowercased()).inserted {
                mergedExclude.append(pattern)
            }
            nextAlter = mergedAlter
            nextHosts = mergedHosts
            nextExclude = mergedExclude
        }

        let encoded = try encodeForSettings(
            alterHostname: nextAlter,
            hosts: nextHosts,
            locale: locale
        )
        let resultingOverlay = CustomRulesOverlay(
            alterHostname: nextAlter,
            hosts: nextHosts,
            exclude: nextExclude
        )
        return CustomRulesImportApplication(
            customRulesJSON: encoded,
            excludeDomains: nextExclude,
            overlay: resultingOverlay
        )
    }

    // MARK: - Validation & Parsing Helpers

    public static func validateOverlay(
        _ overlay: CustomRulesOverlay,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) throws {
        let fallbackInvalid = CoreL10n.string("validator.rule.entry.invalidValue", locale: locale)

        for (pattern, sni) in overlay.alterHostname {
            let pRes = SettingsValidator.validateRuleHostPattern(pattern, locale: locale)
            guard pRes.isValid else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.sni",
                        locale: locale,
                        pattern,
                        pRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
            let sRes = SettingsValidator.validateSNITarget(sni, locale: locale)
            guard sRes.isValid else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.sni",
                        locale: locale,
                        pattern,
                        sRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
        }
        for (pattern, hostTarget) in overlay.hosts {
            let pRes = SettingsValidator.validateRuleHostPattern(pattern, locale: locale)
            guard pRes.isValid else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.hostMapping",
                        locale: locale,
                        pattern,
                        pRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
            let hRes = SettingsValidator.validateHostTarget(hostTarget, locale: locale)
            guard hRes.isValid else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.hostMapping",
                        locale: locale,
                        pattern,
                        hRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
        }
        for pattern in overlay.exclude {
            let pRes = SettingsValidator.validateRuleHostPattern(pattern, locale: locale)
            guard pRes.isValid else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.excludedDomain",
                        locale: locale,
                        pattern,
                        pRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
        }
    }

    private static func parseOverlayJSON(_ data: Data, locale: Locale) throws -> CustomRulesOverlay {
        let decoded: CustomRulesOverlay
        do {
            decoded = try JSONDecoder().decode(CustomRulesOverlay.self, from: data)
        } catch {
            throw CustomRulesError.malformedJSON(error.localizedDescription)
        }

        let fallbackInvalid = CoreL10n.string("validator.rule.entry.invalidValue", locale: locale)

        var normalizedAlter: [String: String] = [:]
        for (rawPattern, rawSNI) in decoded.alterHostname {
            let pRes = SettingsValidator.validateRuleHostPattern(rawPattern, locale: locale)
            guard pRes.isValid, let pattern = pRes.normalized else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.sni",
                        locale: locale,
                        rawPattern,
                        pRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
            let sRes = SettingsValidator.validateSNITarget(rawSNI, locale: locale)
            guard sRes.isValid, let sni = sRes.normalized else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.sni",
                        locale: locale,
                        rawPattern,
                        sRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
            normalizedAlter[pattern] = sni
        }

        var normalizedHosts: [String: String] = [:]
        for (rawPattern, rawTarget) in decoded.hosts {
            let pRes = SettingsValidator.validateRuleHostPattern(rawPattern, locale: locale)
            guard pRes.isValid, let pattern = pRes.normalized else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.hostMapping",
                        locale: locale,
                        rawPattern,
                        pRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
            let hRes = SettingsValidator.validateHostTarget(rawTarget, locale: locale)
            guard hRes.isValid, let target = hRes.normalized else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.hostMapping",
                        locale: locale,
                        rawPattern,
                        hRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
            normalizedHosts[pattern] = target
        }

        var normalizedExclude: [String] = []
        var seenExclude: Set<String> = []
        for rawPattern in decoded.exclude {
            let pRes = SettingsValidator.validateRuleHostPattern(rawPattern, locale: locale)
            guard pRes.isValid, let pattern = pRes.normalized else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.excludedDomain",
                        locale: locale,
                        rawPattern,
                        pRes.errorMessage ?? fallbackInvalid
                    )
                )
            }
            if seenExclude.insert(pattern).inserted {
                normalizedExclude.append(pattern)
            }
        }

        return CustomRulesOverlay(
            alterHostname: normalizedAlter,
            hosts: normalizedHosts,
            exclude: normalizedExclude
        )
    }

    /// Mirrors `ParseCealingHostJSON` in `internal/rules/layers.go:L223-L340`:
    /// - skips `#` (browser-only) and `^` (disabled) domains
    /// - strips leading `$` prefixes
    /// - expands `*t.me` -> `*.t.me` + `t.me` and `*telegram.me` -> `*.telegram.me` + `telegram.me`
    /// - skips empty and loopback (`127.0.0.1`, `::1`, `0.0.0.0`) hosts
    /// - drops IPv6-only hosts from `hosts` while keeping `alter_hostname`
    /// - never populates `cert_verify` or `ignore_expiry`
    private static func parseCealingHostJSON(_ data: Data, locale: Locale) throws -> CustomRulesOverlay {
        let rootObject: Any
        do {
            rootObject = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw CustomRulesError.malformedJSON(error.localizedDescription)
        }
        guard let rawEntries = rootObject as? [Any] else {
            throw CustomRulesError.malformedJSON(
                CoreL10n.string("validator.rule.expectedArray", locale: locale)
            )
        }
        guard !rawEntries.isEmpty else {
            throw CustomRulesError.emptyPayload
        }

        let fallbackInvalid = CoreL10n.string("validator.rule.entry.invalidValue", locale: locale)
        var alterHostname: [String: String] = [:]
        var hosts: [String: String] = [:]
        var validRules = 0

        for (index, rawEntry) in rawEntries.enumerated() {
            let entryNumber = Int64(index + 1)
            guard let tuple = rawEntry as? [Any], tuple.count == 3 else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.listItem",
                        locale: locale,
                        entryNumber,
                        CoreL10n.string("validator.rule.entry.expectedTuple", locale: locale)
                    )
                )
            }
            guard let domains = tuple[0] as? [String] else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.listItem",
                        locale: locale,
                        entryNumber,
                        CoreL10n.string("validator.rule.entry.invalidDomains", locale: locale)
                    )
                )
            }

            let sniRaw: String
            if tuple[1] is NSNull {
                sniRaw = ""
            } else if let s = tuple[1] as? String {
                sniRaw = s.trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.listItem",
                        locale: locale,
                        entryNumber,
                        CoreL10n.string("validator.rule.entry.invalidSNIField", locale: locale)
                    )
                )
            }
            let sniResult = SettingsValidator.validateSNITarget(sniRaw, locale: locale)
            guard sniResult.isValid, let normalizedSNI = sniResult.normalized else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.listItem",
                        locale: locale,
                        entryNumber,
                        sniResult.errorMessage ?? fallbackInvalid
                    )
                )
            }

            let ipRaw: String
            if tuple[2] is NSNull {
                ipRaw = ""
            } else if let ip = tuple[2] as? String {
                ipRaw = ip.trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                throw CustomRulesError.invalidEntry(
                    CoreL10n.format(
                        "validator.rule.entry.listItem",
                        locale: locale,
                        entryNumber,
                        CoreL10n.string("validator.rule.entry.invalidIPField", locale: locale)
                    )
                )
            }

            var keepHost = false
            var normalizedHostTarget = ""
            if !ipRaw.isEmpty && !isLoopbackOrEmptyHost(ipRaw) {
                let hostResult = SettingsValidator.validateHostTarget(ipRaw, locale: locale)
                guard hostResult.isValid, let normalized = hostResult.normalized else {
                    throw CustomRulesError.invalidEntry(
                        CoreL10n.format(
                            "validator.rule.entry.listItem",
                            locale: locale,
                            entryNumber,
                            hostResult.errorMessage ?? fallbackInvalid
                        )
                    )
                }
                // Drop IPv6-only hosts from hosts while keeping alter_hostname.
                let unbracketed = SettingsValidator.stripIPv6Brackets(normalized)
                if !SettingsValidator.isValidIPv6(unbracketed) || SettingsValidator.isValidIPv4(unbracketed) {
                    keepHost = true
                    normalizedHostTarget = normalized
                }
            }

            for rawDomain in domains {
                var domain = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
                if domain.isEmpty { continue }
                if domain.hasPrefix("#") || domain.hasPrefix("^") { continue }
                while domain.hasPrefix("$") {
                    domain.removeFirst()
                }
                domain = SettingsValidator.normalizeRuleHost(domain)
                if domain.isEmpty { continue }

                let expanded: [String]
                if domain == "*t.me" {
                    expanded = ["*.t.me", "t.me"]
                } else if domain == "*telegram.me" {
                    expanded = ["*.telegram.me", "telegram.me"]
                } else {
                    expanded = [domain]
                }

                for pattern in expanded {
                    let pRes = SettingsValidator.validateRuleHostPattern(pattern, locale: locale)
                    guard pRes.isValid, let validPattern = pRes.normalized else { continue }
                    alterHostname[validPattern] = normalizedSNI
                    if keepHost {
                        hosts[validPattern] = normalizedHostTarget
                    }
                    validRules += 1
                }
            }
        }

        guard validRules > 0 else {
            throw CustomRulesError.emptyPayload
        }

        return CustomRulesOverlay(alterHostname: alterHostname, hosts: hosts, exclude: [])
    }

    private static func isLoopbackOrEmptyHost(_ host: String) -> Bool {
        let lowered = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lowered.isEmpty || lowered == "127.0.0.1" || lowered == "::1" || lowered == "0.0.0.0"
    }
}

/// Persisted metadata for the most recent successful upstream rules sync.
public struct RuleSyncMetadata: Codable, Equatable, Sendable {
    public let lastSyncedAt: Date
    public let sourceURL: String
    public let hostsCount: Int
    public let alterCount: Int

    enum CodingKeys: String, CodingKey {
        case lastSyncedAt = "last_synced_at"
        case sourceURL = "source_url"
        case hostsCount = "hosts_count"
        case alterCount = "alter_count"
    }

    public init(
        lastSyncedAt: Date = Date(),
        sourceURL: String,
        hostsCount: Int,
        alterCount: Int
    ) {
        self.lastSyncedAt = lastSyncedAt
        self.sourceURL = sourceURL
        self.hostsCount = hostsCount
        self.alterCount = alterCount
    }

    private static let storageKey = "snirect.rules.syncMetadata.v1"

    private static var sharedDefaults: UserDefaults {
        UserDefaults(suiteName: SnirectConstants.appGroupID) ?? .standard
    }

    public static func load(from defaults: UserDefaults? = nil) -> RuleSyncMetadata? {
        let store = defaults ?? sharedDefaults
        guard let data = store.data(forKey: storageKey),
              let decoded = try? JSONDecoder().decode(RuleSyncMetadata.self, from: data)
        else {
            return nil
        }
        return decoded
    }

    public func save(to defaults: UserDefaults? = nil) {
        guard let data = try? JSONEncoder().encode(self) else { return }
        (defaults ?? Self.sharedDefaults).set(data, forKey: Self.storageKey)
    }

    public static func clear(in defaults: UserDefaults? = nil) {
        (defaults ?? Self.sharedDefaults).removeObject(forKey: storageKey)
    }

    public static func hasUpstreamCacheFile() -> Bool {
        let url = SnirectCoreBridge.resolveSharedDataDir()
            .appendingPathComponent(CustomRulesLimits.upstreamCacheFilename)
        return FileManager.default.fileExists(atPath: url.path)
    }
}
