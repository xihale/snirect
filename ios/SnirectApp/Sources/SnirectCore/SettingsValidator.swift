import Darwin
import Foundation

public struct PortValidationResult: Equatable, Sendable {
    public let isValid: Bool
    public let port: Int?
    public let errorMessage: String?

    public static func valid(_ port: Int) -> PortValidationResult {
        PortValidationResult(isValid: true, port: port, errorMessage: nil)
    }

    public static func invalid(_ message: String) -> PortValidationResult {
        PortValidationResult(isValid: false, port: nil, errorMessage: message)
    }
}

public struct DNSValidationResult: Equatable, Sendable {
    public let isValid: Bool
    public let normalized: String?
    public let errorMessage: String?

    public static func valid(_ normalized: String) -> DNSValidationResult {
        DNSValidationResult(isValid: true, normalized: normalized, errorMessage: nil)
    }

    public static func invalid(_ message: String) -> DNSValidationResult {
        DNSValidationResult(isValid: false, normalized: nil, errorMessage: message)
    }
}

public struct BypassDomainValidationResult: Equatable, Sendable {
    public let isValid: Bool
    public let normalized: String?
    public let errorMessage: String?

    public static func valid(_ normalized: String) -> BypassDomainValidationResult {
        BypassDomainValidationResult(isValid: true, normalized: normalized, errorMessage: nil)
    }

    public static func invalid(_ message: String) -> BypassDomainValidationResult {
        BypassDomainValidationResult(isValid: false, normalized: nil, errorMessage: message)
    }
}

public struct SSIDValidationResult: Equatable, Sendable {
    public let isValid: Bool
    public let normalized: String?
    public let errorMessage: String?

    public static func valid(_ normalized: String) -> SSIDValidationResult {
        SSIDValidationResult(isValid: true, normalized: normalized, errorMessage: nil)
    }

    public static func invalid(_ message: String) -> SSIDValidationResult {
        SSIDValidationResult(isValid: false, normalized: nil, errorMessage: message)
    }
}

public struct RuleFieldValidationResult: Equatable, Sendable {
    public let isValid: Bool
    public let normalized: String?
    public let errorMessage: String?

    public static func valid(_ normalized: String) -> RuleFieldValidationResult {
        RuleFieldValidationResult(isValid: true, normalized: normalized, errorMessage: nil)
    }

    public static func invalid(_ message: String) -> RuleFieldValidationResult {
        RuleFieldValidationResult(isValid: false, normalized: nil, errorMessage: message)
    }
}

public enum SettingsValidator {
    public static var dnsFormatHint: String {
        dnsFormatHint(locale: AppLanguagePreference.resolvedLocale)
    }

    public static func dnsFormatHint(locale: Locale) -> String {
        CoreL10n.string("validator.dns.formatHint", locale: locale)
    }

    public static var bypassFormatHint: String {
        bypassFormatHint(locale: AppLanguagePreference.resolvedLocale)
    }

    public static func bypassFormatHint(locale: Locale) -> String {
        CoreL10n.string("validator.bypass.formatHint", locale: locale)
    }

    public static var ssidFormatHint: String {
        ssidFormatHint(locale: AppLanguagePreference.resolvedLocale)
    }

    public static func ssidFormatHint(locale: Locale) -> String {
        CoreL10n.string("validator.ssid.formatHint", locale: locale)
    }

    public static func validatePort(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> PortValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return .valid(0)
        }
        guard trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = Int(trimmed),
              (0...65535).contains(value)
        else {
            return .invalid(CoreL10n.string("validator.port.invalid", locale: locale))
        }
        return .valid(value)
    }

    /// Validates a DNS upstream entry in alignment with `coredns.NewResolver` (`parseUpstream`),
    /// accepting `https://` (DoH), `tls://` (DoT), `quic://` (DoQ), `tcp://`, `udp://`, or bare IP/host[:port].
    public static func validateDNSUpstream(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> DNSValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .invalid(CoreL10n.string("validator.dns.empty", locale: locale))
        }
        if trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) != nil
            || trimmed.rangeOfCharacter(from: .controlCharacters) != nil
        {
            return .invalid(CoreL10n.string("validator.dns.whitespaceOrControl", locale: locale))
        }

        let hint = dnsFormatHint(locale: locale)

        if let schemeRange = trimmed.range(of: "://") {
            let scheme = String(trimmed[..<schemeRange.lowerBound]).lowercased()
            let remainder = String(trimmed[schemeRange.upperBound...])

            switch scheme {
            case "https":
                return validateDoHURL(trimmed, locale: locale)
            case "tls", "quic", "tcp", "udp":
                guard !remainder.isEmpty else {
                    return .invalid(CoreL10n.string("validator.dns.missingHost", locale: locale))
                }
                if remainder.contains("/") || remainder.contains("?") || remainder.contains("#") {
                    return .invalid(CoreL10n.format("validator.dns.schemeNoPath", locale: locale, scheme))
                }
                guard isValidHostOrHostPort(remainder) else {
                    return .invalid(CoreL10n.format("validator.dns.invalidHostOrPort", locale: locale, hint))
                }
                return .valid(trimmed)
            default:
                return .invalid(CoreL10n.format("validator.dns.unsupportedScheme", locale: locale, scheme, hint))
            }
        }

        if trimmed.contains("/") || trimmed.contains("?") || trimmed.contains("#") {
            return .invalid(CoreL10n.string("validator.dns.bareHostNoPath", locale: locale))
        }

        guard isValidHostOrHostPort(trimmed) else {
            return .invalid(CoreL10n.format("validator.dns.invalidFormat", locale: locale, hint))
        }
        return .valid(trimmed)
    }

    public static func validateBootstrapDNSList(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> (isValid: Bool, entries: [String], errorMessage: String?) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return (true, [], nil)
        }
        let parts = trimmed.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        for entry in parts {
            let result = validateDNSUpstream(entry, locale: locale)
            if !result.isValid {
                let reason = result.errorMessage ?? CoreL10n.string("validator.dns.genericFormatError", locale: locale)
                return (
                    false,
                    [],
                    CoreL10n.format("validator.dns.bootstrapInvalid", locale: locale, entry, reason)
                )
            }
        }
        return (true, parts, nil)
    }

    /// Validates a proxy bypass rule for `NEProxySettings.exceptionList`.
    /// Accepts normalized exact hostnames, `*.example.com` wildcard subdomains,
    /// and IPv4/IPv6 addresses or CIDR blocks. Rejects whitespace, schemes, paths,
    /// ports, empty entries, and unsupported wildcard patterns.
    public static func validateBypassDomain(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> BypassDomainValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .invalid(CoreL10n.string("validator.bypass.empty", locale: locale))
        }
        if trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) != nil
            || trimmed.rangeOfCharacter(from: .controlCharacters) != nil
        {
            return .invalid(CoreL10n.string("validator.bypass.whitespaceOrControl", locale: locale))
        }
        if trimmed.contains("://") {
            return .invalid(CoreL10n.string("validator.bypass.noScheme", locale: locale))
        }
        if trimmed.contains("?") || trimmed.contains("#") {
            return .invalid(CoreL10n.string("validator.bypass.noQueryOrFragment", locale: locale))
        }

        let lowered = trimmed.lowercased()
        let hint = bypassFormatHint(locale: locale)

        // Handle CIDR notation (IPv4/prefix or IPv6/prefix) and reject URL paths.
        if lowered.contains("/") {
            let parts = lowered.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2 else {
                return .invalid(CoreL10n.string("validator.bypass.noPathSingleSlash", locale: locale))
            }
            let rawIP = String(parts[0])
            let prefixPart = String(parts[1])

            let isV4 = isValidIPv4(rawIP)
            let v6IP = stripIPv6Brackets(rawIP)
            let isV6 = !isV4 && isValidIPv6(v6IP)
            guard isV4 || isV6 else {
                let candidateDomain = rawIP.hasPrefix("*.") ? String(rawIP.dropFirst(2)) : rawIP
                if !candidateDomain.hasSuffix("..") && isValidDomain(candidateDomain) {
                    return .invalid(CoreL10n.string("validator.bypass.domainNoPath", locale: locale))
                }
                return .invalid(CoreL10n.format("validator.bypass.invalidCIDR", locale: locale, hint))
            }
            let ipPart = isV4 ? rawIP : v6IP

            guard !prefixPart.isEmpty,
                  prefixPart.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let prefix = Int(prefixPart)
            else {
                return .invalid(CoreL10n.string(
                    isV4 ? "validator.bypass.ipv4PrefixRange" : "validator.bypass.ipv6PrefixRange",
                    locale: locale
                ))
            }
            let maxPrefix = isV4 ? 32 : 128
            guard (0...maxPrefix).contains(prefix) else {
                return .invalid(CoreL10n.string(
                    isV4 ? "validator.bypass.ipv4PrefixRange" : "validator.bypass.ipv6PrefixRange",
                    locale: locale
                ))
            }
            return .valid("\(ipPart)/\(prefix)")
        }

        // Handle wildcard subdomains (`*.example.com`).
        if lowered.contains("*") {
            guard lowered.hasPrefix("*.") else {
                return .invalid(CoreL10n.string("validator.bypass.wildcardFormat", locale: locale))
            }
            let suffix = String(lowered.dropFirst(2))
            guard !suffix.isEmpty, !suffix.contains("*") else {
                return .invalid(CoreL10n.string("validator.bypass.wildcardFormat", locale: locale))
            }
            let normalizedSuffix = suffix.hasSuffix(".") ? String(suffix.dropLast()) : suffix
            guard !normalizedSuffix.hasSuffix("."), isValidDomain(normalizedSuffix) else {
                return .invalid(CoreL10n.string("validator.bypass.wildcardInvalidDomain", locale: locale))
            }
            return .valid("*.\(normalizedSuffix)")
        }

        // Exact IPv4 literal.
        if isValidIPv4(lowered) {
            return .valid(lowered)
        }

        // Exact IPv6 literal (bare or bracketed without port).
        let unbracketed = stripIPv6Brackets(lowered)
        if isValidIPv6(unbracketed) {
            return .valid(unbracketed)
        }

        // Reject host:port or malformed colon syntax.
        if lowered.contains(":") {
            return .invalid(CoreL10n.string("validator.bypass.noPort", locale: locale))
        }

        // Exact hostname.
        let normalizedHost = lowered.hasSuffix(".") ? String(lowered.dropLast()) : lowered
        guard !normalizedHost.hasSuffix("."), isValidDomain(normalizedHost) else {
            return .invalid(CoreL10n.format("validator.bypass.invalidFormat", locale: locale, hint))
        }
        return .valid(normalizedHost)
    }

    /// Normalizes and deduplicates a list of bypass domain/IP/CIDR entries, preserving order.
    public static func normalizeBypassDomains(_ entries: [String]) -> [String] {
        var result: [String] = []
        var seen: Set<String> = []
        for entry in entries {
            let validation = validateBypassDomain(entry)
            if let normalized = validation.normalized, seen.insert(normalized).inserted {
                result.append(normalized)
            }
        }
        return result
    }

    /// Maximum IEEE 802.11 Wi-Fi SSID length in UTF-8 bytes.
    public static let maxSSIDUTF8Bytes = 32

    /// Validates a Wi-Fi SSID for `NEOnDemandRule.ssidMatch`.
    /// Trims leading/trailing whitespace, rejects empty values and control characters,
    /// enforces the 32-byte UTF-8 limit, and rejects duplicates in `existingSSIDs`.
    public static func validateSSID(
        _ raw: String,
        existingSSIDs: Set<String> = [],
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> SSIDValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .invalid(CoreL10n.string("validator.ssid.empty", locale: locale))
        }
        if trimmed.rangeOfCharacter(from: .controlCharacters) != nil
            || trimmed.rangeOfCharacter(from: .newlines) != nil
        {
            return .invalid(CoreL10n.string("validator.ssid.controlCharacters", locale: locale))
        }
        guard trimmed.utf8.count <= maxSSIDUTF8Bytes else {
            return .invalid(CoreL10n.string("validator.ssid.tooLong", locale: locale))
        }
        if existingSSIDs.contains(trimmed) {
            return .invalid(CoreL10n.string("validator.ssid.duplicate", locale: locale))
        }
        return .valid(trimmed)
    }

    /// Normalizes and deduplicates a list of Wi-Fi SSIDs, preserving order and case.
    public static func normalizeSSIDs(_ entries: [String]) -> [String] {
        var result: [String] = []
        var seen: Set<String> = []
        for entry in entries {
            let validation = validateSSID(entry, existingSSIDs: seen)
            if let normalized = validation.normalized, seen.insert(normalized).inserted {
                result.append(normalized)
            }
        }
        return result
    }

    /// Validates a rule host or wildcard pattern in alignment with `rules.ValidatePattern` (`internal/rules/layers.go`).
    public static func validateRuleHostPattern(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> RuleFieldValidationResult {
        let normalized = normalizeRuleHost(raw)
        guard !normalized.isEmpty else {
            return .invalid(CoreL10n.string("validator.rule.patternEmpty", locale: locale))
        }
        if normalized.contains("://")
            || normalized.rangeOfCharacter(from: CharacterSet(charactersIn: " \t\r\n/\\:?#@")) != nil
        {
            return .invalid(CoreL10n.string("validator.rule.patternDisallowedSyntax", locale: locale))
        }
        if normalized == "*" || normalized == "*." {
            return .invalid(CoreL10n.string("validator.rule.patternWildcardNeedsSuffix", locale: locale))
        }
        let body: String
        if normalized.hasPrefix("*.") {
            body = String(normalized.dropFirst(2))
        } else if normalized.hasPrefix("*") {
            body = String(normalized.dropFirst(1))
        } else {
            body = normalized
        }
        if body.isEmpty || body.contains("*") {
            return .invalid(CoreL10n.string("validator.rule.patternSingleLeadingWildcard", locale: locale))
        }
        for scalar in body.unicodeScalars {
            guard isRuleHostScalar(scalar) else {
                return .invalid(CoreL10n.format("validator.rule.patternDisallowedChar", locale: locale, String(scalar)))
            }
        }
        return .valid(normalized)
    }

    /// Validates an SNI override target in alignment with `rules.ValidateSNITarget` (`internal/rules/layers.go`).
    /// An empty string is valid and instructs the proxy to strip SNI.
    public static func validateSNITarget(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> RuleFieldValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return .valid("")
        }
        if trimmed.contains("://")
            || trimmed.rangeOfCharacter(from: CharacterSet(charactersIn: " \t\r\n/\\:?#*")) != nil
        {
            return .invalid(CoreL10n.string("validator.rule.sniInvalid", locale: locale))
        }
        let normalized = normalizeRuleHost(trimmed)
        guard !normalized.isEmpty else {
            return .invalid(CoreL10n.string("validator.rule.sniInvalid", locale: locale))
        }
        for scalar in normalized.unicodeScalars {
            guard isRuleHostScalar(scalar) else {
                return .invalid(CoreL10n.format("validator.rule.sniDisallowedChar", locale: locale, String(scalar)))
            }
        }
        return .valid(normalized)
    }

    /// Validates a host mapping target (IPv4, IPv6, or hostname) in alignment with `rules.ValidateHostTarget`.
    public static func validateHostTarget(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> RuleFieldValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .invalid(CoreL10n.string("validator.rule.hostTargetEmpty", locale: locale))
        }
        if trimmed.contains("://")
            || trimmed.rangeOfCharacter(from: CharacterSet(charactersIn: " \t\r\n/\\?#")) != nil
        {
            return .invalid(CoreL10n.string("validator.rule.hostTargetInvalid", locale: locale))
        }
        if isValidIPv4(trimmed) {
            return .valid(trimmed)
        }
        let unbracketed = stripIPv6Brackets(trimmed)
        if isValidIPv6(unbracketed) {
            return .valid(unbracketed.lowercased())
        }
        if trimmed.contains(":") {
            return .invalid(CoreL10n.string("validator.rule.hostTargetInvalid", locale: locale))
        }
        let normalized = normalizeRuleHost(trimmed)
        guard !normalized.isEmpty, !normalized.contains("*") else {
            return .invalid(CoreL10n.string("validator.rule.hostTargetInvalid", locale: locale))
        }
        for scalar in normalized.unicodeScalars {
            guard isRuleHostScalar(scalar) else {
                return .invalid(CoreL10n.format("validator.rule.hostTargetDisallowedChar", locale: locale, String(scalar)))
            }
        }
        return .valid(normalized)
    }

    /// Validates an upstream rule update URL (`https://` or `http://` with a valid host).
    public static func validateRuleUpdateURL(
        _ raw: String,
        locale: Locale = AppLanguagePreference.resolvedLocale
    ) -> RuleFieldValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .invalid(CoreL10n.string("validator.rule.urlEmpty", locale: locale))
        }
        if trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) != nil
            || trimmed.rangeOfCharacter(from: .controlCharacters) != nil
        {
            return .invalid(CoreL10n.string("validator.rule.urlWhitespace", locale: locale))
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              (scheme == "https" || scheme == "http"),
              let host = components.host,
              !host.isEmpty
        else {
            return .invalid(CoreL10n.string("validator.rule.urlInvalid", locale: locale))
        }
        if let port = components.port, !(1...65535).contains(port) {
            return .invalid(CoreL10n.string("validator.dns.portRange", locale: locale))
        }
        let bareHost = stripIPv6Brackets(host)
        guard isValidIPv4(bareHost) || isValidIPv6(bareHost) || isValidDomain(bareHost) else {
            return .invalid(CoreL10n.string("validator.rule.urlInvalidHost", locale: locale))
        }
        return .valid(trimmed)
    }

    internal static func normalizeRuleHost(_ raw: String) -> String {
        var result = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while result.hasSuffix(".") {
            result.removeLast()
        }
        return result
    }

    private static func isRuleHostScalar(_ scalar: UnicodeScalar) -> Bool {
        let v = scalar.value
        return (v >= 0x61 && v <= 0x7A) // a-z
            || (v >= 0x30 && v <= 0x39) // 0-9
            || v == 0x2E // .
            || v == 0x2D // -
            || v == 0x5F // _
    }
    // MARK: - Private Helpers

    private static func validateDoHURL(_ raw: String, locale: Locale) -> DNSValidationResult {
        guard let components = URLComponents(string: raw),
              components.scheme?.lowercased() == "https",
              let host = components.host,
              !host.isEmpty
        else {
            return .invalid(CoreL10n.string("validator.dns.dohInvalidURL", locale: locale))
        }
        if let port = components.port, !(1...65535).contains(port) {
            return .invalid(CoreL10n.string("validator.dns.portRange", locale: locale))
        }
        let bareHost = stripIPv6Brackets(host)
        guard isValidIPv4(bareHost) || isValidIPv6(bareHost) || isValidDomain(bareHost) else {
            return .invalid(CoreL10n.string("validator.dns.dohInvalidHost", locale: locale))
        }
        return .valid(raw)
    }

    private static func isValidHostOrHostPort(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }

        // Bracketed IPv6: [2001:db8::1] or [2001:db8::1]:853
        if value.hasPrefix("[") {
            guard let closeIdx = value.firstIndex(of: "]") else { return false }
            let ipPart = String(value[value.index(after: value.startIndex)..<closeIdx])
            guard isValidIPv6(ipPart) else { return false }
            let afterBracket = value.index(after: closeIdx)
            if afterBracket == value.endIndex {
                return true
            }
            guard value[afterBracket] == ":" else { return false }
            let portStr = String(value[value.index(after: afterBracket)...])
            return isValidPortNumber(portStr)
        }

        // Unbracketed IPv6 literal (contains multiple colons)
        if isValidIPv6(value) {
            return true
        }

        // Split host:port when a single colon is present
        let colonCount = value.filter { $0 == ":" }.count
        if colonCount == 1, let colonIdx = value.lastIndex(of: ":") {
            let host = String(value[..<colonIdx])
            let portStr = String(value[value.index(after: colonIdx)...])
            guard !host.isEmpty, isValidPortNumber(portStr) else { return false }
            return isValidIPv4(host) || isValidDomain(host)
        }
        if colonCount > 1 {
            return false
        }

        return isValidIPv4(value) || isValidDomain(value)
    }

    private static func isValidPortNumber(_ raw: String) -> Bool {
        guard !raw.isEmpty,
              raw.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = Int(raw),
              (1...65535).contains(port)
        else {
            return false
        }
        return true
    }

    internal static func stripIPv6Brackets(_ host: String) -> String {
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            return String(host.dropFirst().dropLast())
        }
        return host
    }

    internal static func isValidIPv4(_ host: String) -> Bool {
        var addr = in_addr()
        return host.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    internal static func isValidIPv6(_ host: String) -> Bool {
        var addr = in6_addr()
        return host.withCString { inet_pton(AF_INET6, $0, &addr) == 1 }
    }

    private static func isValidDomain(_ host: String) -> Bool {
        var trimmed = host
        if trimmed.hasSuffix(".") {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty, trimmed.count <= 253 else { return false }
        let labels = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        // Require at least two labels so bare garbage words like "invalid" are rejected.
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return false }
            guard label.first != "-", label.last != "-" else { return false }
            for ch in label {
                guard ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-") else {
                    return false
                }
            }
        }
        // RFC 3696: TLD cannot be all-numeric (also rejects invalid IPv4 like 999.999.999.999).
        if let last = labels.last, last.allSatisfy({ $0.isASCII && $0.isNumber }) {
            return false
        }
        return true
    }
}
