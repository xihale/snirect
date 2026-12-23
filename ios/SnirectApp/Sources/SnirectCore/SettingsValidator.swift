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

public enum SettingsValidator {
    public static var dnsFormatHint: String {
        dnsFormatHint(locale: AppLanguagePreference.resolvedLocale)
    }

    public static func dnsFormatHint(locale: Locale) -> String {
        CoreL10n.string("validator.dns.formatHint", locale: locale)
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

    private static func stripIPv6Brackets(_ host: String) -> String {
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            return String(host.dropFirst().dropLast())
        }
        return host
    }

    private static func isValidIPv4(_ host: String) -> Bool {
        var addr = in_addr()
        return host.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private static func isValidIPv6(_ host: String) -> Bool {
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
