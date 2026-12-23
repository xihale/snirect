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

public enum SettingsValidator {
    public static let dnsFormatHint = "支持 https://、tls://、quic://、tcp://、udp:// 或 IP/域名（如 https://dns.alidns.com/dns-query、tls://223.5.5.5、1.1.1.1）"
    public static let bypassFormatHint = "支持精确域名（example.com）、通配符子域名（*.example.com）或 IP / CIDR（192.168.1.1、10.0.0.0/8、fd00::/8）"

    public static func validatePort(_ raw: String) -> PortValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return .valid(0)
        }
        guard trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = Int(trimmed),
              (0...65535).contains(value)
        else {
            return .invalid("端口必须为 0 或 1–65535 之间的整数")
        }
        return .valid(value)
    }

    /// Validates a DNS upstream entry in alignment with `coredns.NewResolver` (`parseUpstream`),
    /// accepting `https://` (DoH), `tls://` (DoT), `quic://` (DoQ), `tcp://`, `udp://`, or bare IP/host[:port].
    public static func validateDNSUpstream(_ raw: String) -> DNSValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .invalid("请输入上游 DNS 地址")
        }
        if trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) != nil
            || trimmed.rangeOfCharacter(from: .controlCharacters) != nil
        {
            return .invalid("地址不能包含空格或控制字符")
        }

        if let schemeRange = trimmed.range(of: "://") {
            let scheme = String(trimmed[..<schemeRange.lowerBound]).lowercased()
            let remainder = String(trimmed[schemeRange.upperBound...])

            switch scheme {
            case "https":
                return validateDoHURL(trimmed)
            case "tls", "quic", "tcp", "udp":
                guard !remainder.isEmpty else {
                    return .invalid("缺少服务器主机或 IP 地址")
                }
                if remainder.contains("/") || remainder.contains("?") || remainder.contains("#") {
                    return .invalid("\(scheme):// 地址不能包含路径，请仅填写主机或 IP（可选端口）")
                }
                guard isValidHostOrHostPort(remainder) else {
                    return .invalid("主机或端口格式无效。\(dnsFormatHint)")
                }
                return .valid(trimmed)
            default:
                return .invalid("不支持的协议「\(scheme)://」。\(dnsFormatHint)")
            }
        }

        if trimmed.contains("/") || trimmed.contains("?") || trimmed.contains("#") {
            return .invalid("裸主机地址不能包含路径；若使用 DoH 请以 https:// 开头")
        }

        guard isValidHostOrHostPort(trimmed) else {
            return .invalid("格式无效。\(dnsFormatHint)")
        }
        return .valid(trimmed)
    }

    public static func validateBootstrapDNSList(_ raw: String) -> (isValid: Bool, entries: [String], errorMessage: String?) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return (true, [], nil)
        }
        let parts = trimmed.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        for entry in parts {
            let result = validateDNSUpstream(entry)
            if !result.isValid {
                return (false, [], "引导 DNS「\(entry)」无效：\(result.errorMessage ?? "格式错误")")
            }
        }
        return (true, parts, nil)
    }

    /// Validates a proxy bypass rule for `NEProxySettings.exceptionList`.
    /// Accepts normalized exact hostnames, `*.example.com` wildcard subdomains,
    /// and IPv4/IPv6 addresses or CIDR blocks. Rejects whitespace, schemes, paths,
    /// ports, empty entries, and unsupported wildcard patterns.
    public static func validateBypassDomain(_ raw: String) -> BypassDomainValidationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .invalid("请输入要绕过的域名或 IP/CIDR")
        }
        if trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) != nil
            || trimmed.rangeOfCharacter(from: .controlCharacters) != nil
        {
            return .invalid("规则不能包含空格或控制字符")
        }
        if trimmed.contains("://") {
            return .invalid("请勿包含协议前缀（如 https://），仅填写域名或 IP/CIDR")
        }
        if trimmed.contains("?") || trimmed.contains("#") {
            return .invalid("规则不能包含查询参数或锚点")
        }

        let lowered = trimmed.lowercased()

        // Handle CIDR notation (IPv4/prefix or IPv6/prefix) and reject URL paths.
        if lowered.contains("/") {
            let parts = lowered.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2 else {
                return .invalid("规则不能包含路径；CIDR 仅支持单个斜杠（如 10.0.0.0/8）")
            }
            let rawIP = String(parts[0])
            let prefixPart = String(parts[1])

            let isV4 = isValidIPv4(rawIP)
            let v6IP = stripIPv6Brackets(rawIP)
            let isV6 = !isV4 && isValidIPv6(v6IP)
            guard isV4 || isV6 else {
                let candidateDomain = rawIP.hasPrefix("*.") ? String(rawIP.dropFirst(2)) : rawIP
                if !candidateDomain.hasSuffix("..") && isValidDomain(candidateDomain) {
                    return .invalid("域名规则不能包含路径")
                }
                return .invalid("CIDR 格式无效。\(bypassFormatHint)")
            }
            let ipPart = isV4 ? rawIP : v6IP

            guard !prefixPart.isEmpty,
                  prefixPart.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let prefix = Int(prefixPart)
            else {
                return .invalid(isV4 ? "IPv4 CIDR 前缀长度必须在 0–32 之间" : "IPv6 CIDR 前缀长度必须在 0–128 之间")
            }
            let maxPrefix = isV4 ? 32 : 128
            guard (0...maxPrefix).contains(prefix) else {
                return .invalid(isV4 ? "IPv4 CIDR 前缀长度必须在 0–32 之间" : "IPv6 CIDR 前缀长度必须在 0–128 之间")
            }
            return .valid("\(ipPart)/\(prefix)")
        }

        // Handle wildcard subdomains (`*.example.com`).
        if lowered.contains("*") {
            guard lowered.hasPrefix("*.") else {
                return .invalid("通配符仅支持 *.example.com 格式")
            }
            let suffix = String(lowered.dropFirst(2))
            guard !suffix.isEmpty, !suffix.contains("*") else {
                return .invalid("通配符仅支持 *.example.com 格式")
            }
            let normalizedSuffix = suffix.hasSuffix(".") ? String(suffix.dropLast()) : suffix
            guard !normalizedSuffix.hasSuffix("."), isValidDomain(normalizedSuffix) else {
                return .invalid("通配符域名格式无效，示例：*.example.com")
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
            return .invalid("不支持指定端口，请仅填写域名或 IP/CIDR")
        }

        // Exact hostname.
        let normalizedHost = lowered.hasSuffix(".") ? String(lowered.dropLast()) : lowered
        guard !normalizedHost.hasSuffix("."), isValidDomain(normalizedHost) else {
            return .invalid("格式无效。\(bypassFormatHint)")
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

    // MARK: - Private Helpers

    private static func validateDoHURL(_ raw: String) -> DNSValidationResult {
        guard let components = URLComponents(string: raw),
              components.scheme?.lowercased() == "https",
              let host = components.host,
              !host.isEmpty
        else {
            return .invalid("DoH 地址格式无效，示例：https://dns.alidns.com/dns-query")
        }
        if let port = components.port, !(1...65535).contains(port) {
            return .invalid("端口必须在 1–65535 之间")
        }
        let bareHost = stripIPv6Brackets(host)
        guard isValidIPv4(bareHost) || isValidIPv6(bareHost) || isValidDomain(bareHost) else {
            return .invalid("DoH 主机名无效，示例：https://dns.alidns.com/dns-query")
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
