package com.xihale.snirect.util

import java.net.URI

/**
 * Pure, deterministic validators for VPN settings inputs (MTU, upstream DNS,
 * and bootstrap DNS). Kept free of Android framework and network calls so they
 * can be exercised directly in JVM unit tests and inline in Compose dialogs.
 */
object SettingsValidator {
    const val MIN_MTU = 1280
    const val MAX_MTU = 9000
    const val MIN_PROXY_PORT = 1
    const val MAX_PROXY_PORT = 65535

    private val SUPPORTED_SCHEMES = setOf("https", "tls", "udp")
    private val HOSTNAME_LABEL_REGEX = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

    sealed interface MtuValidationResult {
        data class Valid(val value: Int) : MtuValidationResult
        data object OutOfRange : MtuValidationResult
    }

    sealed interface ProxyHostValidationResult {
        data class Valid(val normalized: String) : ProxyHostValidationResult
        data object Invalid : ProxyHostValidationResult
    }

    sealed interface ProxyPortValidationResult {
        data class Valid(val value: Int) : ProxyPortValidationResult
        data object OutOfRange : ProxyPortValidationResult
    }

    sealed interface UpstreamDnsValidationResult {
        data class Valid(val normalized: String) : UpstreamDnsValidationResult
        data object Blank : UpstreamDnsValidationResult
        data object InvalidFormat : UpstreamDnsValidationResult
        data object Duplicate : UpstreamDnsValidationResult
    }

    sealed interface BootstrapDnsValidationResult {
        data class Valid(val entries: List<String>) : BootstrapDnsValidationResult
        data class Invalid(val invalidEntry: String) : BootstrapDnsValidationResult
    }

    sealed interface ExcludeDomainValidationResult {
        data class Valid(val normalized: String) : ExcludeDomainValidationResult
        data object Blank : ExcludeDomainValidationResult
        data object InvalidFormat : ExcludeDomainValidationResult
        data object Duplicate : ExcludeDomainValidationResult
    }

    sealed interface RuleUpdateUrlValidationResult {
        data class Valid(val normalized: String) : RuleUpdateUrlValidationResult
        data object Blank : RuleUpdateUrlValidationResult
        data object InvalidFormat : RuleUpdateUrlValidationResult
        data object Duplicate : RuleUpdateUrlValidationResult
    }

    fun validateMtu(input: String): MtuValidationResult {
        val parsed = input.trim().toIntOrNull() ?: return MtuValidationResult.OutOfRange
        return if (parsed in MIN_MTU..MAX_MTU) {
            MtuValidationResult.Valid(parsed)
        } else {
            MtuValidationResult.OutOfRange
        }
    }

    fun validateProxyHost(input: String): ProxyHostValidationResult {
        val trimmed = input.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) {
            return ProxyHostValidationResult.Invalid
        }
        val unbracketed = if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length > 2) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
        return when {
            isValidIpv4(unbracketed) -> ProxyHostValidationResult.Valid(unbracketed)
            isValidIpv6(unbracketed) -> ProxyHostValidationResult.Valid(unbracketed)
            unbracketed.equals("localhost", ignoreCase = true) -> ProxyHostValidationResult.Valid("localhost")
            else -> ProxyHostValidationResult.Invalid
        }
    }

    fun validateProxyPort(input: String): ProxyPortValidationResult {
        val parsed = input.trim().toIntOrNull() ?: return ProxyPortValidationResult.OutOfRange
        return if (parsed in MIN_PROXY_PORT..MAX_PROXY_PORT) {
            ProxyPortValidationResult.Valid(parsed)
        } else {
            ProxyPortValidationResult.OutOfRange
        }
    }

    fun formatProxyEndpoint(host: String, port: Int): String {
        val cleanHost = host.trim().removePrefix("[").removeSuffix("]")
        return if (cleanHost.contains(':')) {
            "[$cleanHost]:$port"
        } else {
            "$cleanHost:$port"
        }
    }

    fun validateUpstreamDns(
        input: String,
        existing: List<String>,
        editingIndex: Int? = null
    ): UpstreamDnsValidationResult {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return UpstreamDnsValidationResult.Blank

        if (!isValidDnsEndpoint(trimmed, requireIpLiteral = false)) {
            return UpstreamDnsValidationResult.InvalidFormat
        }

        val isDuplicate = existing.withIndex().any { (index, value) ->
            index != editingIndex && value.trim().equals(trimmed, ignoreCase = true)
        }
        if (isDuplicate) return UpstreamDnsValidationResult.Duplicate

        return UpstreamDnsValidationResult.Valid(trimmed)
    }

    fun validateBootstrapDns(input: String): BootstrapDnsValidationResult {
        val entries = parseBootstrapEntries(input)
        for (entry in entries) {
            if (!isValidDnsEndpoint(entry, requireIpLiteral = true)) {
                return BootstrapDnsValidationResult.Invalid(entry)
            }
        }
        return BootstrapDnsValidationResult.Valid(entries)
    }

    fun parseBootstrapEntries(input: String): List<String> =
        input.split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    /**
     * Validates a domain or leading-wildcard pattern (e.g. `example.com`, `*.internal.corp`),
     * mirroring `internal/rules/layers.go`'s `ValidatePattern`.
     */
    fun validateExcludeDomainPattern(
        input: String,
        existing: List<String> = emptyList(),
    ): ExcludeDomainValidationResult {
        val normalized = input.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) return ExcludeDomainValidationResult.Blank

        if (normalized.contains("://") || normalized.any { it in " \t\r\n/\\:?#@" }) {
            return ExcludeDomainValidationResult.InvalidFormat
        }
        if (normalized == "*" || normalized == "*.") {
            return ExcludeDomainValidationResult.InvalidFormat
        }
        val body = when {
            normalized.startsWith("*.") -> normalized.substring(2)
            normalized.startsWith("*") -> normalized.substring(1)
            else -> normalized
        }
        if (body.isEmpty() || body.contains('*')) {
            return ExcludeDomainValidationResult.InvalidFormat
        }
        val validChars = body.all { c ->
            c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '.' || c == '_'
        }
        if (!validChars) {
            return ExcludeDomainValidationResult.InvalidFormat
        }

        if (existing.any { it.trim().trimEnd('.').equals(normalized, ignoreCase = true) }) {
            return ExcludeDomainValidationResult.Duplicate
        }
        return ExcludeDomainValidationResult.Valid(normalized)
    }

    /**
     * Validates an HTTP(S) mirror URL for upstream rule updates.
     */
    fun validateRuleUpdateUrl(
        input: String,
        existing: List<String> = emptyList(),
    ): RuleUpdateUrlValidationResult {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return RuleUpdateUrlValidationResult.Blank
        if (trimmed.any { it.isWhitespace() }) return RuleUpdateUrlValidationResult.InvalidFormat

        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return RuleUpdateUrlValidationResult.InvalidFormat
        }
        val scheme = uri.scheme?.lowercase()
        if (scheme != "https" && scheme != "http") {
            return RuleUpdateUrlValidationResult.InvalidFormat
        }
        val host = uri.host ?: return RuleUpdateUrlValidationResult.InvalidFormat
        if (uri.port != -1 && uri.port !in 1..65535) {
            return RuleUpdateUrlValidationResult.InvalidFormat
        }
        val unbracketedHost = if (host.startsWith("[") && host.endsWith("]")) {
            host.substring(1, host.length - 1)
        } else {
            host
        }
        if (!isValidHost(unbracketedHost, requireIpLiteral = false)) {
            return RuleUpdateUrlValidationResult.InvalidFormat
        }
        if (existing.any { it.trim().equals(trimmed, ignoreCase = true) }) {
            return RuleUpdateUrlValidationResult.Duplicate
        }
        return RuleUpdateUrlValidationResult.Valid(trimmed)
    }

    private fun isValidDnsEndpoint(raw: String, requireIpLiteral: Boolean): Boolean {
        if (raw.isEmpty() || raw.any { it.isWhitespace() }) return false

        val schemeSeparator = raw.indexOf("://")
        if (schemeSeparator >= 0) {
            val scheme = raw.substring(0, schemeSeparator).lowercase()
            if (scheme !in SUPPORTED_SCHEMES) return false

            return if (scheme == "https") {
                isValidHttpsEndpoint(raw, requireIpLiteral)
            } else {
                val remainder = raw.substring(schemeSeparator + 3)
                if (remainder.isEmpty() || remainder.contains('/') || remainder.contains('?') || remainder.contains('#')) {
                    return false
                }
                isValidHostPort(remainder, requireIpLiteral)
            }
        }

        // Bare host/IP with optional port (plain UDP).
        if (raw.contains('/') || raw.contains('?') || raw.contains('#')) return false
        return isValidHostPort(raw, requireIpLiteral)
    }

    private fun isValidHttpsEndpoint(raw: String, requireIpLiteral: Boolean): Boolean {
        val uri = try {
            URI(raw)
        } catch (_: Exception) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        val host = uri.host ?: return false
        if (uri.port != -1 && uri.port !in 1..65535) return false

        val unbracketedHost = if (host.startsWith("[") && host.endsWith("]")) {
            host.substring(1, host.length - 1)
        } else {
            host
        }
        return isValidHost(unbracketedHost, requireIpLiteral)
    }

    private fun isValidHostPort(hostPort: String, requireIpLiteral: Boolean): Boolean {
        if (hostPort.isEmpty()) return false

        // Bracketed IPv6: [2606:4700:4700::1111] or [2606:4700:4700::1111]:853
        if (hostPort.startsWith("[")) {
            val closeBracket = hostPort.indexOf(']')
            if (closeBracket <= 1) return false
            val ipv6 = hostPort.substring(1, closeBracket)
            if (!isValidIpv6(ipv6)) return false
            val rest = hostPort.substring(closeBracket + 1)
            if (rest.isEmpty()) return true
            if (!rest.startsWith(":")) return false
            return isValidPort(rest.substring(1))
        }

        val firstColon = hostPort.indexOf(':')
        val lastColon = hostPort.lastIndexOf(':')
        // Multiple colons without brackets => bare IPv6 literal (no port).
        if (firstColon != lastColon) {
            return isValidIpv6(hostPort)
        }

        // Single colon => host:port
        if (firstColon >= 0) {
            val host = hostPort.substring(0, firstColon)
            val portStr = hostPort.substring(firstColon + 1)
            return isValidHost(host, requireIpLiteral) && isValidPort(portStr)
        }

        return isValidHost(hostPort, requireIpLiteral)
    }

    private fun isValidPort(portStr: String): Boolean {
        if (portStr.isEmpty() || !portStr.all { it.isDigit() }) return false
        val port = portStr.toIntOrNull() ?: return false
        return port in 1..65535
    }

    private fun isValidHost(host: String, requireIpLiteral: Boolean): Boolean {
        if (host.isEmpty()) return false
        if (isValidIpv4(host) || isValidIpv6(host)) return true
        if (requireIpLiteral) return false
        return isValidHostname(host)
    }

    internal fun isValidIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return false
            if (part.length > 1 && part.startsWith('0')) return false
            val num = part.toIntOrNull() ?: return false
            num in 0..255
        }
    }

    internal fun isValidIpv6(value: String): Boolean {
        if (value.isEmpty() || !value.contains(':')) return false
        if (value.contains(":::")) return false

        val doubleColonSplit = value.split("::")
        if (doubleColonSplit.size > 2) return false

        val leftGroups = if (doubleColonSplit[0].isEmpty()) emptyList() else doubleColonSplit[0].split(':')
        val rightGroups = if (doubleColonSplit.size == 2 && doubleColonSplit[1].isNotEmpty()) {
            doubleColonSplit[1].split(':')
        } else {
            emptyList()
        }

        // Check for embedded IPv4 suffix (e.g. ::ffff:192.0.2.128)
        val hasIpv4Suffix = rightGroups.lastOrNull()?.contains('.') == true ||
            (doubleColonSplit.size == 1 && leftGroups.lastOrNull()?.contains('.') == true)

        val effectiveLeft: List<String>
        val effectiveRight: List<String>
        val ipv4GroupWeight: Int

        if (hasIpv4Suffix) {
            if (doubleColonSplit.size == 2) {
                val ipv4Part = rightGroups.last()
                if (!isValidIpv4(ipv4Part)) return false
                effectiveLeft = leftGroups
                effectiveRight = rightGroups.dropLast(1)
            } else {
                val ipv4Part = leftGroups.last()
                if (!isValidIpv4(ipv4Part)) return false
                effectiveLeft = leftGroups.dropLast(1)
                effectiveRight = emptyList()
            }
            ipv4GroupWeight = 2
        } else {
            effectiveLeft = leftGroups
            effectiveRight = rightGroups
            ipv4GroupWeight = 0
        }

        val allHexGroups = effectiveLeft + effectiveRight
        if (!allHexGroups.all { group ->
                group.length in 1..4 && group.all { ch ->
                    ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F'
                }
            }
        ) {
            return false
        }

        val totalGroups = allHexGroups.size + ipv4GroupWeight
        return if (doubleColonSplit.size == 2) {
            totalGroups < 8
        } else {
            totalGroups == 8
        }
    }

    internal fun isValidHostname(value: String): Boolean {
        if (value.length > 253 || !value.contains('.')) return false
        val labels = value.split('.')
        if (labels.any { !HOSTNAME_LABEL_REGEX.matches(it) }) return false
        // Reject all-numeric TLDs (e.g. malformed IPv4 like 999.999.999.999)
        return !labels.last().all { it.isDigit() }
    }
}
