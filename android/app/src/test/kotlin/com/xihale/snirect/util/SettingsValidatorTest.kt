package com.xihale.snirect.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsValidatorTest {

    @Test
    fun validateMtu_acceptsBoundariesAndTypicalValues() {
        assertEquals(SettingsValidator.MtuValidationResult.Valid(1280), SettingsValidator.validateMtu("1280"))
        assertEquals(SettingsValidator.MtuValidationResult.Valid(1500), SettingsValidator.validateMtu("1500"))
        assertEquals(SettingsValidator.MtuValidationResult.Valid(9000), SettingsValidator.validateMtu("9000"))
    }

    @Test
    fun validateMtu_rejectsOutOfRangeAndMalformedInputs() {
        assertEquals(SettingsValidator.MtuValidationResult.OutOfRange, SettingsValidator.validateMtu(""))
        assertEquals(SettingsValidator.MtuValidationResult.OutOfRange, SettingsValidator.validateMtu("0"))
        assertEquals(SettingsValidator.MtuValidationResult.OutOfRange, SettingsValidator.validateMtu("1279"))
        assertEquals(SettingsValidator.MtuValidationResult.OutOfRange, SettingsValidator.validateMtu("9001"))
        assertEquals(SettingsValidator.MtuValidationResult.OutOfRange, SettingsValidator.validateMtu("abc"))
    }

    @Test
    fun validateUpstreamDns_acceptsSupportedSchemesAndIpLiterals() {
        val validInputs = listOf(
            "https://dns.google/dns-query",
            "https://1.1.1.1/dns-query",
            "https://[2606:4700:4700::1111]/dns-query",
            "tls://dns.google",
            "tls://dns.google:853",
            "tls://223.5.5.5",
            "tls://223.5.5.5:853",
            "tls://[2606:4700:4700::1111]:853",
            "udp://8.8.8.8:53",
            "8.8.8.8",
            "8.8.8.8:53",
            "2606:4700:4700::1111"
        )
        for (input in validInputs) {
            val result = SettingsValidator.validateUpstreamDns(input, emptyList())
            assertEquals(
                "Expected valid for $input",
                SettingsValidator.UpstreamDnsValidationResult.Valid(input),
                result
            )
        }
    }

    @Test
    fun validateUpstreamDns_rejectsMalformedAndUnsupportedSchemes() {
        val invalidInputs = listOf(
            "http://dns.google/dns-query",
            "ftp://8.8.8.8",
            "https://",
            "https://dns.google/dns query",
            "tls://",
            "tls://223.5.5.5:0",
            "tls://223.5.5.5:70000",
            "tls://223.5.5.5/path",
            "not-a-host",
            "999.999.999.999",
            "8.8.8.8:abc"
        )
        for (input in invalidInputs) {
            val result = SettingsValidator.validateUpstreamDns(input, emptyList())
            assertEquals(
                "Expected InvalidFormat for $input",
                SettingsValidator.UpstreamDnsValidationResult.InvalidFormat,
                result
            )
        }
    }

    @Test
    fun validateUpstreamDns_rejectsDuplicatesButAllowsEditingSameIndex() {
        val existing = listOf("https://dns.google/dns-query", "tls://223.5.5.5")

        assertEquals(
            SettingsValidator.UpstreamDnsValidationResult.Duplicate,
            SettingsValidator.validateUpstreamDns("tls://223.5.5.5", existing, editingIndex = null)
        )
        assertEquals(
            SettingsValidator.UpstreamDnsValidationResult.Duplicate,
            SettingsValidator.validateUpstreamDns("TLS://223.5.5.5", existing, editingIndex = 0)
        )
        assertEquals(
            SettingsValidator.UpstreamDnsValidationResult.Valid("tls://223.5.5.5"),
            SettingsValidator.validateUpstreamDns("tls://223.5.5.5", existing, editingIndex = 1)
        )
    }

    @Test
    fun validateBootstrapDns_acceptsIpLiteralsAndEmptyInput() {
        assertEquals(
            SettingsValidator.BootstrapDnsValidationResult.Valid(emptyList()),
            SettingsValidator.validateBootstrapDns("")
        )
        assertEquals(
            SettingsValidator.BootstrapDnsValidationResult.Valid(
                listOf("tls://223.5.5.5", "udp://8.8.8.8:53", "https://[2606:4700:4700::1111]/dns-query", "1.1.1.1")
            ),
            SettingsValidator.validateBootstrapDns(
                "tls://223.5.5.5, udp://8.8.8.8:53, https://[2606:4700:4700::1111]/dns-query, 1.1.1.1"
            )
        )
    }

    @Test
    fun validateBootstrapDns_rejectsHostnamesAndMalformedEntries() {
        val hostnameResult = SettingsValidator.validateBootstrapDns("tls://dns.google")
        assertTrue(hostnameResult is SettingsValidator.BootstrapDnsValidationResult.Invalid)
        assertEquals(
            "tls://dns.google",
            (hostnameResult as SettingsValidator.BootstrapDnsValidationResult.Invalid).invalidEntry
        )

        val mixedResult = SettingsValidator.validateBootstrapDns("tls://223.5.5.5, https://dns.google/dns-query")
        assertTrue(mixedResult is SettingsValidator.BootstrapDnsValidationResult.Invalid)
        assertEquals(
            "https://dns.google/dns-query",
            (mixedResult as SettingsValidator.BootstrapDnsValidationResult.Invalid).invalidEntry
        )
    }

    @Test
    fun validateExcludeDomainPattern_acceptsDomainsAndLeadingWildcards() {
        val exact = SettingsValidator.validateExcludeDomainPattern("  API.Broken-Site.org. ")
        assertTrue(exact is SettingsValidator.ExcludeDomainValidationResult.Valid)
        assertEquals("api.broken-site.org", (exact as SettingsValidator.ExcludeDomainValidationResult.Valid).normalized)

        val wildcard = SettingsValidator.validateExcludeDomainPattern("*.internal.corp")
        assertTrue(wildcard is SettingsValidator.ExcludeDomainValidationResult.Valid)
        assertEquals("*.internal.corp", (wildcard as SettingsValidator.ExcludeDomainValidationResult.Valid).normalized)
    }

    @Test
    fun validateExcludeDomainPattern_rejectsBlankDuplicatesAndInvalidPatterns() {
        assertTrue(
            SettingsValidator.validateExcludeDomainPattern(
                "   "
            ) is SettingsValidator.ExcludeDomainValidationResult.Blank
        )
        assertTrue(
            SettingsValidator.validateExcludeDomainPattern("example.com", listOf("EXAMPLE.COM"))
                is SettingsValidator.ExcludeDomainValidationResult.Duplicate
        )
        listOf("*", "*.", "https://example.com", "example.com/path", "foo.*.bar", "example.com:443").forEach { bad ->
            assertTrue(
                "Expected invalid for $bad",
                SettingsValidator.validateExcludeDomainPattern(
                    bad
                ) is SettingsValidator.ExcludeDomainValidationResult.InvalidFormat
            )
        }
    }

    @Test
    fun validateRuleUpdateUrl_acceptsHttpAndHttpsAndRejectsInvalid() {
        val https = SettingsValidator.validateRuleUpdateUrl(
            " https://raw.githubusercontent.com/org/repo/main/rules.json "
        )
        assertTrue(https is SettingsValidator.RuleUpdateUrlValidationResult.Valid)
        assertEquals(
            "https://raw.githubusercontent.com/org/repo/main/rules.json",
            (https as SettingsValidator.RuleUpdateUrlValidationResult.Valid).normalized
        )

        assertTrue(SettingsValidator.validateRuleUpdateUrl("") is SettingsValidator.RuleUpdateUrlValidationResult.Blank)
        assertTrue(
            SettingsValidator.validateRuleUpdateUrl("https://a.example/r.json", listOf("https://a.example/r.json"))
                is SettingsValidator.RuleUpdateUrlValidationResult.Duplicate
        )
        listOf("ftp://example.com/rules.json", "not a url", "https://", "file:///etc/hosts").forEach { bad ->
            assertTrue(
                "Expected invalid for $bad",
                SettingsValidator.validateRuleUpdateUrl(
                    bad
                ) is SettingsValidator.RuleUpdateUrlValidationResult.InvalidFormat
            )
        }
    }
    fun validateProxyHost_acceptsValidIPv4AndIPv6Literals() {
        assertEquals(
            SettingsValidator.ProxyHostValidationResult.Valid("127.0.0.1"),
            SettingsValidator.validateProxyHost(" 127.0.0.1 ")
        )
        assertEquals(
            SettingsValidator.ProxyHostValidationResult.Valid("0.0.0.0"),
            SettingsValidator.validateProxyHost("0.0.0.0")
        )
        assertEquals(
            SettingsValidator.ProxyHostValidationResult.Valid("::1"),
            SettingsValidator.validateProxyHost("::1")
        )
        assertEquals(
            SettingsValidator.ProxyHostValidationResult.Valid("::1"),
            SettingsValidator.validateProxyHost("[::1]")
        )
        assertEquals(
            SettingsValidator.ProxyHostValidationResult.Valid("::"),
            SettingsValidator.validateProxyHost("::")
        )
        assertEquals(
            SettingsValidator.ProxyHostValidationResult.Valid("localhost"),
            SettingsValidator.validateProxyHost("LOCALHOST")
        )
    }

    @Test
    fun validateProxyHost_rejectsBlankHostnamesAndMalformedLiterals() {
        val invalid = listOf("", "   ", "example.com", "999.0.0.1", "127.0.0.1:8080", "[::1]:8080")
        for (input in invalid) {
            assertEquals(
                "Expected Invalid for '$input'",
                SettingsValidator.ProxyHostValidationResult.Invalid,
                SettingsValidator.validateProxyHost(input)
            )
        }
    }

    @Test
    fun validateProxyPort_acceptsBoundariesAndRejectsOutOfRange() {
        assertEquals(SettingsValidator.ProxyPortValidationResult.Valid(1), SettingsValidator.validateProxyPort("1"))
        assertEquals(
            SettingsValidator.ProxyPortValidationResult.Valid(8080),
            SettingsValidator.validateProxyPort(" 8080 ")
        )
        assertEquals(
            SettingsValidator.ProxyPortValidationResult.Valid(65535),
            SettingsValidator.validateProxyPort("65535")
        )

        val invalid = listOf("", "0", "-1", "65536", "abc")
        for (input in invalid) {
            assertEquals(
                "Expected OutOfRange for '$input'",
                SettingsValidator.ProxyPortValidationResult.OutOfRange,
                SettingsValidator.validateProxyPort(input)
            )
        }
    }

    @Test
    fun formatProxyEndpoint_bracketsIPv6AndLeavesIPv4Unbracketed() {
        assertEquals("127.0.0.1:8080", SettingsValidator.formatProxyEndpoint("127.0.0.1", 8080))
        assertEquals("[::1]:8080", SettingsValidator.formatProxyEndpoint("::1", 8080))
        assertEquals("[::1]:8080", SettingsValidator.formatProxyEndpoint("[::1]", 8080))
        assertEquals("[::]:9090", SettingsValidator.formatProxyEndpoint("::", 9090))
    }
}
