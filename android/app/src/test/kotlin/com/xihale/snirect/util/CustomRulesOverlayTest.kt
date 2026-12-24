package com.xihale.snirect.util

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CustomRulesOverlayTest {

    @Test
    fun validatePattern_acceptsExactAndLeadingWildcards() {
        assertNull(RuleValidator.validatePattern("example.com"))
        assertNull(RuleValidator.validatePattern("*.example.com"))
        assertNull(RuleValidator.validatePattern("*example.com"))
        assertNull(RuleValidator.validatePattern("Sub.Domain-1.example.com."))
    }

    @Test
    fun validatePattern_rejectsInvalidPatterns() {
        val invalid = listOf(
            "",
            "   ",
            "*",
            "*.",
            "https://example.com",
            "example.com/path",
            "example.com:443",
            "a.*.example.com",
            "example.*",
            "bad host.com",
            "user@example.com",
        )
        for (pattern in invalid) {
            assertNotNull("Expected error for '$pattern'", RuleValidator.validatePattern(pattern))
        }
    }

    @Test
    fun validateSniTarget_allowsEmptyStripAndValidHostnames() {
        assertNull(RuleValidator.validateSniTarget(""))
        assertNull(RuleValidator.validateSniTarget("   "))
        assertNull(RuleValidator.validateSniTarget("cdn.example.com"))
        assertNotNull(RuleValidator.validateSniTarget("https://cdn.example.com"))
        assertNotNull(RuleValidator.validateSniTarget("*.example.com"))
        assertNotNull(RuleValidator.validateSniTarget("cdn.example.com:443"))
    }

    @Test
    fun validateHostTarget_acceptsIpsAndHostnamesAndRejectsMalformed() {
        assertNull(RuleValidator.validateHostTarget("104.18.0.1"))
        assertNull(RuleValidator.validateHostTarget("2606:4700::1"))
        assertNull(RuleValidator.validateHostTarget("edge.example.com"))
        assertNotNull(RuleValidator.validateHostTarget(""))
        assertNotNull(RuleValidator.validateHostTarget("https://104.18.0.1"))
        assertNotNull(RuleValidator.validateHostTarget("*.example.com"))
        assertNotNull(RuleValidator.validateHostTarget("example.com:443"))
    }

    @Test
    fun overlayCrud_supportsCreateEditRenameStripSniAndDelete() {
        var overlay = CustomRulesOverlay()

        // Create SNI rewrite + host override
        overlay = overlay.upsertRule(
            originalPattern = null,
            entry = CustomRuleEntry(
                pattern = "Example.COM",
                hasSniOverride = true,
                sniTarget = "front.example.com",
                hostTarget = "104.18.0.1",
            ),
        )
        // Create strip-SNI rule (empty string target)
        overlay = overlay.upsertRule(
            originalPattern = null,
            entry = CustomRuleEntry(
                pattern = "*.strip.test",
                hasSniOverride = true,
                sniTarget = "",
                hostTarget = null,
            ),
        )

        val encoded = CustomRulesOverlayCodec.encode(overlay)
        val reparsed = CustomRulesOverlayCodec.parse(encoded)
        val entries = reparsed.toEntries()
        assertEquals(2, entries.size)

        val stripEntry = entries.first { it.pattern == "*.strip.test" }
        assertTrue(stripEntry.hasSniOverride)
        assertTrue(stripEntry.isStripSni)
        assertEquals("", stripEntry.sniTarget)
        assertNull(stripEntry.hostTarget)

        val exampleEntry = entries.first { it.pattern == "example.com" }
        assertTrue(exampleEntry.hasSniOverride)
        assertFalse(exampleEntry.isStripSni)
        assertEquals("front.example.com", exampleEntry.sniTarget)
        assertEquals("104.18.0.1", exampleEntry.hostTarget)

        // Rename pattern and switch to host-only
        val renamed = reparsed.upsertRule(
            originalPattern = "example.com",
            entry = CustomRuleEntry(
                pattern = "renamed.example.com",
                hasSniOverride = false,
                sniTarget = "",
                hostTarget = "1.2.3.4",
            ),
        )
        assertFalse(renamed.alterHostname.containsKey("example.com"))
        assertFalse(renamed.hosts.containsKey("example.com"))
        assertFalse(renamed.alterHostname.containsKey("renamed.example.com"))
        assertEquals("1.2.3.4", renamed.hosts["renamed.example.com"])

        // Delete both -> encodes to empty string
        val empty = renamed.deleteRule("renamed.example.com").deleteRule("*.strip.test")
        assertTrue(empty.isEmpty)
        assertEquals("", CustomRulesOverlayCodec.encode(empty))
    }

    @Test
    fun overlayEdits_preserveCertVerifyIgnoreExpiryAndExcludeKeys() {
        val raw = """
            {
              "alter_hostname": {"old.example.com": "front.old"},
              "hosts": {"old.example.com": "10.0.0.1"},
              "cert_verify": {"pinned.example.com": ["pinned.example.com", "alt.example.com"]},
              "ignore_expiry": {"legacy.example.com": true},
              "exclude": ["bypass.example.com"]
            }
        """.trimIndent()

        val parsed = CustomRulesOverlayCodec.parse(raw)
        val updated = parsed
            .deleteRule("old.example.com")
            .upsertRule(
                originalPattern = null,
                entry = CustomRuleEntry(
                    pattern = "new.example.com",
                    hasSniOverride = true,
                    sniTarget = "",
                    hostTarget = "10.0.0.2",
                ),
            )

        val encoded = CustomRulesOverlayCodec.encode(updated)
        val jsonObj = Json.parseToJsonElement(encoded).jsonObject
        assertNotNull("cert_verify must be preserved", jsonObj["cert_verify"])
        assertNotNull("ignore_expiry must be preserved", jsonObj["ignore_expiry"])
        assertNotNull("exclude must be preserved", jsonObj["exclude"])
        assertEquals(
            parsed.preservedCertVerify,
            CustomRulesOverlayCodec.parse(encoded).preservedCertVerify,
        )
        assertEquals(
            parsed.preservedIgnoreExpiry,
            CustomRulesOverlayCodec.parse(encoded).preservedIgnoreExpiry,
        )
        assertEquals(
            parsed.preservedExclude,
            CustomRulesOverlayCodec.parse(encoded).preservedExclude,
        )
    }

    @Test
    fun parse_rejectsUnknownKeysAndInvalidValues() {
        val invalidPayloads = listOf(
            "{not valid",
            """{"unknown_key": {}}""",
            """{"alter_hostname": {"https://bad.com": "sni"}}""",
            """{"alter_hostname": {"good.com": "*.wildcard-sni.com"}}""",
            """{"hosts": {"good.com": "https://1.2.3.4"}}""",
            """{"exclude": ["a.*.bad.com"]}""",
        )
        for (payload in invalidPayloads) {
            try {
                CustomRulesOverlayCodec.parse(payload)
                fail("Expected OverlayParseException for $payload")
            } catch (_: OverlayParseException) {
                // expected
            }
        }
    }
}
