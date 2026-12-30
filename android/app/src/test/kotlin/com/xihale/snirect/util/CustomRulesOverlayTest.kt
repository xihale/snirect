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
            "user@example.com"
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
                hostTarget = "104.18.0.1"
            )
        )
        // Create strip-SNI rule (empty string target)
        overlay = overlay.upsertRule(
            originalPattern = null,
            entry = CustomRuleEntry(
                pattern = "*.strip.test",
                hasSniOverride = true,
                sniTarget = "",
                hostTarget = null
            )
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
                hostTarget = "1.2.3.4"
            )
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
                    hostTarget = "10.0.0.2"
                )
            )

        val encoded = CustomRulesOverlayCodec.encode(updated)
        val jsonObj = Json.parseToJsonElement(encoded).jsonObject
        assertNotNull("cert_verify must be preserved", jsonObj["cert_verify"])
        assertNotNull("ignore_expiry must be preserved", jsonObj["ignore_expiry"])
        assertNotNull("exclude must be preserved", jsonObj["exclude"])
        assertEquals(
            parsed.preservedCertVerify,
            CustomRulesOverlayCodec.parse(encoded).preservedCertVerify
        )
        assertEquals(
            parsed.preservedIgnoreExpiry,
            CustomRulesOverlayCodec.parse(encoded).preservedIgnoreExpiry
        )
        assertEquals(
            parsed.preservedExclude,
            CustomRulesOverlayCodec.parse(encoded).preservedExclude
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
            """{"exclude": ["a.*.bad.com"]}"""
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

    @Test
    fun ruleCount_matchesToEntriesSizeForEmptyDisjointOverlappingAndLargeSets() {
        val empty = CustomRulesOverlay()
        assertEquals(0, empty.ruleCount)
        assertEquals(empty.toEntries().size, empty.ruleCount)

        val alterOnly = CustomRulesOverlay(
            alterHostname = mapOf("a.example.com" to "cdn.a.example.com", "b.example.com" to "")
        )
        assertEquals(2, alterOnly.ruleCount)
        assertEquals(alterOnly.toEntries().size, alterOnly.ruleCount)

        val hostsOnly = CustomRulesOverlay(
            hosts = mapOf("c.example.com" to "104.18.0.1", "d.example.com" to "104.18.0.2")
        )
        assertEquals(2, hostsOnly.ruleCount)
        assertEquals(hostsOnly.toEntries().size, hostsOnly.ruleCount)

        val disjoint = CustomRulesOverlay(
            alterHostname = mapOf("a.example.com" to "cdn.a.example.com"),
            hosts = mapOf("b.example.com" to "104.18.0.1", "c.example.com" to "104.18.0.2")
        )
        assertEquals(3, disjoint.ruleCount)
        assertEquals(disjoint.toEntries().size, disjoint.ruleCount)

        val overlapping = CustomRulesOverlay(
            alterHostname = mapOf(
                "shared.example.com" to "cdn.shared.example.com",
                "sni-only.example.com" to ""
            ),
            hosts = mapOf(
                "shared.example.com" to "104.18.0.1",
                "host-only.example.com" to "104.18.0.2",
                "host-only-2.example.com" to "104.18.0.3"
            )
        )
        assertEquals(4, overlapping.ruleCount)
        assertEquals(overlapping.toEntries().size, overlapping.ruleCount)

        val largeAlter = buildMap {
            for (i in 0 until 800) {
                put("rule-$i.example.com", "cdn-$i.example.com")
            }
        }
        val largeHosts = buildMap {
            for (i in 400 until 1200) {
                put("rule-$i.example.com", "104.18.${i / 256}.${i % 256}")
            }
        }
        val largeOverlay = CustomRulesOverlay(alterHostname = largeAlter, hosts = largeHosts)
        assertEquals(1200, largeOverlay.ruleCount)
        assertEquals(largeOverlay.toEntries().size, largeOverlay.ruleCount)
    }

    @Test
    fun parseRuleCount_countsDistinctRulesAndFallsBackToZeroOnInvalidJson() {
        assertEquals(0, CustomRulesOverlayCodec.parseRuleCount(""))
        assertEquals(0, CustomRulesOverlayCodec.parseRuleCount("   "))
        assertEquals(0, CustomRulesOverlayCodec.parseRuleCount("{not valid"))
        assertEquals(0, CustomRulesOverlayCodec.parseRuleCount("""{"unknown_key": {}}"""))

        val raw = """
            {
              "alter_hostname": {"shared.example.com": "cdn.example.com", "sni.example.com": ""},
              "hosts": {"shared.example.com": "104.18.0.1", "host.example.com": "104.18.0.2"},
              "cert_verify": {"pinned.example.com": ["pinned.example.com"]},
              "ignore_expiry": {"legacy.example.com": true},
              "exclude": ["bypass.example.com"]
            }
        """.trimIndent()
        assertEquals(3, CustomRulesOverlayCodec.parseRuleCount(raw))
    }

    @Test
    fun parseState_returnsParsedOverlayEntriesAndErrorState() {
        val emptyState = CustomRulesOverlayCodec.parseState("")
        assertTrue(emptyState.overlay.isEmpty)
        assertTrue(emptyState.entries.isEmpty())
        assertNull(emptyState.parseError)

        val validJson = """
            {
              "alter_hostname": {"b.example.com": "cdn.b.example.com", "a.example.com": ""},
              "hosts": {"b.example.com": "104.18.0.1", "c.example.com": "104.18.0.2"}
            }
        """.trimIndent()
        val validState = CustomRulesOverlayCodec.parseState(validJson)
        assertNull(validState.parseError)
        assertEquals(3, validState.overlay.ruleCount)
        assertEquals(listOf("a.example.com", "b.example.com", "c.example.com"), validState.entries.map { it.pattern })

        val invalidState = CustomRulesOverlayCodec.parseState("""{"unknown_key": {}}""")
        assertTrue(invalidState.overlay.isEmpty)
        assertTrue(invalidState.entries.isEmpty())
        assertEquals("Unknown field 'unknown_key' in custom rules JSON", invalidState.parseError)
    }
}
