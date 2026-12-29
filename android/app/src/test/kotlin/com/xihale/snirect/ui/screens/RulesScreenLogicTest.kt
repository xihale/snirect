package com.xihale.snirect.ui.screens

import com.xihale.snirect.util.CustomRuleEntry
import java.io.IOException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class RulesScreenLogicTest {

    @Test
    fun reloadAndPersistRules_reloadsBeforePersisting() = runTest {
        val events = mutableListOf<String>()
        var reloadedJson = ""
        var reloadedExcludes = emptyList<String>()

        reloadAndPersistRules(
            customRulesJson = """{"alter":{"example.com":"cdn.example.com"}}""",
            excludeDomains = listOf("*.bank.example.com"),
            reload = { json, excludes ->
                reloadedJson = json
                reloadedExcludes = excludes
                events += "reload"
            },
            persist = {
                events += "persist"
            }
        )

        assertEquals(listOf("reload", "persist"), events)
        assertEquals("""{"alter":{"example.com":"cdn.example.com"}}""", reloadedJson)
        assertEquals(listOf("*.bank.example.com"), reloadedExcludes)
    }

    @Test
    fun reloadAndPersistRules_skipsPersistWhenReloadFails() = runTest {
        var persisted = false

        try {
            reloadAndPersistRules(
                customRulesJson = """{"alter":{"example.com":"cdn.example.com"}}""",
                excludeDomains = listOf("*.bank.example.com"),
                reload = { _, _ -> throw IOException("engine reload failed") },
                persist = { persisted = true }
            )
            fail("Expected IOException to propagate from reloadAndPersistRules")
        } catch (e: IOException) {
            assertEquals("engine reload failed", e.message)
        }

        assertFalse(persisted)
    }

    @Test
    fun formatRuleErrorMessage_prefersNonBlankMessageAndFallsBackToToString() {
        assertEquals(
            "invalid custom rule",
            formatRuleErrorMessage(IllegalArgumentException("invalid custom rule"))
        )

        val nullMessageError = IOException()
        assertEquals(nullMessageError.toString(), formatRuleErrorMessage(nullMessageError))

        val blankMessageError = IllegalStateException("   ")
        assertEquals(blankMessageError.toString(), formatRuleErrorMessage(blankMessageError))
    }

    @Test
    fun buildRulesListItems_emptyDatasetsEmitSegmentedHeadersEmptyStatesAndFooters() {
        val items = buildRulesListItems(
            customEntries = emptyList(),
            excludeDomains = emptyList()
        )

        assertEquals(
            listOf(
                RulesListItem.UpstreamGroup,
                RulesListItem.CustomRulesHeader,
                RulesListItem.CustomRulesEmpty,
                RulesListItem.CustomRulesFooter,
                RulesListItem.ExcludedDomainsHeader,
                RulesListItem.ExcludedDomainsEmpty,
                RulesListItem.ExcludedDomainsFooter
            ),
            items
        )
        assertEquals(items.size, items.map { it.key }.toSet().size)
    }

    @Test
    fun buildRulesListItems_smallDatasetSegmentsRowsWithDividersAndStableKeys() {
        val ruleA = CustomRuleEntry(pattern = "a.example.com", hasSniOverride = true, sniTarget = "cdn.a.example.com")
        val ruleB = CustomRuleEntry(pattern = "b.example.com", hasSniOverride = false, hostTarget = "104.18.0.1")
        val initial = buildRulesListItems(
            customEntries = listOf(ruleA, ruleB),
            excludeDomains = listOf("alpha.example.com", "beta.example.com")
        )

        assertEquals(9, initial.size)
        assertEquals(RulesListItem.UpstreamGroup, initial[0])
        assertEquals(RulesListItem.CustomRulesHeader, initial[1])

        val firstRule = initial[2] as RulesListItem.CustomRule
        val secondRule = initial[3] as RulesListItem.CustomRule
        assertEquals(ruleA, firstRule.entry)
        assertFalse(firstRule.showTopDivider)
        assertEquals(ruleB, secondRule.entry)
        assertTrue(secondRule.showTopDivider)
        assertEquals(RulesListContentType.CUSTOM_RULE, firstRule.contentType)

        assertEquals(RulesListItem.CustomRulesFooter, initial[4])
        assertEquals(RulesListItem.ExcludedDomainsHeader, initial[5])

        val firstDomain = initial[6] as RulesListItem.ExcludedDomain
        val secondDomain = initial[7] as RulesListItem.ExcludedDomain
        assertEquals("alpha.example.com", firstDomain.domain)
        assertFalse(firstDomain.showTopDivider)
        assertEquals("beta.example.com", secondDomain.domain)
        assertTrue(secondDomain.showTopDivider)
        assertEquals(RulesListContentType.EXCLUDED_DOMAIN, firstDomain.contentType)

        assertEquals(RulesListItem.ExcludedDomainsFooter, initial[8])
        assertEquals(initial.size, initial.map { it.key }.toSet().size)

        // Removing the first rule/domain keeps the remaining items' keys stable while clearing their top divider.
        val afterRemoval = buildRulesListItems(
            customEntries = listOf(ruleB),
            excludeDomains = listOf("beta.example.com")
        )
        val remainingRule = afterRemoval.filterIsInstance<RulesListItem.CustomRule>().single()
        val remainingDomain = afterRemoval.filterIsInstance<RulesListItem.ExcludedDomain>().single()
        assertEquals(secondRule.key, remainingRule.key)
        assertFalse(remainingRule.showTopDivider)
        assertEquals(secondDomain.key, remainingDomain.key)
        assertFalse(remainingDomain.showTopDivider)
    }

    @Test
    fun buildRulesListItems_duplicateLegacyExcludeDomainsProduceUniqueKeys() {
        val duplicates = listOf(
            "dup.example.com",
            "other.example.com",
            "dup.example.com",
            "dup.example.com",
            "dup.example.com:1"
        )
        val items = buildRulesListItems(
            customEntries = emptyList(),
            excludeDomains = duplicates
        )

        val domainItems = items.filterIsInstance<RulesListItem.ExcludedDomain>()
        assertEquals(duplicates.size, domainItems.size)
        assertEquals(duplicates, domainItems.map { it.domain })
        assertEquals(items.size, items.map { it.key }.toSet().size)
        assertFalse(domainItems.first().showTopDivider)
        assertTrue(domainItems.drop(1).all { it.showTopDivider })
    }

    @Test
    fun buildRulesListItems_largeDatasetVirtualizesEveryRowWithUniqueKeys() {
        val ruleCount = 520
        val excludeCount = 510
        val customEntries = List(ruleCount) { i ->
            CustomRuleEntry(
                pattern = "rule-$i.example.com",
                hasSniOverride = i % 2 == 0,
                sniTarget = if (i % 2 == 0) "cdn-$i.example.com" else "",
                hostTarget = if (i % 2 == 1) "104.18.0.${i % 250}" else null
            )
        }
        val excludeDomains = List(excludeCount) { i -> "exclude-$i.example.com" }

        val items = buildRulesListItems(
            customEntries = customEntries,
            excludeDomains = excludeDomains
        )

        // 1 upstream + (header + R rules + footer) + (header + E domains + footer) = R + E + 5
        assertEquals(ruleCount + excludeCount + 5, items.size)
        assertEquals(items.size, items.map { it.key }.toSet().size)

        val ruleItems = items.filterIsInstance<RulesListItem.CustomRule>()
        val domainItems = items.filterIsInstance<RulesListItem.ExcludedDomain>()
        assertEquals(ruleCount, ruleItems.size)
        assertEquals(excludeCount, domainItems.size)
        assertFalse(ruleItems.first().showTopDivider)
        assertTrue(ruleItems.drop(1).all { it.showTopDivider })
        assertFalse(domainItems.first().showTopDivider)
        assertTrue(domainItems.drop(1).all { it.showTopDivider })
        assertTrue(items.none { it is RulesListItem.CustomRulesEmpty || it is RulesListItem.ExcludedDomainsEmpty })
    }
}
