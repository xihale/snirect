package com.xihale.snirect.ui.screens

import java.io.IOException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
}
