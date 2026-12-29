package com.xihale.snirect.util

import com.xihale.snirect.data.model.LogLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineLogParserTest {

    @Test
    fun parse_detectsBracketedTagsAndStripsThem() {
        assertEquals(LogLevel.ERROR to "failed", EngineLogParser.parse("[ERROR] failed"))
        assertEquals(LogLevel.WARN to "caution", EngineLogParser.parse("[WARN] caution"))
        assertEquals(LogLevel.DEBUG to "trace", EngineLogParser.parse("[DEBUG] trace"))
        assertEquals(LogLevel.INFO to "started", EngineLogParser.parse("[INFO] started"))
        assertEquals(LogLevel.INFO to "plain message", EngineLogParser.parse("plain message"))
    }

    @Test
    fun parse_preservesCaseInsensitiveAndColonPrefixMatchingByDefault() {
        assertEquals(LogLevel.ERROR to "ERROR: boom", EngineLogParser.parse("ERROR: boom"))
        assertEquals(LogLevel.ERROR to "error: boom", EngineLogParser.parse("error: boom"))
        assertEquals(LogLevel.WARN to "WARN: slow", EngineLogParser.parse("WARN: slow"))
        assertEquals(LogLevel.WARN to "warn: slow", EngineLogParser.parse("warn: slow"))
        assertEquals(LogLevel.DEBUG to "DEBUG: detail", EngineLogParser.parse("DEBUG: detail"))
        assertEquals(LogLevel.DEBUG to "debug: detail", EngineLogParser.parse("debug: detail"))
        assertEquals(LogLevel.ERROR to "[error] lowercase", EngineLogParser.parse("[error] lowercase"))
        assertEquals(LogLevel.WARN to "[warn] lowercase", EngineLogParser.parse("[warn] lowercase"))
        assertEquals(LogLevel.DEBUG to "[debug] lowercase", EngineLogParser.parse("[debug] lowercase"))
    }

    @Test
    fun parse_respectsStrictBracketMatchingWhenFlagsDisabled() {
        assertEquals(
            LogLevel.INFO to "error: not a tag",
            EngineLogParser.parse("error: not a tag", ignoreCase = false, matchColonPrefix = false)
        )
        assertEquals(
            LogLevel.INFO to "WARN: not a tag",
            EngineLogParser.parse("WARN: not a tag", ignoreCase = false, matchColonPrefix = false)
        )
        assertEquals(
            LogLevel.INFO to "[error] lowercase",
            EngineLogParser.parse("[error] lowercase", ignoreCase = false, matchColonPrefix = false)
        )
        assertEquals(
            LogLevel.ERROR to "strict error",
            EngineLogParser.parse("[ERROR] strict error", ignoreCase = false, matchColonPrefix = false)
        )
    }

    @Test
    fun parse_stripsMultipleBracketTagsAndTrimsWhitespace() {
        assertEquals(
            LogLevel.ERROR to "core failed",
            EngineLogParser.parse("  [INFO] [ERROR] core failed  ")
        )
    }

    @Test
    fun logStatus_dispatchesToMatchingLevelCallbackAndStripsTags() {
        val recorded = mutableListOf<Pair<LogLevel, String>>()
        val logError: (String) -> Unit = { recorded.add(LogLevel.ERROR to it) }
        val logWarn: (String) -> Unit = { recorded.add(LogLevel.WARN to it) }
        val logDebug: (String) -> Unit = { recorded.add(LogLevel.DEBUG to it) }
        val logInfo: (String) -> Unit = { recorded.add(LogLevel.INFO to it) }

        EngineLogParser.logStatus("[ERROR] fatal", false, logError, logWarn, logDebug, logInfo)
        EngineLogParser.logStatus("[WARN] retrying", false, logError, logWarn, logDebug, logInfo)
        EngineLogParser.logStatus("[DEBUG] handshake", false, logError, logWarn, logDebug, logInfo)
        EngineLogParser.logStatus("[INFO] listening", false, logError, logWarn, logDebug, logInfo)
        EngineLogParser.logStatus("plain status", false, logError, logWarn, logDebug, logInfo)

        assertEquals(
            listOf(
                LogLevel.ERROR to "fatal",
                LogLevel.WARN to "retrying",
                LogLevel.DEBUG to "handshake",
                LogLevel.INFO to "listening",
                LogLevel.INFO to "plain status"
            ),
            recorded
        )
    }

    @Test
    fun logStatus_ignoresNullOrDestroyedCalls() {
        val recorded = mutableListOf<String>()
        val sink: (String) -> Unit = { recorded.add(it) }

        EngineLogParser.logStatus(null, isDestroyed = false, sink, sink, sink, sink)
        EngineLogParser.logStatus("[ERROR] after destroy", isDestroyed = true, sink, sink, sink, sink)

        assertTrue(recorded.isEmpty())
    }

    @Test
    fun parseBatch_splitsNewlineDelimitedBatchesAndSkipsEmptyLines() {
        val batch = listOf(
            "[DEBUG] [dns] query host=example.com",
            "[INFO] [proxy] forward host=example.com",
            "",
            "[WARN] [rules] fallback policy=direct",
            "[ERROR] [upstream] dial failed"
        ).joinToString("\n")

        assertEquals(
            listOf(
                LogLevel.DEBUG to "[dns] query host=example.com",
                LogLevel.INFO to "[proxy] forward host=example.com",
                LogLevel.WARN to "[rules] fallback policy=direct",
                LogLevel.ERROR to "[upstream] dial failed"
            ),
            EngineLogParser.parseBatch(batch)
        )
    }

    @Test
    fun logStatus_dispatchesNewlineDelimitedBatchInOrder() {
        val recorded = mutableListOf<Pair<LogLevel, String>>()
        val logError: (String) -> Unit = { recorded.add(LogLevel.ERROR to it) }
        val logWarn: (String) -> Unit = { recorded.add(LogLevel.WARN to it) }
        val logDebug: (String) -> Unit = { recorded.add(LogLevel.DEBUG to it) }
        val logInfo: (String) -> Unit = { recorded.add(LogLevel.INFO to it) }

        val batch = "[INFO] line-1\n[DEBUG] line-2\n[WARN] line-3\n[ERROR] line-4\nplain-5"
        EngineLogParser.logStatus(batch, false, logError, logWarn, logDebug, logInfo)

        assertEquals(
            listOf(
                LogLevel.INFO to "line-1",
                LogLevel.DEBUG to "line-2",
                LogLevel.WARN to "line-3",
                LogLevel.ERROR to "line-4",
                LogLevel.INFO to "plain-5"
            ),
            recorded
        )
    }
}
