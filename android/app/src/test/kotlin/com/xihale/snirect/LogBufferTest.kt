package com.xihale.snirect

import com.xihale.snirect.data.model.LogLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LogBufferTest {

    @Test
    fun ringBufferEvictsOldestAt2000Entries() {
        var published = LogSnapshot()
        var scheduleCount = 0
        val buffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = { scheduleCount++ },
            publishSnapshot = { published = it },
        )

        for (i in 0 until 2500) {
            buffer.append("[INFO] [dns] query-$i")
        }
        assertEquals("Burst appends should coalesce into a single scheduled flush", 1, scheduleCount)

        buffer.flushNow()

        assertEquals(2000, published.entries.size)
        assertEquals("[dns] query-500", published.entries.first().message)
        assertEquals("[dns] query-2499", published.entries.last().message)
        assertEquals(2500L, published.revision)
    }

    @Test
    fun revisionIncrementsMonotonicallyAtCapacity() {
        var published = LogSnapshot()
        val buffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = {},
            publishSnapshot = { published = it },
        )

        for (i in 0 until 2000) {
            buffer.append("[INFO] entry-$i")
        }
        buffer.flushNow()

        assertEquals(2000, published.entries.size)
        val revAtCapacity = published.revision

        buffer.append("[WARN] entry-2000")
        buffer.flushNow()

        assertEquals(2000, published.entries.size)
        assertTrue("Revision must advance even when size stays at 2000", published.revision > revAtCapacity)
        assertEquals("entry-1", published.entries.first().message)
        assertEquals("entry-2000", published.entries.last().message)
    }

    @Test
    fun incrementalLevelCountsStayAccurateAcrossEvictions() {
        var published = LogSnapshot()
        val buffer = BatchedLogBuffer(
            maxEntries = 10,
            scheduleFlush = {},
            publishSnapshot = { published = it },
        )

        val levels = listOf("[DEBUG]", "[INFO]", "[WARN]", "[ERROR]")
        for (i in 0 until 35) {
            val tag = levels[i % levels.size]
            buffer.append("$tag msg-$i")
            if (i % 5 == 0) {
                buffer.flushNow()
                val expected = published.entries.groupingBy { it.level }.eachCount()
                assertEquals("Counts mismatch at step $i", expected, published.countsByLevel)
            }
        }
        buffer.flushNow()

        val expected = published.entries.groupingBy { it.level }.eachCount()
        assertEquals(10, published.entries.size)
        assertEquals(expected, published.countsByLevel)
    }

    @Test
    fun clearEmptiesBufferZerosCountsAndCancelsPendingFlush() {
        val publishedHistory = mutableListOf<LogSnapshot>()
        var cancelCount = 0
        var pendingFlush: (() -> Unit)? = null
        val buffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = { pendingFlush = it },
            cancelScheduledFlush = {
                cancelCount++
                pendingFlush = null
            },
            publishSnapshot = { publishedHistory.add(it) },
        )

        buffer.append("[ERROR] boom-1")
        buffer.append("[WARN] warn-2")
        val staleFlushCallback = pendingFlush

        buffer.clear()

        assertEquals(1, cancelCount)
        assertEquals(1, publishedHistory.size)
        val cleared = publishedHistory.last()
        assertTrue(cleared.entries.isEmpty())
        assertTrue(cleared.countsByLevel.isEmpty())
        assertEquals(3L, cleared.revision)

        // Even if a previously scheduled flush runs late, it must not restore cleared entries.
        staleFlushCallback?.invoke()
        assertEquals(1, publishedHistory.size)

        // New logs after clear still publish cleanly with a higher revision.
        buffer.append("[INFO] after-clear")
        buffer.flushNow()
        assertEquals(2, publishedHistory.size)
        val after = publishedHistory.last()
        assertEquals(1, after.entries.size)
        assertEquals("after-clear", after.entries.single().message)
        assertEquals(mapOf(LogLevel.INFO to 1), after.countsByLevel)
        assertTrue(after.revision > cleared.revision)
    }

    @Test
    fun parseRawLogPreservesLevelDetectionAndTagStripping() {
        assertEquals(LogLevel.ERROR to "failed", BatchedLogBuffer.parseRawLog("[ERROR] failed"))
        assertEquals(LogLevel.ERROR to "ERROR: failed", BatchedLogBuffer.parseRawLog("ERROR: failed"))
        assertEquals(LogLevel.WARN to "caution", BatchedLogBuffer.parseRawLog("[WARN] caution"))
        assertEquals(LogLevel.DEBUG to "trace", BatchedLogBuffer.parseRawLog("[DEBUG] trace"))
        assertEquals(LogLevel.INFO to "started", BatchedLogBuffer.parseRawLog("[INFO] started"))
        assertEquals(LogLevel.INFO to "plain message", BatchedLogBuffer.parseRawLog("plain message"))
    }
}
