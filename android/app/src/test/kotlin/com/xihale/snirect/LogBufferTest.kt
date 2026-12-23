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

    @Test
    fun inactiveBufferSchedulesZeroFlushesAndPublishesCatchUpOnActivation() {
        val publishedHistory = mutableListOf<LogSnapshot>()
        var scheduleCount = 0
        var cancelCount = 0
        val buffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = { scheduleCount++ },
            cancelScheduledFlush = { cancelCount++ },
            publishSnapshot = { publishedHistory.add(it) },
            initialActive = false,
        )

        buffer.append("[INFO] background-1")
        buffer.append("[WARN] background-2")
        buffer.append("[ERROR] background-3")

        assertEquals("Inactive buffer must not schedule UI flushes", 0, scheduleCount)
        assertTrue("Inactive buffer must not publish snapshots", publishedHistory.isEmpty())

        buffer.setActive(true)

        assertEquals("Activation when dirty must publish one immediate catch-up snapshot", 1, publishedHistory.size)
        assertEquals("Catch-up publish should not schedule a deferred flush", 0, scheduleCount)
        val snap = publishedHistory.single()
        assertEquals(3, snap.entries.size)
        assertEquals("background-1", snap.entries[0].message)
        assertEquals("background-3", snap.entries[2].message)
        assertEquals(
            mapOf(LogLevel.INFO to 1, LogLevel.WARN to 1, LogLevel.ERROR to 1),
            snap.countsByLevel
        )

        // Deactivating and re-activating while clean should not publish again.
        buffer.setActive(false)
        buffer.setActive(true)
        assertEquals(1, publishedHistory.size)
        assertEquals(0, cancelCount)
    }

    @Test
    fun deactivatingCancelsPendingFlushAndIgnoresStaleCallback() {
        val publishedHistory = mutableListOf<LogSnapshot>()
        var scheduleCount = 0
        var cancelCount = 0
        var pendingFlush: (() -> Unit)? = null
        val buffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = {
                scheduleCount++
                pendingFlush = it
            },
            cancelScheduledFlush = {
                cancelCount++
                pendingFlush = null
            },
            publishSnapshot = { publishedHistory.add(it) },
            initialActive = true,
        )

        buffer.append("[INFO] foreground-1")
        assertEquals(1, scheduleCount)
        val staleCallback = pendingFlush

        buffer.setActive(false)
        assertEquals(1, cancelCount)

        // Even if a stale runnable runs after deactivation, it must not publish.
        staleCallback?.invoke()
        assertTrue(publishedHistory.isEmpty())

        // Appending more entries while inactive does not schedule; re-activating publishes all.
        buffer.append("[WARN] background-2")
        assertEquals(1, scheduleCount)

        buffer.setActive(true)
        assertEquals(1, publishedHistory.size)
        assertEquals(2, publishedHistory.single().entries.size)
        assertEquals("foreground-1", publishedHistory.single().entries[0].message)
        assertEquals("background-2", publishedHistory.single().entries[1].message)
    }
}
