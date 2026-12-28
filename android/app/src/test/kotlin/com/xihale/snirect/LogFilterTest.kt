package com.xihale.snirect

import com.xihale.snirect.data.model.LogEntry
import com.xihale.snirect.data.model.LogLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class LogFilterTest {

    private fun referenceFilter(
        entries: List<LogEntry>,
        selectedLevel: LogLevel?,
        searchQuery: String
    ): List<LogEntry> {
        if (selectedLevel == null && searchQuery.isEmpty()) {
            return entries
        }
        return entries.filter { entry ->
            (selectedLevel == null || entry.level == selectedLevel) &&
                (searchQuery.isEmpty() || entry.message.contains(searchQuery, ignoreCase = true))
        }
    }

    @Test
    fun incrementalFilterMatchesReferenceAcrossLevelsSearchWraparoundAndClear() {
        var latest = LogSnapshot()
        val buffer = BatchedLogBuffer(
            maxEntries = 150,
            scheduleFlush = {},
            publishSnapshot = { latest = it }
        )
        val filter = IncrementalLogFilter()

        val levels = listOf("[DEBUG]", "[INFO]", "[WARN]", "[ERROR]")
        val topics = listOf("DnsCache", "UpstreamDial", "RuleMatch", "ProxyForward")

        // Stream 400 logs in small flushes (crossing 64-entry chunks and 150-entry capacity)
        var selectedLevel: LogLevel? = LogLevel.ERROR
        var searchQuery = "upstream"

        for (i in 0 until 400) {
            val line = "${levels[i % levels.size]} [${topics[i % topics.size]}] msg-$i"
            buffer.append(line)
            if (i % 7 == 0) {
                buffer.flushNow()
                val result = filter.update(latest, selectedLevel, searchQuery)
                assertEquals(
                    "Parity mismatch at step $i (level=$selectedLevel, query=$searchQuery)",
                    referenceFilter(latest.entries, selectedLevel, searchQuery),
                    result.entries
                )
            }
            // Exercise filter switches mid-stream
            when (i) {
                100 -> {
                    selectedLevel = LogLevel.WARN
                    searchQuery = ""
                }

                180 -> {
                    selectedLevel = null
                    searchQuery = "DNSCACHE"
                }

                240 -> {
                    selectedLevel = null
                    searchQuery = ""
                }

                290 -> {
                    selectedLevel = LogLevel.INFO
                    searchQuery = "proxy"
                }

                340 -> {
                    buffer.clear()
                    val clearedResult = filter.update(latest, selectedLevel, searchQuery)
                    assertTrue(clearedResult.entries.isEmpty())
                }
            }
        }
        buffer.flushNow()
        val finalResult = filter.update(latest, selectedLevel, searchQuery)
        assertEquals(
            referenceFilter(latest.entries, selectedLevel, searchQuery),
            finalResult.entries
        )
    }

    @Test
    fun unmatchedFlushesReuseFilteredListAndKeepFilteredRevisionStable() {
        var latest = LogSnapshot()
        val buffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = {},
            publishSnapshot = { latest = it }
        )
        val filter = IncrementalLogFilter()

        buffer.append("[ERROR] upstream dial timeout")
        buffer.append("[INFO] proxy forward ok")
        buffer.flushNow()

        val initial = filter.update(latest, LogLevel.ERROR, "timeout")
        assertEquals(1, initial.entries.size)

        // Append non-matching INFO logs and flush without evicting the ERROR entry
        buffer.append("[INFO] proxy forward ok 2")
        buffer.append("[DEBUG] dns cache hit")
        buffer.flushNow()

        val afterUnmatched = filter.update(latest, LogLevel.ERROR, "timeout")
        assertSame(
            "Filtered list instance should be reused when no entries match or are evicted",
            initial.entries,
            afterUnmatched.entries
        )
        assertEquals(
            "filteredRevision must not advance on unmatched flushes",
            initial.filteredRevision,
            afterUnmatched.filteredRevision
        )

        // Append a matching ERROR log -> new list and bumped filteredRevision
        buffer.append("[ERROR] second TIMEOUT failure")
        buffer.flushNow()

        val afterMatched = filter.update(latest, LogLevel.ERROR, "timeout")
        assertNotSame(initial.entries, afterMatched.entries)
        assertEquals(2, afterMatched.entries.size)
        assertTrue(afterMatched.filteredRevision > initial.filteredRevision)
    }

    @Test
    fun inactiveCatchUpAndSkippedRevisionsFallBackToFullRebuild() {
        val snapshots = mutableListOf<LogSnapshot>()
        val buffer = BatchedLogBuffer(
            maxEntries = 100,
            scheduleFlush = {},
            publishSnapshot = { snapshots.add(it) }
        )
        val filter = IncrementalLogFilter()

        for (i in 0 until 20) {
            buffer.append("[WARN] alert-$i")
        }
        buffer.flushNow()
        val firstSnap = snapshots.last()
        val r1 = filter.update(firstSnap, LogLevel.WARN, "alert")
        assertEquals(20, r1.entries.size)

        // Publish an intermediate snapshot that the filter never observes (simulating missed revision)
        for (i in 20 until 35) {
            buffer.append("[WARN] alert-$i")
        }
        buffer.flushNow()

        // Deactivate, clear, and append while inactive, then re-activate
        buffer.setActive(false)
        buffer.clear()
        for (i in 0 until 5) {
            buffer.append("[WARN] after-background-$i")
            buffer.append("[INFO] noise-$i")
        }
        buffer.setActive(true)
        val catchUpSnap = snapshots.last()

        val r2 = filter.update(catchUpSnap, LogLevel.WARN, "after-background")
        assertEquals(
            referenceFilter(catchUpSnap.entries, LogLevel.WARN, "after-background"),
            r2.entries
        )
        assertEquals(5, r2.entries.size)
    }

    @Test
    fun burstExceedingCapacityTriggersCleanRebuild() {
        var latest = LogSnapshot()
        val buffer = BatchedLogBuffer(
            maxEntries = 80,
            scheduleFlush = {},
            publishSnapshot = { latest = it }
        )
        val filter = IncrementalLogFilter()

        for (i in 0 until 20) {
            buffer.append("[ERROR] old-$i")
        }
        buffer.flushNow()
        val r1 = filter.update(latest, LogLevel.ERROR, "")
        assertEquals(20, r1.entries.size)

        // Burst of 200 entries (> 80 capacity) before next flush
        for (i in 0 until 200) {
            val tag = if (i % 4 == 0) "[ERROR]" else "[INFO]"
            buffer.append("$tag burst-$i")
        }
        buffer.flushNow()

        assertTrue(latest.isReset)
        assertEquals(80, latest.appendedCount)
        val r2 = filter.update(latest, LogLevel.ERROR, "")
        assertEquals(referenceFilter(latest.entries, LogLevel.ERROR, ""), r2.entries)
        assertEquals(20, r2.entries.size)
        assertEquals("burst-120", r2.entries.first().message)
        assertEquals("burst-196", r2.entries.last().message)
    }
}
