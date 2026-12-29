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
            publishSnapshot = { published = it }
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
            publishSnapshot = { published = it }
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
            publishSnapshot = { published = it }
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
            publishSnapshot = { publishedHistory.add(it) }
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
            initialActive = false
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
            initialActive = true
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

    @Test
    fun chunkedSnapshotsRemainImmutableAcrossChunkBoundariesEvictionsAndClear() {
        val snapshots = mutableListOf<LogSnapshot>()
        val buffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = {},
            publishSnapshot = { snapshots.add(it) }
        )

        // 1. Mid-chunk snapshot (partial tail chunk)
        for (i in 0 until 20) {
            buffer.append("[INFO] entry-$i")
        }
        buffer.flushNow()
        val snapMidFirstChunk = snapshots.last()
        val expectedMidFirstChunk = (0 until 20).map { "entry-$it" }

        // 2. Cross chunk boundary (64 entries -> 130 entries)
        for (i in 20 until 130) {
            buffer.append("[DEBUG] entry-$i")
        }
        buffer.flushNow()
        val snapAcrossChunks = snapshots.last()
        val expectedAcrossChunks = (0 until 130).map { "entry-$it" }

        // 3. Fill to capacity (2,000 entries) and evict past multiple chunk boundaries
        for (i in 130 until 2000) {
            buffer.append("[WARN] entry-$i")
        }
        buffer.flushNow()
        val snapAtCapacity = snapshots.last()
        val expectedAtCapacity = (0 until 2000).map { "entry-$it" }

        for (i in 2000 until 2150) {
            buffer.append("[ERROR] entry-$i")
        }
        buffer.flushNow()
        val snapAfterEvictions = snapshots.last()
        val expectedAfterEvictions = (150 until 2150).map { "entry-$it" }

        // 4. Clear and append new entries
        buffer.clear()
        val snapCleared = snapshots.last()
        buffer.append("[INFO] post-clear-0")
        buffer.flushNow()
        val snapPostClear = snapshots.last()

        // Verify RandomAccess and every previously published snapshot is untouched
        assertTrue(snapMidFirstChunk.entries is RandomAccess)
        assertEquals(expectedMidFirstChunk, snapMidFirstChunk.entries.map { it.message })
        assertEquals(expectedAcrossChunks, snapAcrossChunks.entries.map { it.message })
        assertEquals(expectedAtCapacity, snapAtCapacity.entries.map { it.message })
        assertEquals(expectedAfterEvictions, snapAfterEvictions.entries.map { it.message })
        assertEquals((2050 until 2150).map { "entry-$it" }, snapAfterEvictions.entries.takeLast(100).map { it.message })
        assertTrue(snapCleared.entries.isEmpty())
        assertTrue(snapCleared.isReset)
        assertEquals(listOf("post-clear-0"), snapPostClear.entries.map { it.message })
    }

    @Test
    fun deltaFieldsTrackBaseRevisionFirstSequenceAppendedCountAndBurstClamp() {
        val snapshots = mutableListOf<LogSnapshot>()
        val buffer = BatchedLogBuffer(
            maxEntries = 100,
            scheduleFlush = {},
            publishSnapshot = { snapshots.add(it) }
        )

        for (i in 0 until 10) {
            buffer.append("[INFO] m-$i")
        }
        buffer.flushNow()
        val s1 = snapshots.last()
        assertEquals(10L, s1.revision)
        assertEquals(0L, s1.baseRevision)
        assertEquals(0L, s1.firstSequence)
        assertEquals(10, s1.appendedCount)
        assertEquals(false, s1.isReset)

        // Append 5 more (no eviction yet)
        for (i in 10 until 15) {
            buffer.append("[WARN] m-$i")
        }
        buffer.flushNow()
        val s2 = snapshots.last()
        assertEquals(15L, s2.revision)
        assertEquals(10L, s2.baseRevision)
        assertEquals(0L, s2.firstSequence)
        assertEquals(5, s2.appendedCount)
        assertEquals(false, s2.isReset)

        // Burst exceeding maxEntries (150 > 100) clamps appendedCount to entries.size and sets isReset
        for (i in 15 until 165) {
            buffer.append("[ERROR] m-$i")
        }
        buffer.flushNow()
        val s3 = snapshots.last()
        assertEquals(165L, s3.revision)
        assertEquals(15L, s3.baseRevision)
        assertEquals(65L, s3.firstSequence)
        assertEquals(100, s3.appendedCount)
        assertEquals(true, s3.isReset)
        assertEquals("m-65", s3.entries.first().message)
        assertEquals("m-164", s3.entries.last().message)

        // Normal eviction of 3 entries after capacity
        for (i in 165 until 168) {
            buffer.append("[DEBUG] m-$i")
        }
        buffer.flushNow()
        val s4 = snapshots.last()
        assertEquals(168L, s4.revision)
        assertEquals(165L, s4.baseRevision)
        assertEquals(68L, s4.firstSequence)
        assertEquals(3, s4.appendedCount)
        assertEquals(false, s4.isReset)
    }

    @Test
    fun concurrentAppendsAndClearsDoNotCorruptPublishedSnapshots() {
        val captured = java.util.concurrent.CopyOnWriteArrayList<Pair<LogSnapshot, List<String>>>()
        val buffer = BatchedLogBuffer(
            maxEntries = 128,
            scheduleFlush = {},
            publishSnapshot = { snap ->
                captured.add(snap to snap.entries.map { it.message })
            }
        )

        val writer = Thread {
            for (i in 0 until 2000) {
                buffer.append("[INFO] concurrent-$i")
                if (i % 50 == 0) {
                    buffer.flushNow()
                }
                if (i % 333 == 0) {
                    buffer.clear()
                }
            }
            buffer.flushNow()
        }
        writer.start()
        writer.join()

        assertTrue(captured.isNotEmpty())
        for ((snap, expectedMessages) in captured) {
            assertEquals(expectedMessages, snap.entries.map { it.message })
        }
    }

    @Test
    fun appendEntries_appendsBatchUnderSingleLockWithoutReparsingPrefixes() {
        var published = LogSnapshot()
        var scheduleCount = 0
        val buffer = BatchedLogBuffer(
            maxEntries = 10,
            scheduleFlush = { scheduleCount++ },
            publishSnapshot = { published = it }
        )

        // Empty batch is a no-op and acquires no lock.
        buffer.appendEntries(emptyList())
        assertEquals(0L, buffer.lockAcquisitionCount)
        assertEquals(0, scheduleCount)

        // Batch of 12 pre-parsed entries (exceeding capacity 10) appends under ONE lock acquisition.
        // Include a literal "[ERROR]" inside an INFO message to verify prefixes are not re-parsed.
        val batch = List(12) { i ->
            val level = when (i % 4) {
                0 -> LogLevel.DEBUG
                1 -> LogLevel.INFO
                2 -> LogLevel.WARN
                else -> LogLevel.ERROR
            }
            com.xihale.snirect.data.model.LogEntry(
                level = level,
                message = if (i == 5) "[ERROR] literal text kept as INFO" else "batch-$i"
            )
        }
        buffer.appendEntries(batch)

        assertEquals("Batch append should acquire lock exactly once", 1L, buffer.lockAcquisitionCount)
        assertEquals("Batch append should schedule flush once", 1, scheduleCount)

        buffer.flushNow()

        assertEquals(10, published.entries.size)
        assertEquals(12L, published.revision)
        assertEquals("batch-2", published.entries.first().message)
        assertEquals("batch-11", published.entries.last().message)
        val entry5 = published.entries[3]
        assertEquals(LogLevel.INFO, entry5.level)
        assertEquals("[ERROR] literal text kept as INFO", entry5.message)
        assertEquals(published.entries.groupingBy { it.level }.eachCount(), published.countsByLevel)
    }
}
