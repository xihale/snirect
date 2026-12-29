package com.xihale.snirect

import androidx.compose.ui.graphics.Color
import com.xihale.snirect.data.model.LogLevel
import com.xihale.snirect.ui.screens.formatLogMessage
import com.xihale.snirect.ui.screens.parseLogMessage
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.AsyncLogDispatcher
import com.xihale.snirect.util.EngineLogParser
import com.xihale.snirect.util.RotatingLogFileWriter
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.system.measureNanoTime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class LogPipelineBenchmarkTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun benchmarkIngest5000LinesAndFormat200CardsAcross100Iterations() {
        val ingestLines = 5_000
        val cardCount = 200
        val formatIterations = 100

        val sampleLines = List(ingestLines) { i ->
            when (i % 20) {
                0 -> "[ERROR] [upstream] dial failed host=example-$i.com addr=127.0.0.1:443 error=timeout"
                1, 2 -> "[WARN] [rules] fallback host=cdn-$i.example.com policy=direct"
                3, 4, 5 -> "[DEBUG] [dns] cache hit host=api-$i.example.com ttl=300"
                else -> "[INFO] [proxy] forward host=svc-$i.example.com addr=10.0.0.1:443 bytes=4096"
            }
        }

        // Warmup
        run {
            val warmupDir = tempFolder.newFolder("bench-warmup")
            val warmupWriter = RotatingLogFileWriter(warmupDir)
            var warmupSnap = LogSnapshot()
            val warmupBuf = BatchedLogBuffer(
                scheduleFlush = {},
                publishSnapshot = { warmupSnap = it }
            )
            for (i in 0 until 500) {
                warmupBuf.append(sampleLines[i])
                warmupWriter.write("${sampleLines[i]}\n", flush = (i == 499))
            }
            warmupBuf.flushNow()
            warmupWriter.closeQuietly()
            assertTrue(warmupSnap.entries.isNotEmpty())
        }

        // Measured ingestion benchmark: 5,000 lines through BatchedLogBuffer + RotatingLogFileWriter
        val benchDir = tempFolder.newFolder("bench-run")
        val fileWriter = RotatingLogFileWriter(
            dir = benchDir,
            fileName = AppLogger.LOG_FILE_NAME,
            maxBytes = AppLogger.LOG_FILE_MAX_BYTES
        )
        var latestSnapshot = LogSnapshot()
        var bufferFlushCount = 0
        val logBuffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = {},
            publishSnapshot = {
                latestSnapshot = it
                bufferFlushCount++
            }
        )

        val ingestNanos = measureNanoTime {
            for (i in 0 until ingestLines) {
                val line = sampleLines[i]
                logBuffer.append(line)
                // Simulate 100ms periodic UI flush (~20 flushes across a 5,000-line burst)
                if ((i + 1) % 250 == 0) {
                    logBuffer.flushNow()
                }
                val isError = (i % 20 == 0)
                val isDrain = (i == ingestLines - 1)
                fileWriter.write("2026-12-22 12:00:00.000 $line\n", flush = isError || isDrain)
            }
            logBuffer.flushNow()
        }
        val fileOpenCount = fileWriter.openCount
        val fileFlushCount = fileWriter.flushCount
        fileWriter.closeQuietly()

        // Measured card formatting benchmark: 200 cards x 100 iterations
        val cards = latestSnapshot.entries.takeLast(cardCount)
        val keyColor = Color(0xFF625B71)
        val valueColor = Color(0xFF00796B)
        val errorColor = Color(0xFFB3261E)
        var totalFormattedChars = 0L

        val formatNanos = measureNanoTime {
            repeat(formatIterations) {
                for (entry in cards) {
                    val parsed = parseLogMessage(entry.message)
                    val annotated = formatLogMessage(parsed.body, keyColor, valueColor, errorColor)
                    totalFormattedChars += annotated.length
                }
            }
        }

        val ingestMs = ingestNanos / 1_000_000.0
        val formatMs = formatNanos / 1_000_000.0
        println(
            "LogPipelineBenchmark: ingest=$ingestLines lines in %.2f ms (uiFlushes=%d, fileFlushes=%d, fileOpens=%d) | "
                .format(ingestMs, bufferFlushCount, fileFlushCount, fileOpenCount) +
                "format=${cardCount}x$formatIterations cards in %.2f ms (chars=%d)"
                    .format(formatMs, totalFormattedChars)
        )

        assertEquals(BatchedLogBuffer.MAX_LOG_ENTRIES, latestSnapshot.entries.size)
        assertEquals(ingestLines.toLong(), latestSnapshot.revision)
        assertTrue("UI flushes should be heavily coalesced (actual=$bufferFlushCount)", bufferFlushCount <= 25)
        assertTrue("File opens should be minimal across 5,000 lines (actual=$fileOpenCount)", fileOpenCount <= 4)
        assertTrue("Formatted output must be non-empty", totalFormattedChars > 0L)
    }

    @Test
    fun benchmark100FlushesAtCapacityWithActiveFilter() {
        val capacity = BatchedLogBuffer.MAX_LOG_ENTRIES
        val flushCount = 100
        val linesPerFlush = 5
        val selectedLevel = LogLevel.ERROR
        val searchQuery = "timeout"

        val seedLines = List(capacity) { i ->
            when (i % 20) {
                0 -> "[ERROR] [upstream] dial failed host=example-$i.com error=timeout"
                1, 2 -> "[WARN] [rules] fallback host=cdn-$i.example.com policy=direct"
                3, 4, 5 -> "[DEBUG] [dns] cache hit host=api-$i.example.com ttl=300"
                else -> "[INFO] [proxy] forward host=svc-$i.example.com bytes=4096"
            }
        }
        val streamLines = List(flushCount * linesPerFlush) { i ->
            if (i % 25 == 0) {
                "[ERROR] [upstream] dial failed host=stream-$i.com error=timeout"
            } else {
                "[INFO] [proxy] forward host=stream-$i.example.com bytes=2048"
            }
        }

        // Warmup
        run {
            var snap = LogSnapshot()
            val buf = BatchedLogBuffer(maxEntries = capacity, scheduleFlush = {}, publishSnapshot = { snap = it })
            val filter = IncrementalLogFilter()
            for (line in seedLines) buf.append(line)
            buf.flushNow()
            filter.update(snap, selectedLevel, searchQuery)
            for (f in 0 until 20) {
                for (k in 0 until linesPerFlush) {
                    buf.append(streamLines[f * linesPerFlush + k])
                }
                buf.flushNow()
                filter.update(snap, selectedLevel, searchQuery)
            }
        }

        // Baseline: full ArrayList copy + full-list rescan on every flush
        val baselineRing = ArrayDeque<com.xihale.snirect.data.model.LogEntry>(capacity)
        for (line in seedLines) {
            val (level, msg) = BatchedLogBuffer.parseRawLog(line)
            baselineRing.addLast(com.xihale.snirect.data.model.LogEntry(level = level, message = msg))
        }
        var baselineMatchedCount = 0
        val baselineNanos = measureNanoTime {
            for (f in 0 until flushCount) {
                for (k in 0 until linesPerFlush) {
                    val (level, msg) = BatchedLogBuffer.parseRawLog(streamLines[f * linesPerFlush + k])
                    if (baselineRing.size >= capacity) baselineRing.removeFirst()
                    baselineRing.addLast(com.xihale.snirect.data.model.LogEntry(level = level, message = msg))
                }
                val copied = ArrayList(baselineRing)
                val filtered = copied.filter { entry ->
                    entry.level == selectedLevel && entry.message.contains(searchQuery, ignoreCase = true)
                }
                baselineMatchedCount = filtered.size
            }
        }

        // Optimized: chunked CoW snapshot + IncrementalLogFilter on every flush
        var latestSnap = LogSnapshot()
        val chunkedBuffer = BatchedLogBuffer(
            maxEntries = capacity,
            scheduleFlush = {},
            publishSnapshot = { latestSnap = it }
        )
        val incrementalFilter = IncrementalLogFilter()
        for (line in seedLines) {
            chunkedBuffer.append(line)
        }
        chunkedBuffer.flushNow()
        var incrementalResult = incrementalFilter.update(latestSnap, selectedLevel, searchQuery)

        val incrementalNanos = measureNanoTime {
            for (f in 0 until flushCount) {
                for (k in 0 until linesPerFlush) {
                    chunkedBuffer.append(streamLines[f * linesPerFlush + k])
                }
                chunkedBuffer.flushNow()
                incrementalResult = incrementalFilter.update(latestSnap, selectedLevel, searchQuery)
            }
        }

        val baselineMs = baselineNanos / 1_000_000.0
        val incrementalMs = incrementalNanos / 1_000_000.0
        val speedup = if (incrementalNanos > 0) baselineNanos.toDouble() / incrementalNanos.toDouble() else 0.0
        println(
            "LogFlushFilterBenchmark ($flushCount flushes x $linesPerFlush lines @ $capacity cap): " +
                "baseline=%.2f ms, incremental=%.2f ms (%.1fx faster, matched=%d)"
                    .format(baselineMs, incrementalMs, speedup, incrementalResult.entries.size)
        )

        assertEquals(capacity, latestSnap.entries.size)
        assertEquals(baselineMatchedCount, incrementalResult.entries.size)
    }

    @Test
    fun benchmarkBeforeAndAfterBatchedAsyncLogPipeline() {
        val burstLines = 500
        val batchSize = 32
        val sampleLines = List(burstLines) { i ->
            when (i % 20) {
                0 -> "[ERROR] [upstream] dial failed host=example-$i.com addr=127.0.0.1:443 fd=$i"
                1, 2 -> "[WARN] [rules] fallback host=cdn-$i.example.com addr=10.0.0.1:443"
                3, 4, 5 -> "[DEBUG] [dns] cache hit host=api-$i.example.com via [2001:db8::1]"
                else -> "[INFO] [proxy] forward host=svc-$i.example.com addr=192.168.1.10:443 fd=$i"
            }
        }
        val coalescedBatches = sampleLines.chunked(batchSize).map { it.joinToString("\n") }

        val executor = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "bench-log-writer").apply { isDaemon = true }
        }
        try {
            // Warmup both paths so JIT compilation does not skew measurements.
            run {
                val warmBuf = BatchedLogBuffer(scheduleFlush = {}, publishSnapshot = {})
                for (line in sampleLines) {
                    val (_, clean) = EngineLogParser.parse(line, ignoreCase = false, matchColonPrefix = false)
                    AppLogger.sanitize(clean)
                    warmBuf.append(line)
                }
                val warmAsyncBuf = BatchedLogBuffer(scheduleFlush = {}, publishSnapshot = {})
                val warmDispatcher = AsyncLogDispatcher(
                    executor = executor,
                    minLevelProvider = { LogLevel.DEBUG },
                    logcatSink = { _, _, _ -> },
                    bufferSink = { warmAsyncBuf.appendEntries(it) }
                )
                for (batch in coalescedBatches) {
                    warmDispatcher.enqueueRawBatch(batch)
                }
                val warmDone = CountDownLatch(1)
                executor.execute { warmDone.countDown() }
                assertTrue(warmDone.await(5, TimeUnit.SECONDS))
            }

            // BEFORE: synchronous per-line parse + 4-regex sanitize + per-line BatchedLogBuffer.append on caller thread
            var beforeSnap = LogSnapshot()
            val beforeBuffer = BatchedLogBuffer(
                maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
                scheduleFlush = {},
                publishSnapshot = { beforeSnap = it }
            )
            var beforeSanitizedChars = 0L
            val beforeCallerNanos = measureNanoTime {
                for (line in sampleLines) {
                    val (level, clean) = EngineLogParser.parse(line, ignoreCase = false, matchColonPrefix = false)
                    beforeSanitizedChars += AppLogger.sanitize(clean).length
                    beforeBuffer.append("[${level.name}] $clean")
                }
            }
            beforeBuffer.flushNow()
            val beforeLocks = beforeBuffer.lockAcquisitionCount

            // AFTER: 32-line newline-delimited batches enqueued to AsyncLogDispatcher (offloading parse/sanitize/buffer)
            var afterSnap = LogSnapshot()
            val afterBuffer = BatchedLogBuffer(
                maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
                scheduleFlush = {},
                publishSnapshot = { afterSnap = it }
            )
            var afterSanitizedChars = 0L
            val dispatcher = AsyncLogDispatcher(
                executor = executor,
                minLevelProvider = { LogLevel.DEBUG },
                logcatSink = { _, sanitized, _ -> afterSanitizedChars += sanitized.length },
                bufferSink = { entries -> afterBuffer.appendEntries(entries) }
            )

            val afterCallerNanos = measureNanoTime {
                for (batch in coalescedBatches) {
                    dispatcher.enqueueRawBatch(batch)
                }
            }
            val drainDone = CountDownLatch(1)
            executor.execute { drainDone.countDown() }
            assertTrue("Timed out waiting for async pipeline drain", drainDone.await(5, TimeUnit.SECONDS))
            afterBuffer.flushNow()
            val afterLocks = afterBuffer.lockAcquisitionCount

            val beforeMs = beforeCallerNanos / 1_000_000.0
            val afterMs = afterCallerNanos / 1_000_000.0
            val speedup = if (afterCallerNanos > 0) beforeCallerNanos.toDouble() / afterCallerNanos.toDouble() else 0.0
            println(
                "BatchedAsyncLogPipelineBenchmark ($burstLines lines, ${coalescedBatches.size} batches): " +
                    "before=%.3f ms (%d locks) -> after=%.3f ms (%d locks) | %.1fx faster caller thread"
                        .format(beforeMs, beforeLocks, afterMs, afterLocks, speedup)
            )

            assertEquals(burstLines, beforeSnap.entries.size)
            assertEquals(burstLines, afterSnap.entries.size)
            assertEquals(beforeSanitizedChars, afterSanitizedChars)
            assertTrue(
                "Caller-thread latency should decrease (before=%.3f ms, after=%.3f ms)".format(beforeMs, afterMs),
                afterCallerNanos < beforeCallerNanos
            )
            assertTrue(
                "Lock acquisitions should drop by >= 80%% (before=$beforeLocks, after=$afterLocks)",
                afterLocks <= beforeLocks / 5
            )
        } finally {
            executor.shutdownNow()
        }
    }
}
