package com.xihale.snirect

import androidx.compose.ui.graphics.Color
import com.xihale.snirect.ui.screens.formatLogMessage
import com.xihale.snirect.ui.screens.parseLogMessage
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.RotatingLogFileWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import kotlin.system.measureNanoTime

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
                publishSnapshot = { warmupSnap = it },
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
            maxBytes = AppLogger.LOG_FILE_MAX_BYTES,
        )
        var latestSnapshot = LogSnapshot()
        var bufferFlushCount = 0
        val logBuffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = {},
            publishSnapshot = {
                latestSnapshot = it
                bufferFlushCount++
            },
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
            "LogPipelineBenchmark: ingest=${ingestLines} lines in %.2f ms (uiFlushes=%d, fileFlushes=%d, fileOpens=%d) | "
                .format(ingestMs, bufferFlushCount, fileFlushCount, fileOpenCount) +
                "format=${cardCount}x${formatIterations} cards in %.2f ms (chars=%d)"
                    .format(formatMs, totalFormattedChars)
        )

        assertEquals(BatchedLogBuffer.MAX_LOG_ENTRIES, latestSnapshot.entries.size)
        assertEquals(ingestLines.toLong(), latestSnapshot.revision)
        assertTrue("UI flushes should be heavily coalesced (actual=$bufferFlushCount)", bufferFlushCount <= 25)
        assertTrue("File opens should be minimal across 5,000 lines (actual=$fileOpenCount)", fileOpenCount <= 4)
        assertTrue("Formatted output must be non-empty", totalFormattedChars > 0L)
    }
}
