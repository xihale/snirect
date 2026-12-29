package com.xihale.snirect

import com.xihale.snirect.data.model.LogEntry
import com.xihale.snirect.data.model.LogLevel
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.AsyncLogDispatcher
import com.xihale.snirect.util.CoalescingLogWriter
import com.xihale.snirect.util.RotatingLogFileWriter
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Delayed
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AppLoggerRotationTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun rotatesAt256KBAndMinimizesFileOpens() {
        val dir = tempFolder.newFolder("logs")
        val writer = RotatingLogFileWriter(
            dir = dir,
            fileName = AppLogger.LOG_FILE_NAME,
            maxBytes = AppLogger.LOG_FILE_MAX_BYTES
        )

        // Each line is 100 ASCII bytes (99 chars + '\n'); 2700 lines = 270,000 bytes > 262,144 (256 KB).
        val payload = "A".repeat(90)
        for (i in 0 until 2700) {
            val line = String.format("%08d %s\n", i, payload)
            writer.write(line, flush = (i == 2699))
        }
        writer.closeQuietly()

        val current = File(dir, AppLogger.LOG_FILE_NAME)
        val rotated = File(dir, "${AppLogger.LOG_FILE_NAME}.1")

        assertTrue("Rotated backup snirect.log.1 should exist", rotated.exists())
        assertTrue("Current snirect.log should exist", current.exists())
        assertTrue(
            "Rotated file should exceed 256 KB threshold (actual=${rotated.length()})",
            rotated.length() > AppLogger.LOG_FILE_MAX_BYTES
        )
        assertTrue("Current file should contain post-rotation entries", current.length() > 0L)
        assertEquals("Should only open file twice (initial + post-rotation)", 2, writer.openCount)
        assertEquals("Should only flush once on drain", 1, writer.flushCount)
    }

    @Test
    fun recoversWhenLogFileIsDeletedExternally() {
        val dir = tempFolder.newFolder("logs-recovery")
        val writer = RotatingLogFileWriter(
            dir = dir,
            fileName = AppLogger.LOG_FILE_NAME,
            maxBytes = AppLogger.LOG_FILE_MAX_BYTES
        )
        val logFile = File(dir, AppLogger.LOG_FILE_NAME)

        writer.write("first line\n", flush = true)
        assertTrue(logFile.exists())
        assertEquals("first line\n", logFile.readText())

        // Simulate external deletion of snirect.log
        assertTrue(logFile.delete())
        assertFalse(logFile.exists())

        writer.write("second line after delete\n", flush = true)
        writer.closeQuietly()

        assertTrue("Log file should be reopened after deletion", logFile.exists())
        assertEquals("second line after delete\n", logFile.readText())
        assertEquals(2, writer.openCount)
    }

    private class FakeScheduledFuture(val task: Runnable) : ScheduledFuture<Any?> {
        var cancelled = false
            private set

        override fun cancel(mayInterruptIfRunning: Boolean): Boolean {
            cancelled = true
            return true
        }

        override fun isCancelled(): Boolean = cancelled
        override fun isDone(): Boolean = cancelled
        override fun get(): Any? = null
        override fun get(timeout: Long, unit: TimeUnit): Any? = null
        override fun getDelay(unit: TimeUnit): Long = 0L
        override fun compareTo(other: Delayed): Int = 0
    }

    @Test
    fun coalescesNonErrorFlushesUntilIdleOrByteThreshold() {
        val dir = tempFolder.newFolder("logs-coalesce")
        val rotating = RotatingLogFileWriter(dir = dir)
        val scheduled = mutableListOf<FakeScheduledFuture>()
        val coalescing = CoalescingLogWriter(
            writer = rotating,
            scheduleIdleFlush = { _, task -> FakeScheduledFuture(task).also { scheduled.add(it) } },
            idleDelayMs = 3_000L,
            byteThreshold = 4 * 1024
        )

        // Multiple small non-error lines coalesce into a single scheduled idle flush.
        coalescing.write("line-1\n", immediate = false)
        coalescing.write("line-2\n", immediate = false)
        coalescing.write("line-3\n", immediate = false)
        assertEquals("Non-error lines under threshold should not flush immediately", 0, rotating.flushCount)
        assertEquals("Burst should schedule only one idle timer", 1, scheduled.size)

        // Firing the idle timer flushes all buffered lines once.
        scheduled.single().task.run()
        assertEquals(1, rotating.flushCount)
        assertEquals("line-1\nline-2\nline-3\n", File(dir, AppLogger.LOG_FILE_NAME).readText())

        // Crossing 4 KiB threshold flushes automatically and cancels pending idle timer.
        coalescing.write("small\n", immediate = false)
        assertEquals(2, scheduled.size)
        assertFalse(scheduled.last().cancelled)

        val largeLine = "X".repeat(4 * 1024) + "\n"
        coalescing.write(largeLine, immediate = false)
        assertEquals(2, rotating.flushCount)
        assertTrue("Pending idle timer should be cancelled when byte threshold flushes", scheduled.last().cancelled)

        coalescing.closeQuietly()
    }

    @Test
    fun flushesImmediatelyOnErrorAndExplicitFlush() {
        val dir = tempFolder.newFolder("logs-immediate")
        val rotating = RotatingLogFileWriter(dir = dir)
        val scheduled = mutableListOf<FakeScheduledFuture>()
        val coalescing = CoalescingLogWriter(
            writer = rotating,
            scheduleIdleFlush = { _, task -> FakeScheduledFuture(task).also { scheduled.add(it) } }
        )

        coalescing.write("info line\n", immediate = false)
        assertEquals(0, rotating.flushCount)
        assertEquals(1, scheduled.size)

        // ERROR line flushes immediately and cancels pending idle flush.
        coalescing.write("error line\n", immediate = true)
        assertEquals(1, rotating.flushCount)
        assertTrue(scheduled[0].cancelled)
        assertEquals("info line\nerror line\n", File(dir, AppLogger.LOG_FILE_NAME).readText())

        // Explicit flush (e.g. onStop / VPN teardown) flushes buffered lines and cancels timer.
        coalescing.write("tail line\n", immediate = false)
        assertEquals(1, rotating.flushCount)
        assertEquals(2, scheduled.size)

        coalescing.flush()
        assertEquals(2, rotating.flushCount)
        assertTrue(scheduled[1].cancelled)
        assertEquals("info line\nerror line\ntail line\n", File(dir, AppLogger.LOG_FILE_NAME).readText())

        coalescing.closeQuietly()
    }

    @Test
    fun sanitizeFastPathMatchesFullRegexBehavior() {
        // Plain messages without '=', '.', or '[' take the fast path unchanged.
        assertEquals("App Starting", AppLogger.sanitize("App Starting"))
        assertEquals("VPN Setup Complete: engine running", AppLogger.sanitize("VPN Setup Complete: engine running"))

        // Bracketed non-IPv6 tags are preserved.
        assertEquals("[INFO] [dns] query finished", AppLogger.sanitize("[INFO] [dns] query finished"))

        // Key-value scrubbing.
        assertEquals(
            "dial failed host=<redacted> fd=<redacted>",
            AppLogger.sanitize("dial failed host=example.com fd=42")
        )
        assertEquals(
            "target_sni=<redacted>, remote_addr=<redacted>",
            AppLogger.sanitize("target_sni=secret.test, remote_addr=1.2.3.4:443")
        )

        // Bare IPv4 and bracketed IPv6 scrubbing.
        assertEquals("connected to <ip>:443", AppLogger.sanitize("connected to 192.168.1.10:443"))
        assertEquals("connected to <ip>:443", AppLogger.sanitize("connected to [2001:db8::1]:443"))

        // Combined scrubbing.
        assertEquals(
            "[upstream] dial host=<redacted> via <ip> and <ip> fd=<redacted>",
            AppLogger.sanitize("[upstream] dial host=foo.bar via 10.0.0.1 and [fe80::1] fd=7")
        )
    }

    @Test
    fun asyncDispatcher_offloadsSanitizeBufferAndPersistencePreservingPrivacy() {
        val dir = tempFolder.newFolder("logs-async-privacy")
        val rotating = RotatingLogFileWriter(dir = dir)
        val workerName = "test-snirect-log-writer"
        val executor = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, workerName).apply { isDaemon = true }
        }
        try {
            val callerThreadName = Thread.currentThread().name
            val sinkThreads = CopyOnWriteArrayList<String>()
            val logcatRecords = CopyOnWriteArrayList<Pair<LogLevel, String>>()
            val bufferRecords = CopyOnWriteArrayList<List<LogEntry>>()
            val done = CountDownLatch(1)

            val dispatcher = AsyncLogDispatcher(
                executor = executor,
                minLevelProvider = { LogLevel.DEBUG },
                logcatSink = { level, sanitized, _ ->
                    sinkThreads.add(Thread.currentThread().name)
                    logcatRecords.add(level to sanitized)
                },
                bufferSink = { entries ->
                    sinkThreads.add(Thread.currentThread().name)
                    bufferRecords.add(entries)
                },
                writerProvider = {
                    CoalescingLogWriter(
                        writer = rotating,
                        scheduleIdleFlush = { delayMs, task ->
                            executor.schedule(task, delayMs, TimeUnit.MILLISECONDS)
                        }
                    )
                }
            )

            val rawBatch = listOf(
                "[DEBUG] [dns] query host=secret.example.com addr=192.168.1.10 fd=42",
                "[ERROR] [upstream] dial failed host=api.example.com via [2001:db8::1]"
            ).joinToString("\n")
            dispatcher.enqueueRawBatch(rawBatch)
            executor.execute { done.countDown() }

            assertTrue("Timed out waiting for async log batch", done.await(3, TimeUnit.SECONDS))

            // All work ran on the single background writer thread, never on the caller thread.
            assertTrue(sinkThreads.isNotEmpty())
            for (threadName in sinkThreads) {
                assertNotEquals(callerThreadName, threadName)
                assertEquals(workerName, threadName)
            }

            // Logcat received scrubbed values; in-app buffer received single batch with raw values.
            assertEquals(2, logcatRecords.size)
            assertEquals(
                LogLevel.DEBUG to "[dns] query host=<redacted> addr=<redacted> fd=<redacted>",
                logcatRecords[0]
            )
            assertEquals(
                LogLevel.ERROR to "[upstream] dial failed host=<redacted> via <ip>",
                logcatRecords[1]
            )

            assertEquals("Batch should deliver to buffer in a single call", 1, bufferRecords.size)
            assertEquals(2, bufferRecords.single().size)
            assertEquals(
                "[dns] query host=secret.example.com addr=192.168.1.10 fd=42",
                bufferRecords.single()[0].message
            )
            assertEquals(
                "[upstream] dial failed host=api.example.com via [2001:db8::1]",
                bufferRecords.single()[1].message
            )

            // ERROR entry flushed immediately to disk with unscrubbed content.
            val fileContent = File(dir, AppLogger.LOG_FILE_NAME).readText()
            assertTrue(fileContent.contains("host=secret.example.com"))
            assertTrue(fileContent.contains("host=api.example.com"))
            assertTrue(fileContent.contains("[2001:db8::1]"))
            assertTrue("ERROR should trigger immediate disk flush", rotating.flushCount >= 1)
        } finally {
            executor.shutdownNow()
            rotating.closeQuietly()
        }
    }

    @Test
    fun asyncDispatcher_respectsMinLevelFilteringInBatches() {
        val executor = Executors.newSingleThreadScheduledExecutor()
        try {
            val recorded = CopyOnWriteArrayList<Pair<LogLevel, String>>()
            val done = CountDownLatch(2)
            val dispatcher = AsyncLogDispatcher(
                executor = executor,
                minLevelProvider = { LogLevel.WARN },
                logcatSink = { level, msg, _ ->
                    recorded.add(level to msg)
                    done.countDown()
                },
                bufferSink = {}
            )

            dispatcher.enqueueRawBatch(
                "[DEBUG] skipped-debug\n[INFO] skipped-info\n[WARN] kept-warn\n[ERROR] kept-error"
            )
            assertTrue(done.await(3, TimeUnit.SECONDS))
            assertEquals(
                listOf(LogLevel.WARN to "kept-warn", LogLevel.ERROR to "kept-error"),
                recorded.toList()
            )
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun asyncDispatcher_boundedQueueDropsOldestAndEmitsRateLimitedOverflowWarning() {
        val executor = Executors.newSingleThreadScheduledExecutor()
        try {
            val blockWorker = CountDownLatch(1)
            val workerBlocked = CountDownLatch(1)
            val logcatRecords = CopyOnWriteArrayList<Pair<LogLevel, String>>()
            val fakeNanos = AtomicLong(1_000_000_000L)

            val dispatcher = AsyncLogDispatcher(
                executor = executor,
                maxQueueSize = 3,
                minLevelProvider = { LogLevel.DEBUG },
                logcatSink = { level, msg, _ ->
                    logcatRecords.add(level to msg)
                },
                bufferSink = {},
                nanoTimeProvider = { fakeNanos.get() },
                dropReportIntervalNanos = 10_000_000_000L
            )

            // Block the single worker thread so subsequent enqueues saturate the 3-item queue.
            executor.execute {
                workerBlocked.countDown()
                blockWorker.await(5, TimeUnit.SECONDS)
            }
            assertTrue(workerBlocked.await(3, TimeUnit.SECONDS))

            for (i in 0 until 6) {
                dispatcher.enqueueSingle(LogLevel.INFO, "msg-$i")
            }

            // Release the worker and enqueue a flush sentinel to wait for drain completion.
            val drainDone = CountDownLatch(1)
            blockWorker.countDown()
            executor.execute { drainDone.countDown() }
            assertTrue(drainDone.await(3, TimeUnit.SECONDS))

            val messages = logcatRecords.map { it.second }
            assertTrue(
                "Expected rate-limited overflow warning in $messages",
                messages.any { it.contains("Android log worker queue overflow: dropped") }
            )
            // Oldest items (msg-0..msg-2) were dropped; newest 3 (msg-3..msg-5) were preserved.
            assertFalse("Oldest item msg-0 should have been dropped", messages.contains("msg-0"))
            assertTrue("Newest item msg-5 should be preserved", messages.contains("msg-5"))
        } finally {
            executor.shutdownNow()
        }
    }
}
