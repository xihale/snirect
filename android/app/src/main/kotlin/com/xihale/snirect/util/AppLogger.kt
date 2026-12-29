package com.xihale.snirect.util

import android.content.Context
import android.util.Log
import com.xihale.snirect.MainActivity
import com.xihale.snirect.data.model.LogEntry
import com.xihale.snirect.data.model.LogLevel
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

object AppLogger {
    private const val TAG = "Snirect"
    internal const val LOG_FILE_NAME = "snirect.log"
    internal const val LOG_FILE_MAX_BYTES = 256 * 1024L
    internal const val FLUSH_IDLE_DELAY_MS = 3_000L
    internal const val FLUSH_BYTE_THRESHOLD = 4 * 1024
    internal const val MAX_PENDING_TASKS = 512
    internal const val DROP_REPORT_INTERVAL_NANOS = 10_000_000_000L

    // Privacy boundary: destinations stay visible wherever the log remains on
    // the device (in-app Logs screen, filesDir/snirect.log — the traffic itself
    // is already on the device in richer form) and are scrubbed only where the
    // text can leave: logcat (ROM diagnostics/bug reports sweep it) and the
    // share button. IP literals are scrubbed too — addr= and error= used to
    // leak the resolved destination while host= was covered, i.e. the answer
    // with the question hidden.
    private val hostPattern = Regex("(?i)(host|target|target_sni|sni|domain|remote_addr|addr|ip)=([^\\s,]+)")
    private val fdPattern = Regex("(?i)(fd)=\\d+")
    private val ipv4Pattern = Regex("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b")

    // Bracketed IPv6 with at least two colon groups, so hex-word brackets like
    // [DEBUG]/[ERROR] (non-hex letters) and single-colon spans never match.
    private val ipv6Pattern = Regex("\\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\\]")

    /** Mirrors the Settings log level; debug logs are dropped by default. */
    @Volatile
    private var minLevel: LogLevel = LogLevel.INFO

    /** Applies the user-configured level ("debug"/"info"/"warn"/"error"). */
    fun setMinLevel(level: String) {
        minLevel = when (level.lowercase()) {
            "debug" -> LogLevel.DEBUG
            "warn" -> LogLevel.WARN
            "error" -> LogLevel.ERROR
            else -> LogLevel.INFO
        }
    }

    @Volatile
    private var appContext: Context? = null

    /** Single background writer so sanitization, logcat, buffer, and disk I/O stay off caller threads. */
    private val logWriter: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "snirect-log-writer").apply { isDaemon = true }
    }

    private val dispatcher: AsyncLogDispatcher = AsyncLogDispatcher(
        executor = logWriter,
        maxQueueSize = MAX_PENDING_TASKS,
        minLevelProvider = { minLevel },
        logcatSink = { level, sanitizedMessage, throwable ->
            when (level) {
                LogLevel.DEBUG -> Log.d(TAG, sanitizedMessage)
                LogLevel.INFO -> Log.i(TAG, sanitizedMessage)
                LogLevel.WARN -> Log.w(TAG, sanitizedMessage)
                LogLevel.ERROR -> Log.e(TAG, sanitizedMessage, throwable)
            }
        },
        bufferSink = { entries -> MainActivity.logEntries(entries) },
        writerProvider = {
            val context = appContext ?: return@AsyncLogDispatcher null
            CoalescingLogWriter(
                writer = RotatingLogFileWriter(
                    dir = context.filesDir,
                    fileName = LOG_FILE_NAME,
                    maxBytes = LOG_FILE_MAX_BYTES
                ),
                scheduleIdleFlush = { delayMs, task ->
                    logWriter.schedule(task, delayMs, TimeUnit.MILLISECONDS)
                }
            )
        },
        stackTraceFormatter = { Log.getStackTraceString(it) }
    )

    /**
     * Enables best-effort persistence to `<filesDir>/snirect.log` (ring file,
     * capped at ~256KB per generation with one rotated `.1` backup). Idempotent;
     * call from any process entry point (Activity/Service/Receiver/Tile).
     */
    fun init(context: Context) {
        if (appContext == null) {
            synchronized(this) {
                if (appContext == null) {
                    appContext = context.applicationContext
                }
            }
        }
    }

    /** Scrubs destinations for the channels where logs can leave the device
     *  (logcat, share). Public so the Logs screen share button can pass its
     *  in-memory buffer through the same funnel. */
    fun sanitize(message: String): String {
        var hasEq = false
        var hasDot = false
        var hasBracket = false
        for (i in 0 until message.length) {
            when (message[i]) {
                '=' -> hasEq = true
                '.' -> hasDot = true
                '[' -> hasBracket = true
            }
            if (hasEq && hasDot && hasBracket) break
        }
        if (!hasEq && !hasDot && !hasBracket) return message

        var result = message
        if (hasEq) {
            result = result
                .replace(hostPattern) { "${it.groupValues[1]}=<redacted>" }
                .replace(fdPattern) { "${it.groupValues[1]}=<redacted>" }
        }
        if (hasDot) {
            result = result.replace(ipv4Pattern, "<ip>")
        }
        if (hasBracket) {
            result = result.replace(ipv6Pattern, "<ip>")
        }
        return result
    }

    fun d(message: String) {
        if (minLevel > LogLevel.DEBUG) return
        dispatcher.enqueueSingle(LogLevel.DEBUG, message)
    }

    fun i(message: String) {
        if (minLevel > LogLevel.INFO) return
        dispatcher.enqueueSingle(LogLevel.INFO, message)
    }

    fun w(message: String) {
        if (minLevel > LogLevel.WARN) return
        dispatcher.enqueueSingle(LogLevel.WARN, message)
    }

    fun e(message: String, throwable: Throwable? = null) {
        if (minLevel > LogLevel.ERROR) return
        dispatcher.enqueueSingle(LogLevel.ERROR, message, throwable)
    }

    /** Enqueues a single-line or newline-delimited Go engine status batch onto the background writer. */
    internal fun logEngineBatch(rawStatus: String) {
        if (rawStatus.isEmpty()) return
        dispatcher.enqueueRawBatch(rawStatus)
    }

    /** Flushes any buffered non-error log lines to disk on the writer thread. */
    fun flush() {
        if (appContext == null) return
        dispatcher.enqueueFlush()
    }
}

internal class AsyncLogDispatcher(
    private val executor: ScheduledExecutorService,
    private val maxQueueSize: Int = AppLogger.MAX_PENDING_TASKS,
    private val minLevelProvider: () -> LogLevel = { LogLevel.INFO },
    private val logcatSink: (LogLevel, String, Throwable?) -> Unit,
    private val bufferSink: (List<LogEntry>) -> Unit,
    private val writerProvider: () -> CoalescingLogWriter? = { null },
    private val stackTraceFormatter: (Throwable) -> String = { it.stackTraceToString() },
    private val clockMillis: () -> Long = { System.currentTimeMillis() },
    private val nanoTimeProvider: () -> Long = { System.nanoTime() },
    private val dropReportIntervalNanos: Long = AppLogger.DROP_REPORT_INTERVAL_NANOS
) {
    private sealed interface WorkItem {
        data class Single(val level: LogLevel, val message: String, val throwable: Throwable?, val timestamp: Long) :
            WorkItem

        data class RawBatch(val rawStatus: String, val timestamp: Long) : WorkItem

        data object Flush : WorkItem
    }

    private val queueLock = Any()
    private val pendingQueue = ArrayDeque<WorkItem>()
    private var drainScheduled = false
    private var droppedCount = 0
    private var lastDropReportNanos = 0L
    private var pendingOverflowWarning: String? = null

    // Only touched from the single executor thread.
    private val fileDateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    private var coalescingWriter: CoalescingLogWriter? = null

    init {
        require(maxQueueSize > 0) { "maxQueueSize must be positive" }
    }

    fun enqueueSingle(level: LogLevel, message: String, throwable: Throwable? = null) {
        enqueue(WorkItem.Single(level, message, throwable, clockMillis()))
    }

    fun enqueueRawBatch(rawStatus: String) {
        if (rawStatus.isEmpty()) return
        enqueue(WorkItem.RawBatch(rawStatus, clockMillis()))
    }

    fun enqueueFlush() {
        enqueue(WorkItem.Flush)
    }

    private fun enqueue(item: WorkItem) {
        var shouldSchedule = false
        synchronized(queueLock) {
            if (pendingQueue.size >= maxQueueSize) {
                pendingQueue.removeFirst()
                droppedCount++
                val nowNanos = nanoTimeProvider()
                if (lastDropReportNanos == 0L || nowNanos - lastDropReportNanos >= dropReportIntervalNanos) {
                    val count = droppedCount
                    droppedCount = 0
                    lastDropReportNanos = nowNanos
                    pendingOverflowWarning = "Android log worker queue overflow: dropped $count item(s)"
                }
            }
            pendingQueue.addLast(item)
            if (!drainScheduled) {
                drainScheduled = true
                shouldSchedule = true
            }
        }
        if (shouldSchedule) {
            executor.execute(::drainQueue)
        }
    }

    private fun drainQueue() {
        while (true) {
            var overflowWarning: String? = null
            var nextItem: WorkItem? = null
            synchronized(queueLock) {
                if (pendingOverflowWarning != null) {
                    overflowWarning = pendingOverflowWarning
                    pendingOverflowWarning = null
                } else if (pendingQueue.isNotEmpty()) {
                    nextItem = pendingQueue.removeFirst()
                } else {
                    drainScheduled = false
                    return
                }
            }
            try {
                val warning = overflowWarning
                if (warning != null) {
                    emitSingle(
                        level = LogLevel.WARN,
                        message = warning,
                        throwable = null,
                        timestamp = clockMillis(),
                        enforceMinLevel = false
                    )
                } else if (nextItem != null) {
                    processItem(nextItem)
                }
            } catch (_: Exception) {
                // Logging must never take the app down or stall the drain loop.
                coalescingWriter?.closeQuietly()
            }
        }
    }

    private fun processItem(item: WorkItem) {
        when (item) {
            is WorkItem.Single -> emitSingle(
                level = item.level,
                message = item.message,
                throwable = item.throwable,
                timestamp = item.timestamp,
                enforceMinLevel = true
            )

            is WorkItem.RawBatch -> emitRawBatch(item.rawStatus, item.timestamp)

            WorkItem.Flush -> coalescingWriter?.flush()
        }
    }

    private fun emitSingle(
        level: LogLevel,
        message: String,
        throwable: Throwable?,
        timestamp: Long,
        enforceMinLevel: Boolean
    ) {
        if (enforceMinLevel && minLevelProvider() > level) return
        logcatSink(level, AppLogger.sanitize(message), throwable)
        bufferSink(listOf(LogEntry(level = level, message = message, timestamp = timestamp)))
        persistEntry(level, message, throwable, timestamp)
    }

    private fun emitRawBatch(rawStatus: String, timestamp: Long) {
        val parsed = EngineLogParser.parseBatch(rawStatus)
        if (parsed.isEmpty()) return

        val minLevel = minLevelProvider()
        val entries = ArrayList<LogEntry>(parsed.size)
        for ((level, message) in parsed) {
            if (minLevel > level) continue
            entries.add(LogEntry(level = level, message = message, timestamp = timestamp))
        }
        if (entries.isEmpty()) return

        // Single lock acquisition for the entire batch in BatchedLogBuffer.
        bufferSink(entries)

        for (entry in entries) {
            logcatSink(entry.level, AppLogger.sanitize(entry.message), null)
            persistEntry(entry.level, entry.message, null, entry.timestamp)
        }
    }

    private fun persistEntry(level: LogLevel, message: String, throwable: Throwable?, timestamp: Long) {
        val writer = coalescingWriter ?: writerProvider()?.also { coalescingWriter = it } ?: return
        // Line building (and fileDateFormat) stays on this single
        // writer thread — SimpleDateFormat is not thread-safe.
        val line = buildString {
            append(fileDateFormat.format(Date(timestamp)))
            append(" [").append(level.name).append("] ").append(message)
            if (throwable != null) {
                append('\n').append(stackTraceFormatter(throwable).trimEnd())
            }
            append('\n')
        }
        writer.write(line, immediate = (level == LogLevel.ERROR))
    }
}

internal class CoalescingLogWriter(
    private val writer: RotatingLogFileWriter,
    private val scheduleIdleFlush: (Long, Runnable) -> ScheduledFuture<*>,
    private val idleDelayMs: Long = AppLogger.FLUSH_IDLE_DELAY_MS,
    private val byteThreshold: Int = AppLogger.FLUSH_BYTE_THRESHOLD
) {
    private var pendingFlush: ScheduledFuture<*>? = null

    fun write(line: String, immediate: Boolean) {
        val shouldFlushNow = immediate ||
            (writer.unflushedBytes + RotatingLogFileWriter.utf8ByteLength(line) >= byteThreshold)
        if (shouldFlushNow) {
            cancelScheduledFlush()
            writer.write(line, flush = true)
            return
        }

        writer.write(line, flush = false)
        if (writer.unflushedBytes >= byteThreshold) {
            cancelScheduledFlush()
            writer.flush()
        } else if (writer.unflushedBytes > 0 && pendingFlush == null) {
            pendingFlush = scheduleIdleFlush(
                idleDelayMs,
                Runnable {
                    pendingFlush = null
                    writer.flush()
                }
            )
        }
    }

    fun flush() {
        cancelScheduledFlush()
        writer.flush()
    }

    fun closeQuietly() {
        cancelScheduledFlush()
        writer.closeQuietly()
    }

    private fun cancelScheduledFlush() {
        pendingFlush?.cancel(false)
        pendingFlush = null
    }
}

internal class RotatingLogFileWriter(
    private val dir: File,
    private val fileName: String = AppLogger.LOG_FILE_NAME,
    private val maxBytes: Long = AppLogger.LOG_FILE_MAX_BYTES
) {
    private var writer: BufferedWriter? = null
    private var currentFileBytes: Long = 0L
    private var checkExistsOnNextWrite: Boolean = false

    var unflushedBytes: Int = 0
        private set

    var openCount: Int = 0
        private set

    var flushCount: Int = 0
        private set

    fun write(line: String, flush: Boolean) {
        val file = File(dir, fileName)
        try {
            if (writer != null && checkExistsOnNextWrite) {
                checkExistsOnNextWrite = false
                if (!file.exists()) {
                    closeQuietly()
                }
            }

            if (writer == null) {
                currentFileBytes = if (file.exists()) file.length() else 0L
                if (currentFileBytes > maxBytes) {
                    rotate(file)
                }
                openWriter(file)
            } else if (currentFileBytes > maxBytes) {
                rotate(file)
                openWriter(file)
            }

            val activeWriter = writer ?: return
            val lineBytes = utf8ByteLength(line)
            activeWriter.write(line)
            currentFileBytes += lineBytes
            unflushedBytes += lineBytes

            if (flush) {
                flush()
            }
        } catch (_: Exception) {
            closeQuietly()
        }
    }

    fun flush() {
        val activeWriter = writer ?: return
        if (unflushedBytes == 0) return
        try {
            activeWriter.flush()
            flushCount++
            unflushedBytes = 0
            checkExistsOnNextWrite = true
        } catch (_: Exception) {
            closeQuietly()
        }
    }

    fun closeQuietly() {
        try {
            writer?.close()
        } catch (_: Exception) {
        } finally {
            writer = null
            currentFileBytes = 0L
            unflushedBytes = 0
            checkExistsOnNextWrite = false
        }
    }

    private fun openWriter(file: File) {
        dir.mkdirs()
        currentFileBytes = if (file.exists()) file.length() else 0L
        unflushedBytes = 0
        writer = BufferedWriter(OutputStreamWriter(FileOutputStream(file, true), Charsets.UTF_8))
        openCount++
        checkExistsOnNextWrite = false
    }

    private fun rotate(file: File) {
        closeQuietly()
        // Rotate by suffix: keep one previous generation (~512KB total).
        val previous = File(dir, "$fileName.1")
        if (previous.exists()) previous.delete()
        if (file.exists() && !file.renameTo(previous)) {
            file.delete()
        }
    }

    companion object {
        internal fun utf8ByteLength(s: String): Int {
            var count = 0
            var i = 0
            val len = s.length
            while (i < len) {
                val c = s[i]
                when {
                    c.code < 0x80 -> count += 1

                    c.code < 0x800 -> count += 2

                    Character.isHighSurrogate(c) && i + 1 < len && Character.isLowSurrogate(s[i + 1]) -> {
                        count += 4
                        i++
                    }

                    else -> count += 3
                }
                i++
            }
            return count
        }
    }
}
