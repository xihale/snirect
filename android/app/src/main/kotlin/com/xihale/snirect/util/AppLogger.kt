package com.xihale.snirect.util

import android.content.Context
import android.util.Log
import com.xihale.snirect.MainActivity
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

    private const val LEVEL_DEBUG = 0
    private const val LEVEL_INFO = 1
    private const val LEVEL_WARN = 2
    private const val LEVEL_ERROR = 3

    /** Mirrors the Settings log level; debug logs are dropped by default. */
    @Volatile
    private var minLevel: Int = LEVEL_INFO

    /** Applies the user-configured level ("debug"/"info"/"warn"/"error"). */
    fun setMinLevel(level: String) {
        minLevel = when (level.lowercase()) {
            "debug" -> LEVEL_DEBUG
            "warn" -> LEVEL_WARN
            "error" -> LEVEL_ERROR
            else -> LEVEL_INFO
        }
    }

    @Volatile
    private var appContext: Context? = null

    /** Single background writer so persistence never runs on the calling thread. */
    private val logWriter: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "snirect-log-writer").apply { isDaemon = true }
    }

    // Only touched from the single logWriter thread.
    private val fileDateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    private var coalescingWriter: CoalescingLogWriter? = null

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
        if (minLevel > LEVEL_DEBUG) return
        Log.d(TAG, sanitize(message))
        MainActivity.log("[DEBUG] $message")
        persist("DEBUG", message)
    }

    fun i(message: String) {
        if (minLevel > LEVEL_INFO) return
        Log.i(TAG, sanitize(message))
        MainActivity.log("[INFO] $message")
        persist("INFO", message)
    }

    fun w(message: String) {
        if (minLevel > LEVEL_WARN) return
        Log.w(TAG, sanitize(message))
        MainActivity.log("[WARN] $message")
        persist("WARN", message)
    }

    fun e(message: String, throwable: Throwable? = null) {
        if (minLevel > LEVEL_ERROR) return
        Log.e(TAG, sanitize(message), throwable)
        MainActivity.log("[ERROR] $message")
        persist("ERROR", message, throwable)
    }

    /** Flushes any buffered non-error log lines to disk on the writer thread. */
    fun flush() {
        if (appContext == null) return
        logWriter.execute {
            try {
                coalescingWriter?.flush()
            } catch (_: Exception) {
                coalescingWriter?.closeQuietly()
            }
        }
    }

    private fun persist(level: String, message: String, throwable: Throwable? = null) {
        val context = appContext ?: return
        logWriter.execute {
            try {
                // Line building (and fileDateFormat) stays on this single
                // writer thread — SimpleDateFormat is not thread-safe.
                val line = buildString {
                    append(fileDateFormat.format(Date()))
                    append(" [").append(level).append("] ").append(message)
                    if (throwable != null) {
                        append('\n').append(Log.getStackTraceString(throwable).trimEnd())
                    }
                    append('\n')
                }
                val writer = coalescingWriter ?: CoalescingLogWriter(
                    writer = RotatingLogFileWriter(
                        dir = context.filesDir,
                        fileName = LOG_FILE_NAME,
                        maxBytes = LOG_FILE_MAX_BYTES
                    ),
                    scheduleIdleFlush = { delayMs, task ->
                        logWriter.schedule(task, delayMs, TimeUnit.MILLISECONDS)
                    }
                ).also { coalescingWriter = it }
                writer.write(line, immediate = (level == "ERROR"))
            } catch (_: Exception) {
                // Logging must never take the app down.
                coalescingWriter?.closeQuietly()
            }
        }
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
