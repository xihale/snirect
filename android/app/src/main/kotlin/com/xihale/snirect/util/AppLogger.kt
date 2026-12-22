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
import java.util.concurrent.atomic.AtomicInteger

object AppLogger {
    private const val TAG = "Snirect"
    internal const val LOG_FILE_NAME = "snirect.log"
    internal const val LOG_FILE_MAX_BYTES = 256 * 1024L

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
    private val logWriter = Executors.newSingleThreadExecutor { r ->
        Thread(r, "snirect-log-writer").apply { isDaemon = true }
    }

    // Only touched from the single logWriter thread.
    private val fileDateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    private var fileWriter: RotatingLogFileWriter? = null
    private val pendingWrites = AtomicInteger(0)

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
    fun sanitize(message: String): String = message
        .replace(hostPattern) { "${it.groupValues[1]}=<redacted>" }
        .replace(fdPattern) { "${it.groupValues[1]}=<redacted>" }
        .replace(ipv4Pattern, "<ip>")
        .replace(ipv6Pattern, "<ip>")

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

    private fun persist(level: String, message: String, throwable: Throwable? = null) {
        val context = appContext ?: return
        pendingWrites.incrementAndGet()
        logWriter.execute {
            val remaining = pendingWrites.decrementAndGet()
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
                val writer = fileWriter ?: RotatingLogFileWriter(
                    dir = context.filesDir,
                    fileName = LOG_FILE_NAME,
                    maxBytes = LOG_FILE_MAX_BYTES,
                ).also { fileWriter = it }
                writer.write(line, flush = (remaining == 0 || level == "ERROR"))
            } catch (_: Exception) {
                // Logging must never take the app down.
                fileWriter?.closeQuietly()
            }
        }
    }
}

internal class RotatingLogFileWriter(
    private val dir: File,
    private val fileName: String = AppLogger.LOG_FILE_NAME,
    private val maxBytes: Long = AppLogger.LOG_FILE_MAX_BYTES,
) {
    private var writer: BufferedWriter? = null
    private var currentFileBytes: Long = 0L
    private var checkExistsOnNextWrite: Boolean = false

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
            activeWriter.write(line)
            currentFileBytes += utf8ByteLength(line)

            if (flush) {
                activeWriter.flush()
                flushCount++
                checkExistsOnNextWrite = true
            }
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
            checkExistsOnNextWrite = false
        }
    }

    private fun openWriter(file: File) {
        dir.mkdirs()
        currentFileBytes = if (file.exists()) file.length() else 0L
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

    private fun utf8ByteLength(s: String): Int {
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
