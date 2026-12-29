package com.xihale.snirect.util

import com.xihale.snirect.data.model.LogLevel

internal object EngineLogParser {

    fun parse(message: String, ignoreCase: Boolean = true, matchColonPrefix: Boolean = true): Pair<LogLevel, String> {
        val level = when {
            message.contains("[ERROR]", ignoreCase) ||
                (matchColonPrefix && message.contains("ERROR:", ignoreCase)) -> LogLevel.ERROR

            message.contains("[WARN]", ignoreCase) ||
                (matchColonPrefix && message.contains("WARN:", ignoreCase)) -> LogLevel.WARN

            message.contains("[DEBUG]", ignoreCase) ||
                (matchColonPrefix && message.contains("DEBUG:", ignoreCase)) -> LogLevel.DEBUG

            else -> LogLevel.INFO
        }
        val cleanMessage = message
            .replace("[ERROR]", "")
            .replace("[WARN]", "")
            .replace("[DEBUG]", "")
            .replace("[INFO]", "")
            .trim()
        return level to cleanMessage
    }

    fun parseBatch(status: String): List<Pair<LogLevel, String>> {
        if (status.isEmpty()) return emptyList()
        if (!status.contains('\n')) {
            return listOf(parse(status, ignoreCase = false, matchColonPrefix = false))
        }
        val lines = status.split('\n')
        val result = ArrayList<Pair<LogLevel, String>>(lines.size)
        for (line in lines) {
            if (line.isEmpty()) continue
            result.add(parse(line, ignoreCase = false, matchColonPrefix = false))
        }
        return result
    }

    fun logStatus(
        status: String?,
        isDestroyed: Boolean = false,
        logError: ((String) -> Unit)? = null,
        logWarn: ((String) -> Unit)? = null,
        logDebug: ((String) -> Unit)? = null,
        logInfo: ((String) -> Unit)? = null
    ) {
        if (isDestroyed || status.isNullOrEmpty()) return
        val hasCustomSinks = logError != null || logWarn != null || logDebug != null || logInfo != null
        if (!hasCustomSinks) {
            AppLogger.logEngineBatch(status)
            return
        }
        for ((level, cleanMsg) in parseBatch(status)) {
            when (level) {
                LogLevel.ERROR -> (logError ?: { AppLogger.e(it) })(cleanMsg)
                LogLevel.WARN -> (logWarn ?: { AppLogger.w(it) })(cleanMsg)
                LogLevel.DEBUG -> (logDebug ?: { AppLogger.d(it) })(cleanMsg)
                LogLevel.INFO -> (logInfo ?: { AppLogger.i(it) })(cleanMsg)
            }
        }
    }
}
