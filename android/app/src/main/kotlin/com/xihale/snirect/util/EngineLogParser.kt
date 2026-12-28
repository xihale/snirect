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

    fun logStatus(
        status: String?,
        isDestroyed: Boolean = false,
        logError: (String) -> Unit = { AppLogger.e(it) },
        logWarn: (String) -> Unit = { AppLogger.w(it) },
        logDebug: (String) -> Unit = { AppLogger.d(it) },
        logInfo: (String) -> Unit = { AppLogger.i(it) }
    ) {
        if (isDestroyed || status == null) return
        val (level, cleanMsg) = parse(status, ignoreCase = false, matchColonPrefix = false)
        when (level) {
            LogLevel.ERROR -> logError(cleanMsg)
            LogLevel.WARN -> logWarn(cleanMsg)
            LogLevel.DEBUG -> logDebug(cleanMsg)
            LogLevel.INFO -> logInfo(cleanMsg)
        }
    }
}
