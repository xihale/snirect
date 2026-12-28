package com.xihale.snirect.service

import android.content.Intent
import android.os.SystemClock
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicReference

/**
 * Process-local, one-shot handoff token authenticating internal requests to
 * launch [com.xihale.snirect.MainActivity] for interactive VPN consent.
 *
 * Because `MainActivity` is exported as the launcher activity, external apps
 * can send arbitrary explicit intents to it. Requiring a short-lived,
 * single-use random token generated in-process prevents external callers from
 * spoofing the tile/reconnect start handoff.
 */
internal object VpnStartHandoff {
    private const val EXTRA_START_HANDOFF_TOKEN = "com.xihale.snirect.START_HANDOFF_TOKEN"
    private const val TOKEN_BYTES = 16
    internal const val HANDOFF_TTL_MS = 10_000L

    private data class PendingHandoff(val token: String, val expiresAtElapsedMs: Long)

    private val secureRandom = SecureRandom()
    private val pending = AtomicReference<PendingHandoff?>(null)

    internal var elapsedRealtimeProvider: () -> Long = ::defaultElapsedRealtime

    private fun defaultElapsedRealtime(): Long = try {
        SystemClock.elapsedRealtime()
    } catch (_: RuntimeException) {
        System.nanoTime() / 1_000_000L
    }

    /**
     * Generates a fresh one-shot token, stores it in-process with a short TTL,
     * attaches it to [intent], and returns [intent].
     */
    fun arm(intent: Intent): Intent {
        val bytes = ByteArray(TOKEN_BYTES)
        secureRandom.nextBytes(bytes)
        val token = buildString(TOKEN_BYTES * 2) {
            for (b in bytes) {
                val unsigned = b.toInt() and 0xFF
                append(HEX_CHARS[unsigned ushr 4])
                append(HEX_CHARS[unsigned and 0x0F])
            }
        }
        val expiresAt = elapsedRealtimeProvider() + HANDOFF_TTL_MS
        pending.set(PendingHandoff(token = token, expiresAtElapsedMs = expiresAt))
        intent.putExtra(EXTRA_START_HANDOFF_TOKEN, token)
        return intent
    }

    /**
     * Validates and atomically consumes a pending handoff token carried by
     * [intent]. Always strips the extra from [intent] so configuration changes
     * or redeliveries cannot replay it.
     */
    fun consume(intent: Intent?): Boolean {
        val presented = intent?.getStringExtra(EXTRA_START_HANDOFF_TOKEN)
        intent?.removeExtra(EXTRA_START_HANDOFF_TOKEN)
        if (presented.isNullOrEmpty()) {
            clearIfExpired()
            return false
        }
        val current = pending.get() ?: return false
        if (elapsedRealtimeProvider() > current.expiresAtElapsedMs) {
            pending.compareAndSet(current, null)
            return false
        }
        val matches = MessageDigest.isEqual(
            current.token.toByteArray(Charsets.UTF_8),
            presented.toByteArray(Charsets.UTF_8)
        )
        if (!matches) return false
        return pending.compareAndSet(current, null)
    }

    fun clear() {
        pending.set(null)
    }

    private fun clearIfExpired() {
        val current = pending.get() ?: return
        if (elapsedRealtimeProvider() > current.expiresAtElapsedMs) {
            pending.compareAndSet(current, null)
        }
    }

    internal fun resetForTest() {
        pending.set(null)
        elapsedRealtimeProvider = ::defaultElapsedRealtime
    }

    private const val HEX_CHARS = "0123456789abcdef"
}
