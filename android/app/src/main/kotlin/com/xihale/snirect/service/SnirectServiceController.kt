package com.xihale.snirect.service

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.xihale.snirect.data.repository.ConfigRepository

/**
 * Mode-aware routing helper for starting, stopping, and restarting either
 * [SnirectVpnService] or [SnirectProxyService] without leaking service
 * branching across activities, tiles, receivers, and banners.
 */
object SnirectServiceController {

    fun isProxyMode(mode: String?): Boolean = mode == ConfigRepository.MODE_PROXY

    fun startIntent(context: Context, mode: String): Intent =
        if (isProxyMode(mode)) {
            Intent(context, SnirectProxyService::class.java).apply {
                action = SnirectProxyService.ACTION_START
            }
        } else {
            Intent(context, SnirectVpnService::class.java).apply {
                action = SnirectVpnService.ACTION_START
            }
        }

    fun stopIntent(context: Context, mode: String): Intent =
        if (isProxyMode(mode)) {
            Intent(context, SnirectProxyService::class.java).apply {
                action = SnirectProxyService.ACTION_STOP
            }
        } else {
            Intent(context, SnirectVpnService::class.java).apply {
                action = SnirectVpnService.ACTION_STOP
            }
        }

    fun restartIntent(context: Context, mode: String): Intent =
        if (isProxyMode(mode)) {
            Intent(context, SnirectProxyService::class.java).apply {
                action = SnirectProxyService.ACTION_RESTART
            }
        } else {
            Intent(context, SnirectVpnService::class.java).apply {
                action = SnirectVpnService.ACTION_RESTART
            }
        }

    fun startServiceForMode(context: Context, mode: String) {
        val intent = startIntent(context, mode)
        if (isProxyMode(mode)) {
            ContextCompat.startForegroundService(context, intent)
        } else {
            context.startService(intent)
        }
    }

    fun restartServiceForMode(context: Context, mode: String) {
        val intent = restartIntent(context, mode)
        if (isProxyMode(mode)) {
            ContextCompat.startForegroundService(context, intent)
        } else {
            context.startService(intent)
        }
    }

    fun stopServiceForMode(context: Context, mode: String) {
        context.startService(stopIntent(context, mode))
    }

    /**
     * Stops whichever service is currently active (falling back to [fallbackMode]
     * if [VpnStatusManager.activeMode] is unset).
     */
    fun resolveStopMode(fallbackMode: String): String =
        VpnStatusManager.activeMode.value ?: fallbackMode

    fun stopActiveService(context: Context, fallbackMode: String = ConfigRepository.MODE_VPN) {
        stopServiceForMode(context, resolveStopMode(fallbackMode))
    }
}
