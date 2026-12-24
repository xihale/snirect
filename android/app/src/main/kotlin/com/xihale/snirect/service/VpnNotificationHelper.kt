package com.xihale.snirect.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.xihale.snirect.MainActivity
import com.xihale.snirect.R
import com.xihale.snirect.util.AppLogger

/**
 * Manages the silent VPN foreground notification channel and builds active and
 * paused shade notifications with Pause, Disconnect, and Resume controls.
 */
object VpnNotificationHelper {
    const val CHANNEL_ID = "snirect_vpn_channel"
    const val ACTIVE_NOTIFICATION_ID = 1001
    const val PAUSED_NOTIFICATION_ID = 1002

    private const val REQUEST_OPEN_APP = 100
    private const val REQUEST_PAUSE = 101
    private const val REQUEST_STOP = 102
    private const val REQUEST_RESUME = 103

    fun ensureNotificationChannel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.notification_channel_vpn),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
            enableVibration(false)
            setSound(null, null)
        }
        manager.createNotificationChannel(channel)
    }

    fun buildActiveNotification(context: Context): Notification {
        ensureNotificationChannel(context)

        val pauseIntent = Intent(context, SnirectVpnService::class.java).apply {
            action = SnirectVpnService.ACTION_PAUSE
        }
        val pausePendingIntent = PendingIntent.getService(
            context,
            REQUEST_PAUSE,
            pauseIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(context, SnirectVpnService::class.java).apply {
            action = SnirectVpnService.ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            context,
            REQUEST_STOP,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_qs_snirect)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.notification_vpn_active))
            .setContentIntent(createOpenAppPendingIntent(context))
            .setOngoing(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, context.getString(R.string.action_pause), pausePendingIntent)
            .addAction(0, context.getString(R.string.action_disconnect), stopPendingIntent)
            .build()
    }

    fun buildPausedNotification(context: Context): Notification {
        ensureNotificationChannel(context)

        val resumeIntent = Intent(context, SnirectVpnService::class.java).apply {
            action = SnirectVpnService.ACTION_START
        }
        val resumePendingIntent = PendingIntent.getForegroundService(
            context,
            REQUEST_RESUME,
            resumeIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_qs_snirect)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.notification_vpn_paused))
            .setContentIntent(createOpenAppPendingIntent(context))
            .setOngoing(false)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, context.getString(R.string.action_resume), resumePendingIntent)
            .build()
    }

    fun canPostNotifications(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return false
        }
        return NotificationManagerCompat.from(context).areNotificationsEnabled()
    }

    fun showPausedNotification(context: Context): Boolean {
        if (!canPostNotifications(context)) return false
        return try {
            NotificationManagerCompat.from(context)
                .notify(PAUSED_NOTIFICATION_ID, buildPausedNotification(context))
            true
        } catch (e: SecurityException) {
            AppLogger.w("Unable to post paused VPN notification: ${e.message}")
            false
        }
    }

    fun cancelPausedNotification(context: Context) {
        NotificationManagerCompat.from(context).cancel(PAUSED_NOTIFICATION_ID)
    }

    private fun createOpenAppPendingIntent(context: Context): PendingIntent {
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            context,
            REQUEST_OPEN_APP,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }
}
