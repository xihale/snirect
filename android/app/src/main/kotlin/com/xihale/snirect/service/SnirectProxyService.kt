package com.xihale.snirect.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.content.ContextCompat
import com.xihale.snirect.MainActivity
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.data.repository.EngineConfigBuilder
import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectEngineCallbacks
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.EngineLogParser
import com.xihale.snirect.util.SettingsValidator
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Standalone foreground HTTP/HTTPS proxy service for running Snirect alongside
 * another Android VPN (WireGuard, Tailscale, AdGuard, etc.) without occupying
 * the system's single [android.net.VpnService] slot.
 */
class SnirectProxyService :
    Service(),
    SnirectEngineCallbacks {

    companion object {
        const val ACTION_START = "com.xihale.snirect.PROXY_START"
        const val ACTION_STOP = "com.xihale.snirect.PROXY_STOP"
        const val ACTION_RESTART = "com.xihale.snirect.PROXY_RESTART"

        internal var clientProvider: (Context) -> SnirectClient = { SnirectClient.from(it) }
        internal var repositoryProvider: (Context) -> ConfigRepository = { ConfigRepository(it) }
        internal var setupProxyOverride: (suspend () -> String)? = null

        private const val CHANNEL_ID = "snirect_proxy_channel"
        private const val NOTIFICATION_ID = 2001
        private const val PENDING_INTENT_OPEN_APP = 100
        private const val PENDING_INTENT_STOP = 101
        private const val STARTUP_TIMEOUT_MS = 15_000L
    }

    private lateinit var repository: ConfigRepository
    private lateinit var snirectClient: SnirectClient

    private val lifecycle: EngineServiceLifecycleCoordinator = EngineServiceLifecycleCoordinator(
        serviceName = "Proxy Service",
        engineState = { snirectClient.engineState },
        stopEngine = { snirectClient.stopEngine() },
        onBeforeStart = {
            AppLogger.i("Starting Proxy Service...")
            VpnStatusManager.setActiveMode(ConfigRepository.MODE_PROXY)
        },
        onStart = { markRunning -> startProxyEngine(markRunning) },
        onStartFailed = { e ->
            AppLogger.e("Proxy Start Failed", e)
            if (snirectClient.engineState.value !is EngineState.Failed) {
                VpnStatusManager.onFailed(e.message ?: e.javaClass.simpleName)
            }
        },
        onBeforeStopEngine = {
            defaultNetworkMonitor.unregister()
            deviceIdleMonitor.unregister()
        },
        onGoingIdle = {
            VpnStatusManager.onDisconnected()
            AppLogger.flush()
            stopForeground(STOP_FOREGROUND_REMOVE)
        },
        stopSelfWithId = { stopId -> stopSelf(stopId) },
        onPostStopSelfRestart = {
            promoteToForeground(getString(R.string.proxy_notification_starting))
        },
        onAfterDestroy = { AppLogger.flush() },
        stopErrorMessage = "Proxy: Stop Core Error"
    )

    private val connectivityManager: ConnectivityManager? by lazy {
        applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    }

    private val powerManager: PowerManager? by lazy {
        applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
    }

    internal val defaultNetworkMonitor by lazy {
        DefaultNetworkMonitor(
            registerCallback = { cb ->
                val cm = connectivityManager
                    ?: throw IllegalStateException("ConnectivityManager unavailable")
                cm.registerDefaultNetworkCallback(cb)
            },
            unregisterCallback = { cb ->
                connectivityManager?.unregisterNetworkCallback(cb)
            },
            updateUnderlyingNetworks = {},
            notifyNetworkChange = {
                if (!lifecycle.isDestroyed && lifecycle.isRunning) {
                    lifecycle.serviceScope.launch {
                        runCatching {
                            snirectClient.onNetworkChange()
                        }.onFailure { e ->
                            AppLogger.w("Proxy: onNetworkChange failed: ${e.message}")
                        }
                    }
                }
            },
            logWarning = { msg -> AppLogger.w(msg) },
            scheduleDebounce = { delayMs, block ->
                val job = lifecycle.serviceScope.launch {
                    delay(delayMs)
                    block()
                }
                val cancel: () -> Unit = { job.cancel() }
                cancel
            }
        )
    }

    internal val deviceIdleMonitor by lazy {
        DeviceIdleMonitor(
            registerReceiver = { receiver ->
                val filter = IntentFilter(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED).apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        addAction(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED)
                    }
                }
                ContextCompat.registerReceiver(
                    this,
                    receiver,
                    filter,
                    ContextCompat.RECEIVER_NOT_EXPORTED
                )
            },
            unregisterReceiver = { receiver ->
                unregisterReceiver(receiver)
            },
            isDeviceIdleMode = {
                powerManager?.isDeviceIdleMode == true
            },
            isDeviceLightIdleMode = {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    powerManager?.isDeviceLightIdleMode == true
            },
            onLightSleep = {
                if (!lifecycle.isDestroyed && lifecycle.isRunning) {
                    lifecycle.serviceScope.launch {
                        runCatching {
                            snirectClient.onLightSleep()
                        }.onFailure { e ->
                            AppLogger.w("Proxy: onLightSleep failed: ${e.message}")
                        }
                    }
                }
            },
            onSleep = {
                defaultNetworkMonitor.recordSleep()
                if (!lifecycle.isDestroyed && lifecycle.isRunning) {
                    lifecycle.serviceScope.launch {
                        runCatching {
                            snirectClient.onSleep()
                        }.onFailure { e ->
                            AppLogger.w("Proxy: onSleep failed: ${e.message}")
                        }
                    }
                }
            },
            onWake = {
                defaultNetworkMonitor.recordWake()
                if (!lifecycle.isDestroyed && lifecycle.isRunning) {
                    lifecycle.serviceScope.launch {
                        runCatching {
                            snirectClient.onWake()
                        }.onFailure { e ->
                            AppLogger.w("Proxy: onWake failed: ${e.message}")
                        }
                    }
                }
            },
            logWarning = { msg -> AppLogger.w(msg) }
        )
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        snirectClient = clientProvider(this)
        repository = repositoryProvider(this)
        VpnStatusManager.attach(snirectClient)
        AppLogger.init(this)
        ensureNotificationChannel()
        lifecycle.observeEngineState()
    }

    override fun onDestroy() {
        lifecycle.onDestroy {
            defaultNetworkMonitor.unregister()
            deviceIdleMonitor.unregister()
        }
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lifecycle.recordStartId(startId)
        val action = intent?.action ?: ACTION_START
        AppLogger.i("Proxy Service: onStartCommand action=$action")

        when (action) {
            ACTION_STOP -> {
                AppLogger.i("Proxy Service: Received STOP action")
                stopProxy()
            }

            ACTION_RESTART -> {
                AppLogger.i("Proxy Service: Received RESTART action")
                promoteToForeground(getString(R.string.proxy_notification_starting))
                VpnStatusManager.clearPendingChanges()
                restartProxy()
            }

            ACTION_START -> {
                AppLogger.i("Proxy Service: Received START action, isRunning=${lifecycle.isRunning}")
                promoteToForeground(getString(R.string.proxy_notification_starting))
                if (lifecycle.requestStart() == EngineServiceLifecycleCoordinator.StartRequestResult.ALREADY_RUNNING) {
                    AppLogger.w("Proxy Service: Already running, ignoring START")
                    return START_STICKY
                }
            }

            else -> AppLogger.w("Proxy Service: Unknown action: $action")
        }
        return START_STICKY
    }

    private suspend fun startProxyEngine(markRunning: () -> Unit) {
        val override = setupProxyOverride
        val endpoint = if (override != null) {
            override()
        } else {
            setupProxy()
        }
        val outcome = snirectClient.awaitStartup(STARTUP_TIMEOUT_MS)
        if (outcome is EngineState.Running) {
            AppLogger.i("Proxy Setup Complete: listening on $endpoint")
            markRunning()
            defaultNetworkMonitor.register()
            deviceIdleMonitor.register()
            updateNotification(getString(R.string.proxy_notification_listening, endpoint))
        } else {
            throw IllegalStateException("proxy engine startup did not complete: $outcome")
        }
    }

    internal suspend fun setupProxy(): String {
        VpnStatusManager.clearPendingChanges()
        AppLogger.i("Proxy Setup: Loading configuration...")
        val snapshot = repository.readConfigSnapshot()
        val rawHost = snapshot.proxyHost
        val proxyPort = snapshot.proxyPort

        val hostResult = SettingsValidator.validateProxyHost(rawHost)
        if (hostResult !is SettingsValidator.ProxyHostValidationResult.Valid) {
            throw IllegalArgumentException("Invalid proxy address: $rawHost")
        }
        if (proxyPort !in SettingsValidator.MIN_PROXY_PORT..SettingsValidator.MAX_PROXY_PORT) {
            throw IllegalArgumentException("Invalid proxy port: $proxyPort (must be 1-65535)")
        }

        val proxyHost = hostResult.normalized
        val endpoint = SettingsValidator.formatProxyEndpoint(proxyHost, proxyPort)
        updateNotification(getString(R.string.proxy_notification_starting))

        val config = EngineConfigBuilder.fromSnapshot(
            snapshot = snapshot,
            proxyAddress = proxyHost,
            proxyPort = proxyPort
        )

        AppLogger.i(
            "Proxy Setup: Config loaded - Endpoint=$endpoint, IPv6=${config.enableIpv6}, LogLevel=${config.logLevel}, Nameservers=${config.nameservers}"
        )

        snirectClient.startProxyEngine(config, this)
        AppLogger.i("Proxy Setup: SnirectClient.startProxyEngine() request submitted")
        return endpoint
    }

    private fun stopProxy() {
        AppLogger.i("Stopping Proxy Service...")
        VpnStatusManager.clearPendingChanges()
        VpnStatusManager.onStopping()
        lifecycle.beginTeardown(callStopEngine = true)
    }

    private fun restartProxy() {
        AppLogger.i("Proxy Service: restarting to apply updated configuration")
        VpnStatusManager.clearPendingChanges()
        lifecycle.requestRestart()
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.proxy_notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.proxy_notification_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(contentText: String): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            PENDING_INTENT_OPEN_APP,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, SnirectProxyService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            PENDING_INTENT_STOP,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopAction = Notification.Action.Builder(
            null,
            getString(R.string.action_stop),
            stopPending
        ).build()

        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_qs_snirect)
            .setContentTitle(getString(R.string.proxy_notification_title))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(stopAction)
            .build()
    }

    private fun promoteToForeground(contentText: String) {
        val notification = buildNotification(contentText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(contentText: String) {
        if (lifecycle.isDestroyed) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(contentText))
    }

    override fun onStatusChanged(status: String?) {
        EngineLogParser.logStatus(status, isDestroyed = lifecycle.isDestroyed)
    }

    override fun protect(fd: Long): Boolean = true
}
