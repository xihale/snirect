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
import com.xihale.snirect.data.model.LogLevel
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectEngineCallbacks
import com.xihale.snirect.ktlib.SnirectEngineConfig
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.SettingsValidator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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

    @Volatile
    private var isRunning = false

    @Volatile
    private var isDestroyed = false
    private var teardownJob: Job? = null
    private var startJob: Job? = null
    private val lifecycleLock = Any()
    private var deferredStart = false

    @Volatile
    private var lastStartId = 0

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: ConfigRepository
    private lateinit var snirectClient: SnirectClient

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
                if (!isDestroyed && isRunning) {
                    serviceScope.launch {
                        runCatching {
                            snirectClient.onNetworkChange()
                        }.onFailure { e ->
                            AppLogger.w("Proxy: onNetworkChange failed: ${e.message}")
                        }
                    }
                }
            },
            logWarning = { msg -> AppLogger.w(msg) }
        )
    }

    internal val deviceIdleMonitor by lazy {
        DeviceIdleMonitor(
            registerReceiver = { receiver ->
                ContextCompat.registerReceiver(
                    this,
                    receiver,
                    IntentFilter(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED),
                    ContextCompat.RECEIVER_NOT_EXPORTED
                )
            },
            unregisterReceiver = { receiver ->
                unregisterReceiver(receiver)
            },
            isDeviceIdleMode = {
                powerManager?.isDeviceIdleMode == true
            },
            onSleep = {
                if (!isDestroyed && isRunning) {
                    serviceScope.launch {
                        runCatching {
                            snirectClient.onSleep()
                        }.onFailure { e ->
                            AppLogger.w("Proxy: onSleep failed: ${e.message}")
                        }
                    }
                }
            },
            onWake = {
                if (!isDestroyed && isRunning) {
                    serviceScope.launch {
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
        observeEngineState()
    }

    override fun onDestroy() {
        isDestroyed = true
        defaultNetworkMonitor.unregister()
        deviceIdleMonitor.unregister()
        val engineAlive = snirectClient.engineState.value.let {
            it is EngineState.Starting || it is EngineState.Running
        }
        if (teardownJob?.isActive != true && startJob?.isActive != true && engineAlive) {
            serviceScope.launch {
                withContext(NonCancellable + Dispatchers.IO) {
                    try {
                        snirectClient.stopEngine()
                    } catch (e: Exception) {
                        AppLogger.e("Proxy: Stop Core Error", e)
                    }
                }
            }
        }
        serviceScope.cancel()
        AppLogger.flush()
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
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
                AppLogger.i("Proxy Service: Received START action, isRunning=$isRunning")
                promoteToForeground(getString(R.string.proxy_notification_starting))
                if (isRunning) {
                    AppLogger.w("Proxy Service: Already running, ignoring START")
                    return START_STICKY
                }
                if (teardownJob?.isActive != true) {
                    startProxy()
                } else {
                    synchronized(lifecycleLock) { deferredStart = true }
                    AppLogger.i("Proxy Service: Teardown in progress, restart deferred")
                }
            }

            else -> AppLogger.w("Proxy Service: Unknown action: $action")
        }
        return START_STICKY
    }

    private fun observeEngineState() {
        serviceScope.launch {
            var first = true
            snirectClient.engineState.collect { state ->
                if (isDestroyed) return@collect
                if (first) {
                    first = false
                    when (state) {
                        is EngineState.Stopped, EngineState.Idle, is EngineState.Failed -> return@collect
                        else -> Unit
                    }
                }
                when (state) {
                    is EngineState.Failed -> {
                        beginTeardown(callStopEngine = false)
                    }

                    is EngineState.Stopped -> {
                        if (isRunning || startJob?.isActive == true) {
                            beginTeardown(callStopEngine = false)
                        }
                    }

                    else -> Unit
                }
            }
        }
    }

    private fun startProxy() {
        AppLogger.i("Starting Proxy Service...")
        VpnStatusManager.setActiveMode(ConfigRepository.MODE_PROXY)

        startJob?.cancel()
        startJob = serviceScope.launch {
            try {
                val override = setupProxyOverride
                val endpoint = if (override != null) {
                    override()
                } else {
                    setupProxy()
                }
                val outcome = snirectClient.awaitStartup(STARTUP_TIMEOUT_MS)
                if (outcome is EngineState.Running) {
                    AppLogger.i("Proxy Setup Complete: listening on $endpoint")
                    isRunning = true
                    defaultNetworkMonitor.register()
                    deviceIdleMonitor.register()
                    updateNotification(getString(R.string.proxy_notification_listening, endpoint))
                } else {
                    throw IllegalStateException("proxy engine startup did not complete: $outcome")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLogger.e("Proxy Start Failed", e)
                if (snirectClient.engineState.value !is EngineState.Failed) {
                    VpnStatusManager.onFailed(e.message ?: e.javaClass.simpleName)
                }
                beginTeardown(callStopEngine = true)
            }
        }
    }

    internal suspend fun setupProxy(): String {
        VpnStatusManager.clearPendingChanges()
        AppLogger.i("Proxy Setup: Loading configuration...")
        val snapshot = repository.readConfigSnapshot()
        val nameservers = snapshot.nameservers
        val bootstrapDns = snapshot.bootstrapDns
        val checkHostname = snapshot.checkHostname
        val ipv6Mode = snapshot.ipv6Mode
        val logLvl = snapshot.logLevel
        val rawHost = snapshot.proxyHost
        val proxyPort = snapshot.proxyPort
        val ipv6Enabled = ipv6Mode == ConfigRepository.IPV6_MODE_FULL_V6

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

        AppLogger.i(
            "Proxy Setup: Config loaded - Endpoint=$endpoint, IPv6=$ipv6Enabled, LogLevel=$logLvl, Nameservers=$nameservers"
        )

        val config = SnirectEngineConfig.Builder()
            .nameservers(nameservers)
            .bootstrapDns(bootstrapDns)
            .checkHostname(checkHostname)
            .enableIpv6(ipv6Enabled)
            .logLevel(logLvl)
            .proxyAddress(proxyHost)
            .proxyPort(proxyPort)
            .build()

        snirectClient.startProxyEngine(config, this)
        AppLogger.i("Proxy Setup: SnirectClient.startProxyEngine() request submitted")
        return endpoint
    }

    private fun stopProxy() {
        AppLogger.i("Stopping Proxy Service...")
        VpnStatusManager.clearPendingChanges()
        VpnStatusManager.onStopping()
        beginTeardown(callStopEngine = true)
    }

    private fun restartProxy() {
        AppLogger.i("Proxy Service: restarting to apply updated configuration")
        VpnStatusManager.clearPendingChanges()
        synchronized(lifecycleLock) { deferredStart = true }
        beginTeardown(callStopEngine = true, preserveDeferredStart = true)
    }

    private fun beginTeardown(callStopEngine: Boolean, preserveDeferredStart: Boolean = false) {
        synchronized(lifecycleLock) {
            if (teardownJob?.isActive == true) {
                if (!preserveDeferredStart) deferredStart = false
                return
            }
            if (!preserveDeferredStart) {
                deferredStart = false
            }
            teardownJob = serviceScope.launch { runTeardown(callStopEngine) }
        }
    }

    private suspend fun runTeardown(callStopEngine: Boolean) {
        isRunning = false
        defaultNetworkMonitor.unregister()
        deviceIdleMonitor.unregister()
        startJob?.cancel()
        startJob = null
        if (callStopEngine) {
            try {
                snirectClient.stopEngine()
            } catch (e: Exception) {
                AppLogger.e("Proxy: Stop Core Error", e)
            }
        }

        val (restart, stopId) = synchronized(lifecycleLock) {
            val wants = deferredStart && !isDestroyed
            deferredStart = false
            wants to lastStartId
        }
        if (restart) {
            AppLogger.i("Proxy Service: Restarting (START/RESTART arrived during teardown)")
            startProxy()
            return
        }

        VpnStatusManager.onDisconnected()
        AppLogger.flush()

        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(stopId)

        if (synchronized(lifecycleLock) {
                val r = deferredStart && !isDestroyed
                deferredStart = false
                r
            }
        ) {
            AppLogger.i("Proxy Service: START raced teardown tail, restarting")
            promoteToForeground(getString(R.string.proxy_notification_starting))
            startProxy()
        }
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
        if (isDestroyed) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(contentText))
    }

    override fun onStatusChanged(status: String?) {
        if (isDestroyed) return
        status?.let { msg ->
            val level = when {
                msg.contains("[ERROR]") -> LogLevel.ERROR
                msg.contains("[WARN]") -> LogLevel.WARN
                msg.contains("[DEBUG]") -> LogLevel.DEBUG
                else -> LogLevel.INFO
            }
            val cleanMsg = msg
                .replace("[ERROR]", "")
                .replace("[WARN]", "")
                .replace("[DEBUG]", "")
                .replace("[INFO]", "")
                .trim()
            when (level) {
                LogLevel.ERROR -> AppLogger.e(cleanMsg)
                LogLevel.WARN -> AppLogger.w(cleanMsg)
                LogLevel.DEBUG -> AppLogger.d(cleanMsg)
                LogLevel.INFO -> AppLogger.i(cleanMsg)
            }
        }
    }

    override fun protect(fd: Long): Boolean = true
}
