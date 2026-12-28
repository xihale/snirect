package com.xihale.snirect.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.OsConstants
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.xihale.snirect.BuildConfig
import com.xihale.snirect.data.model.LogLevel
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectEngineCallbacks
import com.xihale.snirect.ktlib.SnirectEngineConfig
import com.xihale.snirect.util.AppLogger
import java.lang.reflect.Method
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class SnirectVpnService :
    VpnService(),
    SnirectEngineCallbacks {

    companion object {
        const val ACTION_START = "com.xihale.snirect.START"
        const val ACTION_STOP = "com.xihale.snirect.STOP"
        const val ACTION_PAUSE = "com.xihale.snirect.PAUSE"
        const val ACTION_RESTART = "com.xihale.snirect.RESTART"
        private const val ACTION_DEBUG_AUTO_EXCLUDE = "com.xihale.snirect.debug.AUTO_EXCLUDE"

        internal var clientProvider: (Context) -> SnirectClient = { SnirectClient.from(it) }
        internal var repositoryProvider: (Context) -> ConfigRepository = { ConfigRepository(it) }
        internal var setupVpnOverride: (suspend () -> Unit)? = null

        /** Startup watchdog: engine must be Running within this window. */
        private const val STARTUP_TIMEOUT_MS = 15_000L

        /**
         * Auto-exclusion policy: a package that aborts the MITM handshake
         * this many times within the window is treated as certificate-pinned
         * and removed from the VPN's capture set (with an immediate restart).
         */
        private const val CERT_REJECT_THRESHOLD = 3
        private const val CERT_REJECT_WINDOW_MS = 120_000L

        /**
         * Parses an `ip:port` or bracketed IPv6 `[ip]:port` source tuple from
         * `X-Snirect-Src`. Returns null for malformed inputs or out-of-range ports.
         */
        internal fun parseHostPort(src: String): Pair<String, Int>? {
            val trimmed = src.trim()
            if (trimmed.isEmpty()) return null
            val host: String
            val portStr: String
            if (trimmed.startsWith('[')) {
                val closeBracket = trimmed.indexOf(']')
                if (closeBracket <= 1 || closeBracket + 2 > trimmed.length || trimmed[closeBracket + 1] != ':') {
                    return null
                }
                host = trimmed.substring(1, closeBracket)
                portStr = trimmed.substring(closeBracket + 2)
            } else {
                val colon = trimmed.indexOf(':')
                // Reject missing port or unbracketed IPv6 addresses (multiple colons).
                if (colon <= 0 || colon != trimmed.lastIndexOf(':')) {
                    return null
                }
                host = trimmed.substring(0, colon)
                portStr = trimmed.substring(colon + 1)
            }
            val port = portStr.toIntOrNull() ?: return null
            if (port !in 1..65535) return null
            return host to port
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var isRunning = false
    private var isDestroyed = false
    private var teardownJob: Job? = null
    private var startJob: Job? = null

    // Per-package timestamps of client certificate rejections (sliding window).
    private val certRejectStrikes = ConcurrentHashMap<String, MutableList<Long>>()

    // A START that arrived while a teardown was still unwinding. Set under
    // lifecycleLock; cleared by any new teardown (STOP or engine death), so
    // the user's last intent wins. The teardown coroutine honors it at its
    // tail — after every slow step — instead of stopSelf-ing.
    private val lifecycleLock = Any()
    private var deferredStart = false
    private var showPausedNotificationAfterTeardown = false

    @Volatile private var isForeground = false

    // Latest delivered startId. stopSelf(id) only stops the service when id
    // is still the most recent delivery, so a START that arrives anywhere
    // during the teardown automatically neutralizes our stopSelf — the
    // service (and its coroutine scope) survives for the restart.
    @Volatile private var lastStartId = 0
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: ConfigRepository
    private lateinit var snirectClient: SnirectClient

    private val defaultNetworkMonitor by lazy {
        DefaultNetworkMonitor(
            registerCallback = { cb ->
                val cm = connectivityManager
                    ?: throw IllegalStateException("ConnectivityManager unavailable")
                cm.registerDefaultNetworkCallback(cb)
            },
            unregisterCallback = { cb ->
                connectivityManager?.unregisterNetworkCallback(cb)
            },
            updateUnderlyingNetworks = { networks ->
                setUnderlyingNetworks(networks)
            },
            notifyNetworkChange = {
                if (!isDestroyed && isRunning) {
                    serviceScope.launch {
                        runCatching {
                            snirectClient.onNetworkChange()
                        }.onFailure { e ->
                            AppLogger.w("VPN: onNetworkChange failed: ${e.message}")
                        }
                    }
                }
            },
            logWarning = { msg -> AppLogger.w(msg) },
            scheduleDebounce = { delayMs, block ->
                val job = serviceScope.launch {
                    delay(delayMs)
                    block()
                }
                val cancel: () -> Unit = { job.cancel() }
                cancel
            }
        )
    }

    private val deviceIdleMonitor by lazy {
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
                            AppLogger.w("VPN: onSleep failed: ${e.message}")
                        }
                    }
                }
            },
            onWake = {
                defaultNetworkMonitor.cancelPendingNetworkChange()
                if (!isDestroyed && isRunning) {
                    serviceScope.launch {
                        runCatching {
                            snirectClient.onWake()
                        }.onFailure { e ->
                            AppLogger.w("VPN: onWake failed: ${e.message}")
                        }
                    }
                }
            },
            logWarning = { msg -> AppLogger.w(msg) }
        )
    }

    override fun onCreate() {
        super.onCreate()
        snirectClient = clientProvider(this)
        repository = repositoryProvider(this)
        VpnStatusManager.attach(snirectClient)
        AppLogger.init(this)
        observeEngineState()
        registerDebugHook()
    }

    /**
     * Debug-builds-only test lever: `adb shell am broadcast -a
     * com.xihale.snirect.debug.AUTO_EXCLUDE -e pkg <package>` drives the same
     * autoExcludePackage path a real cert-reject strike would take (persist,
     * restart, re-filter). Lets the exclusion pipeline be exercised on a ROM
     * whose unrooted attribution is blocked (e.g. EMUI 10) without shipping
     * any test scaffolding in release builds.
     */
    private var debugReceiver: BroadcastReceiver? = null

    private fun registerDebugHook() {
        if (!BuildConfig.DEBUG) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action != ACTION_DEBUG_AUTO_EXCLUDE) return
                val pkg = intent.getStringExtra("pkg") ?: return
                if (pkg == "clear") {
                    AppLogger.w("DEBUG hook: clearing auto-excluded set")
                    serviceScope.launch { repository.setAutoExcludedPackages(emptySet()) }
                    return
                }
                AppLogger.w("DEBUG hook: auto-excluding $pkg")
                serviceScope.launch { autoExcludePackage(pkg) }
            }
        }
        ContextCompat.registerReceiver(
            this,
            receiver,
            IntentFilter(ACTION_DEBUG_AUTO_EXCLUDE),
            ContextCompat.RECEIVER_EXPORTED
        )
        debugReceiver = receiver
    }

    override fun onDestroy() {
        isDestroyed = true
        demoteFromForeground()
        debugReceiver?.let {
            try {
                unregisterReceiver(it)
            } catch (_: IllegalArgumentException) {
                // Already unregistered.
            }
        }
        debugReceiver = null
        defaultNetworkMonitor.unregister()
        deviceIdleMonitor.unregister()
        // Close the TUN promptly. The engine stop is best-effort off the main
        // thread: NonCancellable keeps the blocking call running to completion
        // on its IO thread even after serviceScope is cancelled below.
        closeTun()
        val engineAlive = snirectClient.engineState.value.let {
            it is EngineState.Starting || it is EngineState.Running
        }
        // Never call the process-global stopEngine from onDestroy if a
        // teardown already owns it — a late stopEngine here can kill a
        // START that just reused this process.
        if (teardownJob?.isActive != true && startJob?.isActive != true && engineAlive) {
            serviceScope.launch {
                withContext(NonCancellable + Dispatchers.IO) {
                    try {
                        snirectClient.stopEngine()
                    } catch (e: Exception) {
                        AppLogger.e("Stop Core Error", e)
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
        AppLogger.i("VPN Service: onStartCommand called, action=$action")
        // A START_STICKY restart after a system kill delivers a null intent —
        // recover by re-establishing the VPN instead of idling as "unknown".
        when (action) {
            ACTION_STOP -> {
                AppLogger.i("VPN Service: Received STOP action")
                ensureForegroundBeforeTeardown()
                synchronized(lifecycleLock) { showPausedNotificationAfterTeardown = false }
                VpnNotificationHelper.cancelPausedNotification(this)
                VpnStatusManager.onStopping()
                stopVpn()
            }

            ACTION_PAUSE -> {
                AppLogger.i("VPN Service: Received PAUSE action")
                ensureForegroundBeforeTeardown()
                synchronized(lifecycleLock) { showPausedNotificationAfterTeardown = true }
                VpnStatusManager.onStopping()
                stopVpn()
            }

            ACTION_RESTART -> {
                AppLogger.i("VPN Service: Received RESTART action")
                synchronized(lifecycleLock) { showPausedNotificationAfterTeardown = false }
                promoteToForeground()
                VpnStatusManager.clearPendingChanges()
                restartVpn()
            }

            ACTION_START -> {
                AppLogger.i("VPN Service: Received START action, isRunning=$isRunning")
                synchronized(lifecycleLock) { showPausedNotificationAfterTeardown = false }
                promoteToForeground()
                if (isRunning) {
                    AppLogger.w("VPN Service: Already running, ignoring START")
                    return START_STICKY
                }
                if (teardownJob?.isActive != true) {
                    startVpn()
                } else {
                    // A stop is still unwinding. The teardown honors the flag
                    // at its tail — this closes the window where a START
                    // landing between the teardown's decision point and
                    // stopSelf() was silently dropped.
                    synchronized(lifecycleLock) { deferredStart = true }
                    AppLogger.i("VPN Service: Teardown in progress, restart deferred")
                }
            }

            else -> AppLogger.w("VPN Service: Unknown action: ${intent?.action}")
        }
        return START_STICKY
    }

    private fun promoteToForeground() {
        VpnNotificationHelper.cancelPausedNotification(this)
        val notification = VpnNotificationHelper.buildActiveNotification(this)
        val foregroundServiceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            VpnNotificationHelper.ACTIVE_NOTIFICATION_ID,
            notification,
            foregroundServiceType
        )
        isForeground = true
    }

    private fun ensureForegroundBeforeTeardown() {
        if (!isForeground) {
            promoteToForeground()
        }
    }

    private fun demoteFromForeground() {
        if (!isForeground) return
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        isForeground = false
    }

    /**
     * Reacts to runtime engine death via ktlib's engine state flow (the
     * single source of truth, mirrored to the UI by VpnStatusManager).
     */
    private fun observeEngineState() {
        serviceScope.launch {
            // StateFlow replays the current value to a new collector. A leftover
            // Stopped/Failed from a previous service instance must not tear
            // this one down — that raced a fresh START and closed its TUN.
            var first = true
            snirectClient.engineState.collect { state ->
                if (isDestroyed) return@collect
                if (first) {
                    first = false
                    when (state) {
                        is EngineState.Stopped, EngineState.Idle -> return@collect
                        is EngineState.Failed -> return@collect
                        else -> Unit
                    }
                }
                when (state) {
                    is EngineState.Failed -> {
                        // Startup failure or runtime death; VpnStatusManager
                        // already holds the terminal FAILED:<reason>.
                        // The engine is already dead — tear down the TUN and
                        // the service, but do NOT call stopEngine again.
                        beginTeardown(callStopEngine = false)
                    }

                    is EngineState.Stopped -> {
                        // Only tear down a session this instance actually
                        // started. A late Stopped from the previous generation
                        // (or the StateFlow replay) must not close a new TUN.
                        if (isRunning || startJob?.isActive == true) {
                            beginTeardown(callStopEngine = false)
                        }
                    }

                    else -> Unit
                }
            }
        }
    }

    private fun startVpn() {
        AppLogger.i("Starting VPN Service...")
        VpnStatusManager.setActiveMode(ConfigRepository.MODE_VPN)

        startJob?.cancel()
        startJob = serviceScope.launch {
            try {
                val override = setupVpnOverride
                if (override != null) {
                    override()
                } else {
                    setupVpn()
                }
                // startEngine is non-blocking: wait for the actual outcome
                // (with a startup watchdog) instead of trusting the return.
                val outcome = snirectClient.awaitStartup(STARTUP_TIMEOUT_MS)
                if (outcome is EngineState.Running) {
                    AppLogger.i("VPN Setup Complete: engine running")
                    isRunning = true
                    if (!defaultNetworkMonitor.register()) {
                        AppLogger.e(
                            "VPN: Default network monitoring unavailable; network handovers will not trigger socket resets"
                        )
                    }
                    deviceIdleMonitor.register()
                } else {
                    throw IllegalStateException("engine startup did not complete: $outcome")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppLogger.e("VPN Start Failed", e)
                // Engine-reported failures are already reflected by the state
                // collector; only local failures (TUN, JNI throw) set it here.
                if (snirectClient.engineState.value !is EngineState.Failed) {
                    VpnStatusManager.onFailed(e.message ?: e.javaClass.simpleName)
                }
                beginTeardown(callStopEngine = true)
            }
        }
    }

    /** User- or system-initiated stop; the heavy parts run on serviceScope (IO). */
    private fun stopVpn() {
        AppLogger.i("Stopping VPN Service...")
        VpnStatusManager.clearPendingChanges()
        beginTeardown(callStopEngine = true)
    }

    /**
     * Idempotent teardown: only one teardown job runs at a time. Never call
     * stopEngine for an engine that already died (the observeEngineState
     * collector passes [callStopEngine] = false for that case). Any new
     * teardown clears a deferred START, so the last intent always wins; a
     * deferred START that survives is honored at the tail of this coroutine.
     */
    private fun beginTeardown(callStopEngine: Boolean) {
        synchronized(lifecycleLock) {
            // A Stopped/Failed event arriving while a teardown is already
            // running must NOT wipe a START the user issued in the meantime.
            if (teardownJob?.isActive == true) return
            deferredStart = false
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
                AppLogger.e("Stop Core Error", e)
            }
        }
        closeTun()

        // Decide LAST, after every slow step, so a START that landed anywhere
        // during the unwind is seen. Capturing lastStartId inside the same
        // lock pairs with onStartCommand: any START delivered from here on
        // has a newer id, which neutralizes stopSelf(id) below — the service
        // and its scope survive, so the post-stopSelf restart is safe (no
        // JobCancellationException).
        val (restart, shouldShowPaused, stopId) = synchronized(lifecycleLock) {
            val wants = deferredStart && !isDestroyed
            val showPaused = !wants && showPausedNotificationAfterTeardown && !isDestroyed
            deferredStart = false
            showPausedNotificationAfterTeardown = false
            Triple(wants, showPaused, lastStartId)
        }
        if (restart) {
            AppLogger.i("VPN Service: Restarting (START arrived during teardown)")
            startVpn()
            return
        }

        // Only publish Disconnected when we are actually going idle. A
        // deferred START already set Starting; overwriting it here made
        // the UI look disconnected while the engine was coming back up.
        VpnStatusManager.onDisconnected()
        AppLogger.flush()

        demoteFromForeground()
        if (shouldShowPaused) {
            VpnNotificationHelper.showPausedNotification(this)
        } else {
            VpnNotificationHelper.cancelPausedNotification(this)
        }

        stopSelf(stopId)

        // If a START interleaved between the decision above and stopSelf(),
        // its newer startId voided the stop, so this scope is alive: a direct
        // startVpn is safe here.
        if (synchronized(lifecycleLock) {
                val r = deferredStart && !isDestroyed
                deferredStart = false
                r
            }
        ) {
            AppLogger.i("VPN Service: START raced teardown tail, restarting")
            promoteToForeground()
            startVpn()
        }
    }

    private fun closeTun() {
        try {
            vpnInterface?.close()
        } catch (e: Exception) {
            AppLogger.w("TUN close failed: ${e.message}")
        }
        vpnInterface = null
    }

    internal suspend fun setupVpn() {
        if (vpnInterface != null) return

        VpnStatusManager.clearPendingChanges()
        AppLogger.i("VPN Setup: Loading configuration...")
        val snapshot = repository.readConfigSnapshot()
        val nameservers = snapshot.nameservers
        val bootstrapDns = snapshot.bootstrapDns
        val checkHostname = snapshot.checkHostname
        val mtuValue = snapshot.mtu
        val ipv6Mode = snapshot.ipv6Mode
        val logLvl = snapshot.logLevel
        val filterMode = snapshot.filterMode
        val whitelistPackages = snapshot.whitelistPackages
        val autoExcluded = snapshot.autoExcludedPackages
        val bypassLan = snapshot.bypassLan
        val customRulesJson = snapshot.customRulesJson
        val excludeDomains = snapshot.excludeDomains
        val ruleUpdateUrls = snapshot.ruleUpdateUrls
        val blockIpv6 = ipv6Mode == ConfigRepository.IPV6_MODE_ONLY_V4
        val ipv6Enabled = ipv6Mode == ConfigRepository.IPV6_MODE_FULL_V6

        AppLogger.i(
            "VPN Setup: Config loaded - MTU=$mtuValue, IPv6Mode=$ipv6Mode, LogLevel=$logLvl, FilterMode=$filterMode, BypassLAN=$bypassLan, Bootstrap=$bootstrapDns, Nameservers=$nameservers"
        )

        val builder = Builder()
            .setSession("Snirect")
            .setMtu(mtuValue)
            .addAddress("10.0.0.1", 24)
            .addDnsServer("10.0.0.2")

        addIpv4Routes(builder, bypassLan)

        // Handle IPv6
        if (!blockIpv6) {
            addIpv6Routes(builder, bypassLan)
        } else {
            AppLogger.i("VPN Setup: IPv6 Blocked")
        }

        applyAppFiltering(builder, filterMode, whitelistPackages, autoExcluded)

        AppLogger.i("VPN Setup: Establishing TUN interface...")
        vpnInterface = builder.establish()
            ?: throw IllegalStateException("Failed to establish TUN interface")
        AppLogger.d("VPN Setup: TUN interface established")

        val fd = vpnInterface!!.fd
        val config = SnirectEngineConfig.Builder()
            .nameservers(nameservers)
            .bootstrapDns(bootstrapDns)
            .checkHostname(checkHostname)
            .mtu(mtuValue)
            .enableIpv6(ipv6Enabled)
            .logLevel(logLvl)
            .customRulesJson(customRulesJson)
            .excludeDomains(excludeDomains)
            .ruleUpdateUrls(ruleUpdateUrls)
            .build()
        AppLogger.i("VPN Setup: Starting core engine...")

        // Non-blocking suspend call; the outcome arrives via engineState and
        // is awaited in startVpn() with a watchdog.
        snirectClient.startEngine(fd.toLong(), config, this)
        AppLogger.i("VPN Setup: SnirectClient.startEngine() request submitted")
    }

    /**
     * Android's VpnService.Builder forbids mixing addAllowedApplication with
     * addDisallowedApplication (it throws IllegalArgumentException), so the two
     * modes must stay mutually exclusive. Auto-excluded packages (cert-pinned
     * apps, see onCertRejected) are merged into whichever list expresses
     * "bypass": removed from the whitelist set, or added to the disallow list.
     *
     * - Whitelist mode uses ONLY the allow-list. Everything not listed —
     *   including this app's own package, which is deliberately never added —
     *   already bypasses the VPN, so no addDisallowedApplication call is made.
     * - Blacklist/global mode uses ONLY disallowed entries: the app itself
     *   (loop prevention), the system download provider (kept from the
     *   original VPN setup for behavioral parity), user blacklist entries, and
     *   auto-excluded packages.
     */
    private fun applyAppFiltering(
        builder: Builder,
        filterMode: Int,
        whitelistPackages: Set<String>,
        autoExcluded: Set<String>
    ) {
        val effectiveWhitelist = whitelistPackages - autoExcluded
        val useWhitelist = filterMode == ConfigRepository.FILTER_MODE_WHITELIST &&
            effectiveWhitelist.isNotEmpty()

        if (useWhitelist) {
            for (pkg in effectiveWhitelist) {
                if (pkg == packageName) continue // never tunnel ourselves
                try {
                    builder.addAllowedApplication(pkg)
                } catch (e: Exception) {
                    AppLogger.w("Whitelist add failed: $pkg")
                }
            }
            if (autoExcluded.isNotEmpty()) {
                AppLogger.i(
                    "VPN Setup: Whitelist mode with ${effectiveWhitelist.size} apps (${autoExcluded.size} auto-excluded)"
                )
            } else {
                AppLogger.i("VPN Setup: Whitelist mode with ${effectiveWhitelist.size} apps")
            }
            return
        }

        // Global / blacklist mode (an empty effective whitelist also degrades to global).
        builder.addDisallowedApplication(packageName) // Always bypass self
        builder.addDisallowedApplication("com.android.providers.downloads")
        if (filterMode == ConfigRepository.FILTER_MODE_BLACKLIST && whitelistPackages.isNotEmpty()) {
            for (pkg in whitelistPackages) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (e: Exception) {
                    AppLogger.w("Blacklist add failed: $pkg")
                }
            }
            AppLogger.i("VPN Setup: Blacklist mode with ${whitelistPackages.size} apps")
        } else {
            AppLogger.i("VPN Setup: Global mode (No filtering)")
        }
        for (pkg in autoExcluded) {
            if (pkg == packageName) continue
            try {
                builder.addDisallowedApplication(pkg)
            } catch (e: Exception) {
                AppLogger.w("Auto-exclude add failed: $pkg")
            }
        }
        if (autoExcluded.isNotEmpty()) {
            AppLogger.i("VPN Setup: ${autoExcluded.size} auto-excluded packages bypass the VPN")
        }
    }

    private fun addIpv4Routes(builder: Builder, bypassLan: Boolean) {
        if (!bypassLan) {
            builder.addRoute("0.0.0.0", 0)
            return
        }

        listOf(
            "1.0.0.0" to 8,
            "2.0.0.0" to 7,
            "4.0.0.0" to 6,
            "8.0.0.0" to 7,
            "11.0.0.0" to 8,
            "12.0.0.0" to 6,
            "16.0.0.0" to 4,
            "32.0.0.0" to 3,
            "64.0.0.0" to 3,
            "96.0.0.0" to 6,
            "100.0.0.0" to 10,
            "100.128.0.0" to 9,
            "101.0.0.0" to 8,
            "102.0.0.0" to 7,
            "104.0.0.0" to 5,
            "112.0.0.0" to 5,
            "120.0.0.0" to 6,
            "124.0.0.0" to 7,
            "126.0.0.0" to 8,
            "128.0.0.0" to 3,
            "160.0.0.0" to 5,
            "168.0.0.0" to 8,
            "169.0.0.0" to 9,
            "169.128.0.0" to 10,
            "169.192.0.0" to 11,
            "169.224.0.0" to 12,
            "169.240.0.0" to 13,
            "169.248.0.0" to 14,
            "169.252.0.0" to 15,
            "169.255.0.0" to 16,
            "170.0.0.0" to 7,
            "172.0.0.0" to 12,
            "172.32.0.0" to 11,
            "172.64.0.0" to 10,
            "172.128.0.0" to 9,
            "173.0.0.0" to 8,
            "174.0.0.0" to 7,
            "176.0.0.0" to 4,
            "192.0.0.0" to 9,
            "192.128.0.0" to 11,
            "192.160.0.0" to 13,
            "192.169.0.0" to 16,
            "192.170.0.0" to 15,
            "192.172.0.0" to 14,
            "192.176.0.0" to 12,
            "192.192.0.0" to 10,
            "193.0.0.0" to 8,
            "194.0.0.0" to 7,
            "196.0.0.0" to 6,
            "200.0.0.0" to 5,
            "208.0.0.0" to 4
        ).forEach { (address, prefix) -> builder.addRoute(address, prefix) }
    }

    private fun addIpv6Routes(builder: Builder, bypassLan: Boolean) {
        builder.addAddress("fd00::1", 128)
        if (!bypassLan) {
            builder.addRoute("::", 0)
            return
        }

        builder.addRoute("2000::", 3)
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
            // UI state and notifications are driven exclusively by the engine
            // state flow (observeEngineState) — no log-substring guessing.
        }
    }

    override fun protect(fd: Long): Boolean {
        val success = protect(fd.toInt())
        if (!success) {
            AppLogger.e("VPN: Failed to protect socket")
        }
        return success
    }

    // Cached ConnectivityManager handle alongside the reflection handle for
    // ConnectivityManager.getConnectionOwnerUid. Hidden (SystemApi) but
    // callable from apps — NetGuard/PCAPdroid rely on it for unrooted per-app
    // attribution on Android 10+, where SELinux denies both /proc/net and the
    // app-side netlink sock_diag (verified on EMUI 10).
    private val connectivityManager: ConnectivityManager? by lazy {
        applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    }

    private val powerManager: PowerManager? by lazy {
        applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
    }

    private val connOwnerUidMethod: Method? by lazy {
        runCatching {
            val cm = connectivityManager ?: return@runCatching null
            cm.javaClass.methods.firstOrNull { m ->
                m.name == "getConnectionOwnerUid" &&
                    m.parameterTypes.size == 3 &&
                    m.parameterTypes[0] == Int::class.javaPrimitiveType &&
                    m.parameterTypes[1] == InetSocketAddress::class.java &&
                    m.parameterTypes[2] == InetSocketAddress::class.java
            }
        }.getOrNull()
    }

    @Volatile private var connOwnerUidBroken = false

    /**
     * Resolves the uid owning a TCP socket via the hidden
     * ConnectivityManager.getConnectionOwnerUid. Only meaningful for sockets
     * in the ESTABLISHED state (netd's diag query misses SYN_SENT): invoked
     * lazily at certificate-rejection time when auto-blacklist is enabled and
     * native netlink attribution returned 0.
     */
    private fun resolveUidOwner(srcIP: String, srcPort: Int, dstIP: String, dstPort: Int): Int {
        if (connOwnerUidBroken) return 0
        val cm = connectivityManager ?: run {
            connOwnerUidBroken = true
            AppLogger.w("sockdiag fallback: ConnectivityManager unavailable; app attribution stays anonymous")
            return 0
        }
        val method = connOwnerUidMethod ?: run {
            connOwnerUidBroken = true
            AppLogger.w("sockdiag fallback: getConnectionOwnerUid unavailable; app attribution stays anonymous")
            return 0
        }
        return try {
            val uid = method.invoke(
                cm,
                OsConstants.IPPROTO_TCP,
                InetSocketAddress(InetAddress.getByName(srcIP), srcPort),
                InetSocketAddress(InetAddress.getByName(dstIP), dstPort)
            ) as? Int ?: 0
            AppLogger.d("resolveUidOwner $srcIP:$srcPort -> $dstIP:$dstPort = $uid")
            if (uid > 0) uid else 0
        } catch (e: Exception) {
            AppLogger.d("resolveUidOwner failed: ${e.message}")
            0
        }
    }

    /**
     * Core reported a client that aborted the MITM handshake after our leaf
     * cert was delivered (pinning). Resolves the uid to a package and, when
     * the auto-blacklist is enabled, counts strikes: at [CERT_REJECT_THRESHOLD]
     * within [CERT_REJECT_WINDOW_MS] the package is persisted as auto-excluded
     * and the VPN restarts to apply the new capture set.
     */
    override fun onCertRejected(payload: String) {
        if (isDestroyed || payload.isEmpty()) return
        serviceScope.launch { handleCertRejected(payload) }
    }

    private suspend fun handleCertRejected(payload: String) {
        if (!repository.autoBlacklistEnabled.first()) return

        val json = runCatching { JSONObject(payload) }.getOrNull() ?: return
        var uid = json.optInt("uid", 0)
        val host = json.optString("host", "").trim()
        val src = json.optString("src", "")

        // Fallback when native netlink attribution in Go returned 0 (e.g.
        // SELinux denial on EMUI 10): resolve via ConnectivityManager now,
        // while the just-rejected socket was established.
        if (uid <= 0 && src.isNotEmpty() && host.isNotEmpty() && host != "?") {
            val (srcIP, srcPort) = parseHostPort(src) ?: return
            val dstIP = host.removePrefix("[").removeSuffix("]")
            uid = resolveUidOwner(srcIP, srcPort, dstIP, 443)
        }
        if (uid < 10_000) {
            AppLogger.d("cert-reject event unattributed: uid=$uid")
            return
        }

        val pkg = packageManager.getPackagesForUid(uid)?.firstOrNull() ?: return
        if (pkg == packageName || pkg == "android" || pkg.startsWith("com.android.")) return

        AppLogger.d("Cert reject: $pkg -> ${host.ifEmpty { "?" }}")

        val now = System.currentTimeMillis()
        val strikes = certRejectStrikes.getOrPut(pkg) {
            Collections.synchronizedList(mutableListOf<Long>())
        }
        var triggered = false
        synchronized(strikes) {
            strikes.removeAll { it < now - CERT_REJECT_WINDOW_MS }
            strikes.add(now)
            if (strikes.size >= CERT_REJECT_THRESHOLD) {
                strikes.clear()
                triggered = true
            }
        }
        if (!triggered) return
        autoExcludePackage(pkg)
    }

    /** Persists the exclusion (idempotent) and restarts the VPN to apply it. */
    private suspend fun autoExcludePackage(pkg: String) {
        val current = repository.autoExcludedPackages.first()
        if (pkg in current) return
        repository.setAutoExcludedPackages(current + pkg)
        AppLogger.w("Auto-excluded $pkg: it kept rejecting the proxy certificate (pinning). VPN restarts to apply.")
        restartVpn()
    }

    /**
     * Restart the VPN so applyAppFiltering picks up the updated auto-exclusion
     * set. Reuses the supported stop→(deferred)start path: beginTeardown owns
     * the teardown, and a re-delivered START either defers (its tail restarts
     * the VPN) or starts fresh if the teardown somehow already finished. The
     * ~1-2s all-app network blip is the price of VpnService filtering being
     * establish-time-only.
     */
    private fun restartVpn() {
        AppLogger.i("VPN Service: restarting to apply updated configuration")
        VpnStatusManager.clearPendingChanges()
        certRejectStrikes.clear()
        // Set the deferred START in the same lifecycleLock critical section that
        // launches teardown; otherwise the teardown tail (on Dispatchers.IO) can
        // read deferredStart=false before this assignment lands, demote foreground,
        // and drop the restart.
        synchronized(lifecycleLock) {
            stopVpn()
            deferredStart = true
        }
        try {
            ContextCompat.startForegroundService(
                this,
                Intent(this, SnirectVpnService::class.java).setAction(ACTION_START)
            )
        } catch (e: Exception) {
            // Background start restriction: deferredStart is already set above,
            // so the teardown tail honors the restart the same way.
            AppLogger.w("VPN Service: startForegroundService during restart failed: ${e.message}")
        }
    }
}

/**
 * Manages [ConnectivityManager.NetworkCallback] lifecycle for [SnirectVpnService],
 * guarding registration, unregistration, and [VpnService.setUnderlyingNetworks]
 * against OEM/framework exceptions.
 */
internal class DefaultNetworkMonitor(
    private val registerCallback: (ConnectivityManager.NetworkCallback) -> Unit,
    private val unregisterCallback: (ConnectivityManager.NetworkCallback) -> Unit,
    private val updateUnderlyingNetworks: (Array<Network>?) -> Unit,
    private val notifyNetworkChange: () -> Unit,
    private val logWarning: (String) -> Unit = {},
    private val debounceMs: Long = DEFAULT_NETWORK_CHANGE_DEBOUNCE_MS,
    private val scheduleDebounce: (Long, () -> Unit) -> () -> Unit = { _, block ->
        block()
        val noop: () -> Unit = {}
        noop
    }
) {
    companion object {
        /** Aligned with `defaultNetworkDebounce` in `internal/cli/lifecycle_watch.go`. */
        internal const val DEFAULT_NETWORK_CHANGE_DEBOUNCE_MS = 300L
    }

    private val lock = Any()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var activeNetwork: Network? = null
    private var hasReceivedInitialAvailable: Boolean = false
    private var pendingNotificationCancel: (() -> Unit)? = null
    private var pendingNotificationGeneration: Long = 0L

    val isRegistered: Boolean
        get() = synchronized(lock) { callback != null }

    fun register(): Boolean {
        synchronized(lock) {
            if (callback != null) return true
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    handleNetworkAvailable(this, network)
                }

                override fun onLost(network: Network) {
                    handleNetworkLost(this, network)
                }
            }
            return try {
                registerCallback(cb)
                callback = cb
                activeNetwork = null
                hasReceivedInitialAvailable = false
                true
            } catch (t: Throwable) {
                logWarning("VPN: Failed to register default network callback: ${t.message}")
                false
            }
        }
    }

    fun cancelPendingNetworkChange() {
        val cancel = synchronized(lock) {
            pendingNotificationGeneration++
            val current = pendingNotificationCancel
            pendingNotificationCancel = null
            current
        }
        cancel?.invoke()
    }

    fun unregister() {
        val (cb, cancel) = synchronized(lock) {
            pendingNotificationGeneration++
            val pendingCancel = pendingNotificationCancel
            pendingNotificationCancel = null
            val current = callback
            callback = null
            activeNetwork = null
            hasReceivedInitialAvailable = false
            current to pendingCancel
        }
        cancel?.invoke()
        if (cb == null) return
        try {
            unregisterCallback(cb)
        } catch (t: Throwable) {
            logWarning("VPN: Failed to unregister default network callback: ${t.message}")
        }
    }

    private fun handleNetworkAvailable(source: ConnectivityManager.NetworkCallback, network: Network) {
        val shouldNotify = synchronized(lock) {
            if (callback !== source) return
            val prev = activeNetwork
            activeNetwork = network
            if (!hasReceivedInitialAvailable) {
                hasReceivedInitialAvailable = true
                false
            } else {
                prev != network
            }
        }
        safeSetUnderlyingNetworks(arrayOf(network))
        if (shouldNotify) {
            scheduleNetworkChangeNotification()
        }
    }

    private fun handleNetworkLost(source: ConnectivityManager.NetworkCallback, network: Network) {
        val lostActive = synchronized(lock) {
            if (callback !== source) return
            if (activeNetwork != network) return
            activeNetwork = null
            true
        }
        if (lostActive) {
            safeSetUnderlyingNetworks(null)
            scheduleNetworkChangeNotification()
        }
    }

    private fun scheduleNetworkChangeNotification() {
        if (debounceMs <= 0L) {
            val shouldNotify = synchronized(lock) { callback != null }
            if (shouldNotify) {
                notifyNetworkChange()
            }
            return
        }
        val (previousCancel, generation) = synchronized(lock) {
            if (callback == null) return
            val prev = pendingNotificationCancel
            pendingNotificationCancel = null
            pendingNotificationGeneration++
            prev to pendingNotificationGeneration
        }
        previousCancel?.invoke()

        val cancel = try {
            scheduleDebounce(debounceMs) {
                val shouldFire = synchronized(lock) {
                    if (callback == null || pendingNotificationGeneration != generation) {
                        false
                    } else {
                        pendingNotificationCancel = null
                        true
                    }
                }
                if (shouldFire) {
                    notifyNetworkChange()
                }
            }
        } catch (t: Throwable) {
            logWarning("VPN: Failed to schedule network change notification: ${t.message}")
            return
        }

        val cancelImmediately = synchronized(lock) {
            if (callback == null || pendingNotificationGeneration != generation) {
                true
            } else {
                pendingNotificationCancel = cancel
                false
            }
        }
        if (cancelImmediately) {
            cancel()
        }
    }

    private fun safeSetUnderlyingNetworks(networks: Array<Network>?) {
        try {
            updateUnderlyingNetworks(networks)
        } catch (t: Throwable) {
            logWarning("VPN: setUnderlyingNetworks failed: ${t.message}")
        }
    }
}

/**
 * Manages the dynamic [PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED]
 * [BroadcastReceiver] lifecycle for [SnirectVpnService], deduplicating
 * deep Doze transitions and guarding registration/unregistration against
 * OEM/framework exceptions.
 */
internal class DeviceIdleMonitor(
    private val registerReceiver: (BroadcastReceiver) -> Unit,
    private val unregisterReceiver: (BroadcastReceiver) -> Unit,
    private val isDeviceIdleMode: () -> Boolean,
    private val onSleep: () -> Unit,
    private val onWake: () -> Unit,
    private val logWarning: (String) -> Unit = {}
) {
    private val lock = Any()
    private var receiver: BroadcastReceiver? = null
    private var lastIdle: Boolean = false

    val isRegistered: Boolean
        get() = synchronized(lock) { receiver != null }

    fun register(): Boolean {
        synchronized(lock) {
            if (receiver != null) return true
            val r = object : BroadcastReceiver() {
                override fun onReceive(context: Context?, intent: Intent?) {
                    val action = intent?.action
                    if (action != null && action != PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED) {
                        return
                    }
                    handleIdleModeChanged(this)
                }
            }
            return try {
                registerReceiver(r)
                receiver = r
                true
            } catch (t: Throwable) {
                logWarning("VPN: Failed to register device idle receiver: ${t.message}")
                false
            }
        }
    }

    fun unregister() {
        val r = synchronized(lock) {
            val current = receiver ?: return
            receiver = null
            lastIdle = false
            current
        }
        try {
            unregisterReceiver(r)
        } catch (t: Throwable) {
            logWarning("VPN: Failed to unregister device idle receiver: ${t.message}")
        }
    }

    private fun handleIdleModeChanged(source: BroadcastReceiver) {
        val idle = try {
            isDeviceIdleMode()
        } catch (t: Throwable) {
            logWarning("VPN: Failed to read device idle mode: ${t.message}")
            return
        }
        val enteredIdle = synchronized(lock) {
            if (receiver !== source) return
            if (idle == lastIdle) return
            lastIdle = idle
            idle
        }
        if (enteredIdle) {
            onSleep()
        } else {
            onWake()
        }
    }
}
