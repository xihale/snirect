package com.xihale.snirect

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.with
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.core.os.LocaleListCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewModelScope
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.xihale.snirect.R
import com.xihale.snirect.data.model.LogEntry
import com.xihale.snirect.data.model.LogLevel
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.service.SnirectServiceController
import com.xihale.snirect.service.VpnStartHandoff
import com.xihale.snirect.service.VpnStatusManager
import com.xihale.snirect.service.VpnUiState
import com.xihale.snirect.ui.screens.AppWhitelistScreen
import com.xihale.snirect.ui.screens.AutoExcludeScreen
import com.xihale.snirect.ui.screens.DiagnosticsScreen
import com.xihale.snirect.ui.screens.DnsScreen
import com.xihale.snirect.ui.screens.HelpScreen
import com.xihale.snirect.ui.screens.HomeScreen
import com.xihale.snirect.ui.screens.LogsScreen
import com.xihale.snirect.ui.screens.RiskSettingsScreen
import com.xihale.snirect.ui.screens.RulesScreen
import com.xihale.snirect.ui.screens.SettingsScreen
import com.xihale.snirect.ui.theme.SnirectMotion
import com.xihale.snirect.ui.theme.SnirectTheme
import com.xihale.snirect.util.AppLogger
import com.xihale.snirect.util.EngineLogParser
import java.util.Collections
import java.util.EnumMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

data class LogSnapshot(
    val entries: List<LogEntry> = emptyList(),
    val countsByLevel: Map<LogLevel, Int> = emptyMap(),
    val revision: Long = 0L,
    val baseRevision: Long = 0L,
    val firstSequence: Long = 0L,
    val appendedCount: Int = 0,
    val isReset: Boolean = false
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is LogSnapshot) return false
        if (revision != other.revision) return false
        if (baseRevision != other.baseRevision) return false
        if (firstSequence != other.firstSequence) return false
        if (appendedCount != other.appendedCount) return false
        if (isReset != other.isReset) return false
        if (countsByLevel != other.countsByLevel) return false
        return entries == other.entries
    }

    override fun hashCode(): Int {
        var result = revision.hashCode()
        result = 31 * result + baseRevision.hashCode()
        result = 31 * result + firstSequence.hashCode()
        result = 31 * result + appendedCount
        result = 31 * result + isReset.hashCode()
        result = 31 * result + countsByLevel.size
        result = 31 * result + entries.size
        return result
    }
}

internal class BatchedLogBuffer(
    private val maxEntries: Int = MAX_LOG_ENTRIES,
    private val scheduleFlush: (() -> Unit) -> Unit,
    private val cancelScheduledFlush: () -> Unit = {},
    private val publishSnapshot: (LogSnapshot) -> Unit,
    initialActive: Boolean = true
) {
    private val lock = Any()
    private val ring = ChunkedRingBuffer<LogEntry>()
    private val levelCounts = EnumMap<LogLevel, Int>(LogLevel::class.java)
    private var revision: Long = 0L
    private var lastPublishedRevision: Long = 0L
    private var nextSequence: Long = 0L
    private var appendedSincePublish: Long = 0L
    private var resetSincePublish: Boolean = false
    private var active: Boolean = initialActive
    private var dirty: Boolean = false
    private var flushPending: Boolean = false

    internal var lockAcquisitionCount: Long = 0L
        private set

    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    fun append(rawMessage: String, timestamp: Long = System.currentTimeMillis()) {
        val (level, cleanMessage) = parseRawLog(rawMessage)
        appendEntry(LogEntry(level = level, message = cleanMessage, timestamp = timestamp))
    }

    fun appendEntry(entry: LogEntry) {
        val shouldSchedule: Boolean
        synchronized(lock) {
            lockAcquisitionCount++
            if (ring.size >= maxEntries) {
                val evicted = ring.removeFirst()
                decrementCount(evicted.level)
            }
            ring.addLast(entry)
            incrementCount(entry.level)
            nextSequence++
            appendedSincePublish++
            revision++
            dirty = true
            shouldSchedule = active && !flushPending
            if (shouldSchedule) {
                flushPending = true
            }
        }
        if (shouldSchedule) {
            scheduleFlush(::flushNow)
        }
    }

    fun appendEntries(entries: List<LogEntry>) {
        if (entries.isEmpty()) return
        val shouldSchedule: Boolean
        synchronized(lock) {
            lockAcquisitionCount++
            for (entry in entries) {
                if (ring.size >= maxEntries) {
                    val evicted = ring.removeFirst()
                    decrementCount(evicted.level)
                }
                ring.addLast(entry)
                incrementCount(entry.level)
                nextSequence++
                appendedSincePublish++
                revision++
            }
            dirty = true
            shouldSchedule = active && !flushPending
            if (shouldSchedule) {
                flushPending = true
            }
        }
        if (shouldSchedule) {
            scheduleFlush(::flushNow)
        }
    }

    fun setActive(isActive: Boolean) {
        val snapshotToPublish = synchronized(lock) {
            if (active == isActive) return
            active = isActive
            if (isActive) {
                if (dirty) {
                    dirty = false
                    if (flushPending) {
                        flushPending = false
                        cancelScheduledFlush()
                    }
                    buildSnapshotLocked()
                } else {
                    null
                }
            } else {
                if (flushPending) {
                    flushPending = false
                    cancelScheduledFlush()
                }
                null
            }
        }
        if (snapshotToPublish != null) {
            publishSnapshot(snapshotToPublish)
        }
    }

    fun flushNow() {
        val snapshot = synchronized(lock) {
            if (!active || !flushPending) return
            flushPending = false
            dirty = false
            buildSnapshotLocked()
        }
        publishSnapshot(snapshot)
    }

    fun clear() {
        val snapshot = synchronized(lock) {
            ring.clear()
            levelCounts.clear()
            revision++
            appendedSincePublish = 0L
            resetSincePublish = true
            flushPending = false
            cancelScheduledFlush()
            if (active) {
                dirty = false
                buildSnapshotLocked()
            } else {
                dirty = true
                null
            }
        }
        if (snapshot != null) {
            publishSnapshot(snapshot)
        }
    }

    private fun incrementCount(level: LogLevel) {
        levelCounts[level] = (levelCounts[level] ?: 0) + 1
    }

    private fun decrementCount(level: LogLevel) {
        val updated = (levelCounts[level] ?: 0) - 1
        if (updated > 0) {
            levelCounts[level] = updated
        } else {
            levelCounts.remove(level)
        }
    }

    private fun buildSnapshotLocked(): LogSnapshot {
        val entriesCopy = ring.snapshot()
        val countsCopy = if (levelCounts.isEmpty()) {
            emptyMap()
        } else {
            Collections.unmodifiableMap(EnumMap(levelCounts))
        }
        val firstSequence = nextSequence - entriesCopy.size
        val isBurstOverflow = appendedSincePublish >= maxEntries.toLong()
        val clampedAppended = appendedSincePublish.coerceAtMost(entriesCopy.size.toLong()).toInt()
        val isReset = resetSincePublish || isBurstOverflow
        val baseRevision = lastPublishedRevision
        lastPublishedRevision = revision
        appendedSincePublish = 0L
        resetSincePublish = false
        return LogSnapshot(
            entries = entriesCopy,
            countsByLevel = countsCopy,
            revision = revision,
            baseRevision = baseRevision,
            firstSequence = firstSequence,
            appendedCount = clampedAppended,
            isReset = isReset
        )
    }

    companion object {
        const val MAX_LOG_ENTRIES = 2000

        internal fun parseRawLog(message: String): Pair<LogLevel, String> = EngineLogParser.parse(message)
    }
}

/**
 * Bridges ViewModel permission requests to activity-scoped result launchers.
 * Implemented by [MainActivity] so the launchers live at activity level
 * (registered before onStart, valid for the whole activity lifetime) instead
 * of being handed down from composable composition.
 */
interface PermissionGateway {
    fun launchVpnConsent(intent: Intent)
    fun launchNotificationPermission()
}

class MainViewModelFactory(
    private val appContext: Context,
    private val repository: ConfigRepository,
    private val permissionGateway: PermissionGateway
) : ViewModelProvider.Factory {
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        if (modelClass.isAssignableFrom(MainViewModel::class.java)) {
            @Suppress("UNCHECKED_CAST")
            return MainViewModel(appContext, repository, permissionGateway) as T
        }
        throw IllegalArgumentException("Unknown ViewModel class")
    }
}

class MainViewModel(
    private val appContext: Context,
    private val repository: ConfigRepository,
    private var permissionGateway: PermissionGateway
) : ViewModel() {
    var vpnUiState by mutableStateOf(VpnStatusManager.uiState.value)
        private set

    // Process-lifetime cache: scanning AndroidCAStore walks every trusted
    // alias and is too expensive to repeat on every Home recomposition.
    // Null = not scanned yet (Home shows "checking"); Help / verify force
    // a refresh so a just-installed cert is picked up.
    var isCertInstalled by mutableStateOf<Boolean?>(null)
        private set

    private var notificationPermissionRequested = false
    private var pendingStartMode: String = ConfigRepository.MODE_VPN
    private val certScanLock = Any()
    private var activeCertScan: Deferred<Boolean>? = null
    private var activeCertScanForceRefresh: Boolean = false

    init {
        // ktlib's EngineState flow (via VpnStatusManager) is the single source
        // of truth; the ViewModel only republishes it for Compose.
        VpnStatusManager.attach(MainActivity.clientProvider(appContext))
        viewModelScope.launch {
            VpnStatusManager.uiState.collect { vpnUiState = it }
        }
        refreshCertStatus()
    }

    /** Scan once; later Home visits and concurrent callers reuse the active or completed scan. */
    fun ensureCertStatus() {
        if (isCertInstalled != null) return
        val inFlight = synchronized(certScanLock) { activeCertScan?.isActive == true }
        if (inFlight) return
        refreshCertStatus()
    }

    fun refreshCertStatus(forceRefresh: Boolean = false) {
        getOrStartCertScan(forceRefresh = forceRefresh)
    }

    /** Walks AndroidCAStore and publishes the result. Used by Help after install. */
    suspend fun scanCertStatus(forceRefresh: Boolean = false): Boolean =
        getOrStartCertScan(forceRefresh = forceRefresh).await()

    private fun getOrStartCertScan(forceRefresh: Boolean): Deferred<Boolean> = synchronized(certScanLock) {
        val existing = activeCertScan
        if (existing != null && existing.isActive && (!forceRefresh || activeCertScanForceRefresh)) {
            existing
        } else {
            val created = viewModelScope.async {
                val installed = try {
                    MainActivity.clientProvider(appContext)
                        .isCaCertificateInstalled(forceRefresh = forceRefresh)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    AppLogger.e("CA cert check failed", e)
                    false
                }
                isCertInstalled = installed
                installed
            }
            activeCertScan = created
            activeCertScanForceRefresh = forceRefresh
            created.invokeOnCompletion {
                synchronized(certScanLock) {
                    if (activeCertScan === created) {
                        activeCertScan = null
                        activeCertScanForceRefresh = false
                    }
                }
            }
            created
        }
    }

    /**
     * Re-points the gateway at the current activity's launchers. The ViewModel
     * survives configuration changes; the launchers do not, so every
     * MainActivity.onCreate refreshes this reference.
     */
    fun attachGateway(gateway: PermissionGateway) {
        permissionGateway = gateway
    }

    fun dismissVpnError() {
        VpnStatusManager.dismissFailure()
    }

    fun toggleVpn(context: Context) {
        when (VpnStatusManager.uiState.value) {
            VpnUiState.Starting,
            VpnUiState.Running -> stopVpn(context)

            VpnUiState.Stopping -> {
                // Teardown is still closing the TUN; a start here used to race
                // the previous session and crash. The button is disabled, but
                // keep the ViewModel itself idempotent.
                return
            }

            VpnUiState.Disconnected,
            is VpnUiState.Failed -> startVpnIfDisconnected(context)
        }
    }

    /**
     * Start-only entry point used by internal VPN-consent handoffs. Never tears
     * down an active or transitioning session.
     */
    fun startVpnIfDisconnected(context: Context) {
        when (VpnStatusManager.uiState.value) {
            VpnUiState.Starting,
            VpnUiState.Running,
            VpnUiState.Stopping -> return

            VpnUiState.Disconnected,
            is VpnUiState.Failed -> {
                // Publish before the suspend cert scan so a tile launch and the
                // Home auto-start cannot both decide to connect.
                VpnStatusManager.onStarting()
                viewModelScope.launch {
                    val snapshot = repository.readConfigSnapshot()
                    // Reuse the Home cache when it already says installed; only
                    // rescan when unknown or previously missing (user may have
                    // just imported the CA).
                    if (!snapshot.skipCertCheck) {
                        val installed = if (isCertInstalled == true) true else scanCertStatus()
                        if (!installed) {
                            VpnStatusManager.onDisconnected()
                            Toast.makeText(
                                context,
                                context.getString(R.string.toast_cert_install_required),
                                Toast.LENGTH_LONG
                            ).show()
                            return@launch
                        }
                    }
                    if (SnirectServiceController.isProxyMode(snapshot.runMode)) {
                        startProxy(context)
                    } else {
                        prepareVpn(context)
                    }
                }
            }
        }
    }

    private fun prepareVpn(context: Context) {
        val intent = MainActivity.vpnPrepareProvider(context)
        if (intent != null) {
            permissionGateway.launchVpnConsent(intent)
        } else {
            startVpn(context)
        }
    }

    /** Called by MainActivity's VPN-consent launcher with the dialog outcome. */
    fun onVpnConsentResult(granted: Boolean) {
        if (!granted) {
            AppLogger.w("VPN consent denied by user")
            VpnStatusManager.onDisconnected()
            Toast.makeText(
                appContext,
                appContext.getString(R.string.toast_vpn_permission_denied),
                Toast.LENGTH_SHORT
            ).show()
            return
        }
        viewModelScope.launch {
            val skipCheck = repository.skipCertCheck.first()
            if (!skipCheck) {
                val installed = if (isCertInstalled == true) true else scanCertStatus()
                if (!installed) {
                    AppLogger.w("VPN Launcher: Blocked - CA certificate not installed")
                    VpnStatusManager.onDisconnected()
                    Toast.makeText(
                        appContext,
                        appContext.getString(R.string.toast_cert_install_required),
                        Toast.LENGTH_LONG
                    ).show()
                    return@launch
                }
            }
            startVpn(appContext)
        }
    }

    fun startVpn(context: Context) {
        startServiceWithNotificationPermission(context, ConfigRepository.MODE_VPN)
    }

    fun startProxy(context: Context) {
        startServiceWithNotificationPermission(context, ConfigRepository.MODE_PROXY)
    }

    private fun startServiceWithNotificationPermission(context: Context, mode: String) {
        if (shouldRequestNotificationPermission(context)) {
            notificationPermissionRequested = true
            pendingStartMode = mode
            permissionGateway.launchNotificationPermission()
            return
        }
        launchService(context, mode)
    }

    /** Called by MainActivity's POST_NOTIFICATIONS launcher; starts service even if denied. */
    fun onNotificationPermissionResult(granted: Boolean) {
        if (!granted) {
            AppLogger.w("Notification permission denied by user; starting service anyway")
        }
        launchService(appContext, pendingStartMode)
    }

    private fun shouldRequestNotificationPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        if (notificationPermissionRequested) return false
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS
        ) != PackageManager.PERMISSION_GRANTED
    }

    private fun launchService(context: Context, mode: String) {
        SnirectServiceController.startServiceForMode(context, mode)
        VpnStatusManager.onStarting(mode)
    }

    private fun stopVpn(context: Context) {
        val activeMode = VpnStatusManager.activeMode.value
        if (activeMode != null) {
            SnirectServiceController.stopServiceForMode(context, activeMode)
            VpnStatusManager.onStopping()
        } else {
            VpnStatusManager.onStopping()
            viewModelScope.launch {
                val savedMode = repository.runMode.first()
                SnirectServiceController.stopServiceForMode(context, savedMode)
            }
        }
    }
}

class MainActivity : AppCompatActivity() {
    companion object {
        private const val LOG_FLUSH_INTERVAL_MS = 100L

        internal var clientProvider: (Context) -> SnirectClient = { SnirectClient.from(it) }
        internal var vpnPrepareProvider: (Context) -> Intent? = { VpnService.prepare(it) }

        private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }
        private val flushRunnable: Runnable = Runnable { logBuffer.flushNow() }

        var logSnapshot by mutableStateOf(LogSnapshot())
            private set

        private val logBuffer: BatchedLogBuffer = BatchedLogBuffer(
            maxEntries = BatchedLogBuffer.MAX_LOG_ENTRIES,
            scheduleFlush = { mainHandler.postDelayed(flushRunnable, LOG_FLUSH_INTERVAL_MS) },
            cancelScheduledFlush = { mainHandler.removeCallbacks(flushRunnable) },
            publishSnapshot = { snapshot ->
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    if (snapshot.revision > logSnapshot.revision) {
                        logSnapshot = snapshot
                    }
                } else {
                    mainHandler.post {
                        if (snapshot.revision > logSnapshot.revision) {
                            logSnapshot = snapshot
                        }
                    }
                }
            },
            initialActive = false
        )

        fun log(message: String) {
            logBuffer.append(message)
        }

        internal fun logEntries(entries: List<LogEntry>) {
            logBuffer.appendEntries(entries)
        }

        fun setLogUiActive(active: Boolean) {
            logBuffer.setActive(active)
        }

        fun clearLogs() {
            logBuffer.clear()
        }
    }

    private lateinit var viewModel: MainViewModel

    // Registered during construction (well before onStart), so they stay valid
    // for the whole activity lifetime instead of only while HomeScreen is
    // composed. Both route their outcome through the shared ViewModel.
    private val vpnPermissionLauncher: ActivityResultLauncher<Intent> =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            viewModel.onVpnConsentResult(result.resultCode == Activity.RESULT_OK)
        }

    private val notificationPermissionLauncher: ActivityResultLauncher<String> =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            viewModel.onNotificationPermissionResult(granted)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppLogger.i("App Starting...")
        AppLogger.init(applicationContext)

        VpnStatusManager.attach(clientProvider(this))

        val repository = ConfigRepository(applicationContext)
        val gateway = object : PermissionGateway {
            override fun launchVpnConsent(intent: Intent) {
                vpnPermissionLauncher.launch(intent)
            }

            override fun launchNotificationPermission() {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        }
        val factory = MainViewModelFactory(applicationContext, repository, gateway)
        viewModel = ViewModelProvider(this, factory)[MainViewModel::class.java]
        viewModel.attachGateway(gateway)
        handleTileIntent(intent)

        lifecycleScope.launch {
            repository.language.collect { lang ->
                applyApplicationLocalesIfChanged(lang)
            }
        }
        // The log-level setting also gates the in-app logger, so changing it
        // visibly changes what the Logs screen captures.
        lifecycleScope.launch {
            repository.logLevel.collect { AppLogger.setMinLevel(it) }
        }

        setContent {
            SnirectTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    val navController = rememberNavController()
                    NavHost(
                        navController = navController,
                        startDestination = "home",
                        // Quarter-width slide keeps the drill-down direction cue
                        // without the heaviness of a full-screen push; exits are
                        // always faster than entrances.
                        enterTransition = {
                            slideInHorizontally(
                                animationSpec = tween(
                                    SnirectMotion.CONTENT_DURATION_MILLIS,
                                    easing = SnirectMotion.EnterEasing
                                )
                            ) { it / 4 } + fadeIn(
                                animationSpec = tween(SnirectMotion.MEDIUM_DURATION_MILLIS)
                            )
                        },
                        exitTransition = {
                            fadeOut(animationSpec = tween(SnirectMotion.EXIT_DURATION_MILLIS))
                        },
                        popEnterTransition = {
                            fadeIn(animationSpec = tween(SnirectMotion.MEDIUM_DURATION_MILLIS))
                        },
                        popExitTransition = {
                            slideOutHorizontally(
                                animationSpec = tween(
                                    SnirectMotion.CONTENT_DURATION_MILLIS,
                                    easing = SnirectMotion.EnterEasing
                                )
                            ) { it / 4 } + fadeOut(
                                animationSpec = tween(SnirectMotion.EXIT_DURATION_MILLIS)
                            )
                        }
                    ) {
                        composable("home") {
                            HomeScreen(navController = navController, viewModel = viewModel, repository = repository)
                        }
                        composable("help") {
                            HelpScreen(navController = navController, viewModel = viewModel)
                        }
                        composable("settings") {
                            SettingsScreen(navController = navController, repository = repository)
                        }
                        composable("risk_settings") {
                            RiskSettingsScreen(navController = navController, repository = repository)
                        }
                        composable("dns") {
                            DnsScreen(navController = navController, repository = repository)
                        }
                        composable("rules") {
                            RulesScreen(navController = navController, repository = repository)
                        }
                        composable("diagnostics") {
                            DiagnosticsScreen(navController = navController, repository = repository)
                        }
                        composable("app_whitelist") {
                            AppWhitelistScreen(navController = navController, repository = repository)
                        }
                        composable("auto_excluded") {
                            AutoExcludeScreen(navController = navController, repository = repository)
                        }
                        composable("logs") {
                            LogsScreen(navController = navController)
                        }
                    }
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        AppLogger.flush()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleTileIntent(intent)
    }

    private fun handleTileIntent(intent: Intent?) {
        if (!VpnStartHandoff.consume(intent)) return
        viewModel.startVpnIfDisconnected(this)
    }
}

internal fun applyApplicationLocalesIfChanged(
    lang: String,
    getCurrentLocales: () -> LocaleListCompat = { AppCompatDelegate.getApplicationLocales() },
    setLocales: (LocaleListCompat) -> Unit = { AppCompatDelegate.setApplicationLocales(it) }
): Boolean {
    val appLocale: LocaleListCompat = if (lang == ConfigRepository.LANGUAGE_SYSTEM) {
        LocaleListCompat.getEmptyLocaleList()
    } else {
        LocaleListCompat.forLanguageTags(lang)
    }
    if (getCurrentLocales() != appLocale) {
        setLocales(appLocale)
        return true
    }
    return false
}
