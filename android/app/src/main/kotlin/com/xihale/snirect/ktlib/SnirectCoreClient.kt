package com.xihale.snirect.ktlib

import android.content.Context
import core.Core
import core.EngineCallbacks
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

/**
 * Thread-safe, coroutine-aware entry point to the Snirect engine.
 *
 * - Every gomobile (JNI) call — including first-touch native initialization via
 *   `Core.setDataDir` — runs on [Dispatchers.IO]; the public API is `suspend`
 *   so neither client construction nor bridge calls can pin the main thread.
 * - Engine lifecycle callbacks arrive on arbitrary Go runtime threads; they are
 *   marshalled onto [callbackDispatcher] (default `Main.immediate`) before
 *   touching [engineState], so state updates are applied in arrival order on a
 *   single dispatcher.
 * - [engineState] is the Kotlin-side single source of truth for the UI.
 */
class SnirectClient private constructor(
    private val dataDir: String,
    private val callbackDispatcher: CoroutineDispatcher,
    private val initializeBridge: Boolean = true,
    private val caCertInstalledProvider: () -> Boolean = SnirectCoreBridge::isCaCertificateInstalled
) {
    private val stateLock = Any()

    private val _engineState = MutableStateFlow<EngineState>(EngineState.Idle)

    /** Kotlin-side engine state — the single source of truth for the UI. */
    val engineState: StateFlow<EngineState> = _engineState.asStateFlow()

    /** Serializes start/stop so concurrent callers cannot interleave engine ops. */
    private val engineMutex = Mutex()

    /** Marshals Go-thread callback arrivals onto [callbackDispatcher]. */
    private val callbackScope = CoroutineScope(SupervisorJob() + callbackDispatcher)

    /**
     * Ensures [SnirectCoreBridge] is initialized for [dataDir] on [Dispatchers.IO]
     * before executing a native bridge call.
     */
    internal suspend fun <T> withBridgeIo(block: () -> T): T = withContext(Dispatchers.IO) {
        if (initializeBridge) {
            SnirectCoreBridge.initialize(dataDir)
        }
        block()
    }

    /**
     * Starts the engine. Non-blocking: returns as soon as the request has been
     * handed to the core (heavy init, incl. RSA CA keygen, happens on the Go
     * side); the outcome arrives via [engineState]. The state moves to
     * [EngineState.Starting] immediately (resetting any terminal state from a
     * previous run) — await the outcome with [awaitStartup].
     */
    suspend fun startEngine(tunFd: Long, config: SnirectEngineConfig, callbacks: SnirectEngineCallbacks) {
        engineMutex.withLock {
            // Apply Starting synchronously on this caller, BEFORE the JNI
            // hand-off. postState() launches onto Main and would race
            // awaitStartup: a leftover Running from the previous session
            // would match immediately and the host would treat a dead
            // engine as "up", then tear the new TUN down under it.
            synchronized(stateLock) {
                _engineState.value = EngineState.Starting
            }
            try {
                withBridgeIo {
                    SnirectCoreBridge.startEngine(tunFd, config, callbacks, ::handleEngineEvent)
                }
            } catch (t: Throwable) {
                synchronized(stateLock) {
                    _engineState.value = EngineState.Failed(t.message ?: "startEngine failed")
                }
                throw t
            }
        }
    }

    /**
     * Starts the engine in standalone local HTTP/HTTPS proxy mode without a
     * TUN file descriptor. Non-blocking; await the outcome with [awaitStartup].
     */
    suspend fun startProxyEngine(config: SnirectEngineConfig, callbacks: SnirectEngineCallbacks) {
        engineMutex.withLock {
            synchronized(stateLock) {
                _engineState.value = EngineState.Starting
            }
            try {
                withBridgeIo {
                    SnirectCoreBridge.startProxyEngine(config, callbacks, ::handleEngineEvent)
                }
            } catch (t: Throwable) {
                synchronized(stateLock) {
                    _engineState.value = EngineState.Failed(t.message ?: "startProxyEngine failed")
                }
                throw t
            }
        }
    }

    /**
     * Stops the engine. Idempotent: stopping when no engine is running is a
     * no-op. Runs on Dispatchers.IO — proxy shutdown waits at most 1s.
     * The resulting [EngineState.Stopped] arrives via [engineState].
     */
    suspend fun stopEngine() {
        engineMutex.withLock {
            withBridgeIo {
                SnirectCoreBridge.stopEngine()
            }
        }
    }

    /** Drains idle DNS pools and frees unused Go heap memory when entering Light Doze. */
    suspend fun onLightSleep() = withContext(Dispatchers.IO) {
        SnirectCoreBridge.onLightSleep()
    }

    /** Quiesces idle DNS pools and cancels stalled dials when entering sleep. */
    suspend fun onSleep() = withBridgeIo {
        SnirectCoreBridge.onSleep()
    }

    /** Resets DNS pools and stalled dials after waking from sleep. */
    suspend fun onWake() = withBridgeIo {
        SnirectCoreBridge.onWake()
    }

    /** Flushes stale DNS state and cancels stalled dials on network handover. */
    suspend fun onNetworkChange() = withBridgeIo {
        SnirectCoreBridge.onNetworkChange()
    }

    /**
     * Suspends until the engine leaves [EngineState.Starting], i.e. until it is
     * [EngineState.Running], [EngineState.Failed], or [EngineState.Stopped]
     * (an explicit stop that cancelled a still-starting engine). On [timeoutMs]
     * expiry the state is moved to `Failed("startup timed out")` (unless a
     * terminal state arrived concurrently) and returned — a startup watchdog.
     */
    suspend fun awaitStartup(timeoutMs: Long = DEFAULT_STARTUP_TIMEOUT_MS): EngineState {
        val outcome = withTimeoutOrNull(timeoutMs) {
            engineState.first {
                it is EngineState.Running ||
                    it is EngineState.Failed ||
                    it is EngineState.Stopped
            }
        }
        if (outcome != null) return outcome
        synchronized(stateLock) {
            val current = _engineState.value
            if (current is EngineState.Running ||
                current is EngineState.Failed ||
                current is EngineState.Stopped
            ) {
                return current
            }
            _engineState.value = EngineState.Failed("startup timed out")
        }
        return EngineState.Failed("startup timed out")
    }

    /**
     * Exports the CA certificate (PEM). Runs on Dispatchers.IO: on first run
     * the core performs RSA key generation — the suspend form makes sure that
     * can never run on the main thread.
     */
    suspend fun caCertificate(): ByteArray? = withBridgeIo {
        SnirectCoreBridge.getCaCertificate()
    }

    /**
     * Checks whether Snirect's root CA is trusted by Android. Positive results
     * are cached process-wide for [dataDir]; negative results are never cached
     * so newly installed certificates are detected on the next check. Pass
     * [forceRefresh] = `true` to bypass the cache for explicit verification.
     */
    suspend fun isCaCertificateInstalled(forceRefresh: Boolean = false): Boolean {
        if (!forceRefresh && cachedInstalledDataDir == dataDir) {
            return true
        }
        val installed = withBridgeIo {
            caCertInstalledProvider()
        }
        if (installed) {
            cachedInstalledDataDir = dataDir
        } else if (cachedInstalledDataDir == dataDir) {
            cachedInstalledDataDir = null
        }
        return installed
    }

    /** Looks up the latest GitHub release. Does not download or install. */
    suspend fun checkUpdate(current: String): AppUpdate = withBridgeIo {
        SnirectCoreBridge.checkUpdate(current)
    }

    /** Probes all configured DNS upstreams through the shared Go diagnostic engine. */
    suspend fun probeDns(config: SnirectEngineConfig): DnsProbeSummary = withBridgeIo {
        SnirectCoreBridge.probeDns(config)
    }

    /** Runs the 4-stage per-host connectivity test (rules, DNS, SNI/TLS, cert). */
    suspend fun testHost(host: String, config: SnirectEngineConfig): HostTestResult = withBridgeIo {
        SnirectCoreBridge.testHost(host, config)
    }

    /** Generates a sanitized diagnostic report (text + structured summary). */
    suspend fun exportDiagnostics(
        config: SnirectEngineConfig,
        caInstalled: Boolean,
        appVersion: String,
        recentLogs: String
    ): DiagnosticExportResult = withBridgeIo {
        SnirectCoreBridge.exportDiagnostics(config, caInstalled, appVersion, recentLogs)
    }

    /**
     * Validates and atomically hot-reloads the layered ruleset without
     * restarting the VPN. Runs on Dispatchers.IO.
     */
    suspend fun reloadRules(
        customRulesJson: String? = null,
        excludeDomains: List<String>? = null,
        customRulesPath: String? = null
    ) = withBridgeIo {
        SnirectCoreBridge.reloadRules(
            customRulesJson = customRulesJson,
            excludeDomains = excludeDomains,
            customRulesPath = customRulesPath
        )
    }

    /**
     * Fetches the latest upstream Cealing-Host rules, writes the local cache
     * atomically, and hot-reloads the running engine in-place. Runs on Dispatchers.IO.
     */
    suspend fun syncUpstreamRules(urls: List<String> = emptyList()): RuleSyncInfo = withBridgeIo {
        SnirectCoreBridge.syncUpstreamRules(urls)
    }

    /**
     * Deletes the cached upstream rules snapshot and reloads back to bundled
     * defaults plus any local custom overlay. Runs on Dispatchers.IO.
     */
    suspend fun resetUpstreamRules() = withBridgeIo {
        SnirectCoreBridge.resetUpstreamRules()
    }

    /** Entry point for the gomobile adapter; called on Go runtime threads. */
    internal fun handleEngineEvent(event: EngineEvent) {
        callbackScope.launch {
            postStateLocked(
                when (event) {
                    EngineEvent.Started -> EngineState.Running
                    is EngineEvent.Error -> EngineState.Failed(event.reason)
                    is EngineEvent.Stopped -> EngineState.Stopped(event.reason)
                }
            )
        }
    }

    private fun postStateLocked(newState: EngineState) {
        synchronized(stateLock) {
            val current = _engineState.value
            // Failed is terminal until the next user-initiated start resets it.
            if (current is EngineState.Failed && newState !is EngineState.Starting) return
            _engineState.value = newState
        }
    }

    companion object {
        const val DEFAULT_STARTUP_TIMEOUT_MS = 15_000L

        @Volatile
        private var sharedClient: SnirectClient? = null

        @Volatile
        private var sharedDataDir: String? = null

        @Volatile
        private var cachedInstalledDataDir: String? = null

        fun from(context: Context): SnirectClient = fromDataDir(context.filesDir.absolutePath)

        fun fromDataDir(dataDir: String): SnirectClient {
            val current = sharedClient
            if (current != null && sharedDataDir == dataDir) {
                return current
            }

            synchronized(this) {
                val latest = sharedClient
                if (latest != null && sharedDataDir == dataDir) {
                    return latest
                }

                return SnirectClient(dataDir, Dispatchers.Main.immediate).also {
                    sharedClient = it
                    sharedDataDir = dataDir
                }
            }
        }

        internal fun createForTest(
            dataDir: String,
            callbackDispatcher: CoroutineDispatcher,
            caCertInstalledProvider: () -> Boolean
        ): SnirectClient = SnirectClient(
            dataDir = dataDir,
            callbackDispatcher = callbackDispatcher,
            initializeBridge = false,
            caCertInstalledProvider = caCertInstalledProvider
        )

        internal fun resetCaCertInstalledCacheForTest() {
            cachedInstalledDataDir = null
        }

        internal fun resetForTest() {
            synchronized(this) {
                sharedClient = null
                sharedDataDir = null
                cachedInstalledDataDir = null
            }
        }
    }
}

/** Lifecycle events forwarded from the gomobile callbacks to the state machine. */
internal sealed interface EngineEvent {
    data object Started : EngineEvent
    data class Error(val reason: String) : EngineEvent
    data class Stopped(val reason: String) : EngineEvent
}

@Serializable
internal data class CoreConfig(
    @SerialName("nameservers") val nameservers: List<String>? = null,
    @SerialName("bootstrap_dns") val bootstrapDns: List<String>? = null,
    @SerialName("check_hostname") val checkHostname: Boolean = false,
    @SerialName("mtu") val mtu: Int = 1500,
    @SerialName("enable_ipv6") val enableIpv6: Boolean = false,
    @SerialName("log_level") val logLevel: String = "info",
    @SerialName("proxy_address") val proxyAddress: String = "127.0.0.1",
    @SerialName("proxy_port") val proxyPort: Int = 8080,
    @SerialName("custom_rules_path") val customRulesPath: String? = null,
    @SerialName("custom_rules_json") val customRulesJson: String? = null,
    @SerialName("exclude_domains") val excludeDomains: List<String>? = null,
    @SerialName("rule_update_urls") val ruleUpdateUrls: List<String>? = null
)

internal object SnirectCoreBridge {
    @Volatile
    private var initializedDataDir: String? = null

    private val defaultSetDataDirInvoker: (String) -> Unit = { Core.setDataDir(it) }

    internal var setDataDirInvoker: (String) -> Unit = defaultSetDataDirInvoker

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    fun initialize(dataDir: String) {
        if (initializedDataDir == dataDir) {
            return
        }

        synchronized(this) {
            if (initializedDataDir != dataDir) {
                setDataDirInvoker(dataDir)
                initializedDataDir = dataDir
            }
        }
    }

    internal fun resetForTest() {
        synchronized(this) {
            initializedDataDir = null
            setDataDirInvoker = defaultSetDataDirInvoker
        }
    }

    fun getCaCertificate(): ByteArray? {
        requireInitialized()
        return Core.getCACertificate()
    }

    fun isCaCertificateInstalled(): Boolean {
        val certBytes = getCaCertificate() ?: return false
        if (certBytes.isEmpty()) return false

        val certFactory = CertificateFactory.getInstance("X.509")
        val caCertificate = certFactory.generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate

        val keyStore = KeyStore.getInstance("AndroidCAStore")
        keyStore.load(null)
        return isCaCertificateInstalledInKeyStore(caCertificate, keyStore)
    }

    internal fun isCaCertificateInstalledInKeyStore(caCertificate: X509Certificate, keyStore: KeyStore): Boolean {
        if (keyStore.getCertificateAlias(caCertificate) != null) {
            return true
        }
        val aliases = keyStore.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (alias.startsWith("system:")) {
                continue
            }
            val installed = keyStore.getCertificate(alias) as? X509Certificate ?: continue
            if (matchesCaCertificate(installed, caCertificate)) {
                return true
            }
        }
        return false
    }

    internal fun isCaCertificateInstalledInKeyStore(
        caCertificate: X509Certificate,
        aliases: Iterable<String>,
        certificateForAlias: (String) -> X509Certificate?
    ): Boolean {
        val (userAliases, otherAliases) = aliases.partition { it.startsWith("user:") }
        for (alias in userAliases) {
            val installed = certificateForAlias(alias) ?: continue
            if (matchesCaCertificate(installed, caCertificate)) {
                return true
            }
        }
        for (alias in otherAliases) {
            val installed = certificateForAlias(alias) ?: continue
            if (matchesCaCertificate(installed, caCertificate)) {
                return true
            }
        }
        return false
    }

    private fun matchesCaCertificate(installed: X509Certificate, caCertificate: X509Certificate): Boolean =
        installed.issuerX500Principal == caCertificate.subjectX500Principal &&
            installed.publicKey == caCertificate.publicKey

    fun startEngine(
        tunFd: Long,
        config: SnirectEngineConfig,
        callbacks: SnirectEngineCallbacks,
        onEngineEvent: (EngineEvent) -> Unit
    ) {
        requireInitialized()
        Core.startEngine(
            tunFd,
            json.encodeToString(config.toCoreConfig()),
            EngineCallbacksAdapter(callbacks, onEngineEvent)
        )
    }

    fun startProxyEngine(
        config: SnirectEngineConfig,
        callbacks: SnirectEngineCallbacks,
        onEngineEvent: (EngineEvent) -> Unit
    ) {
        requireInitialized()
        Core.startProxyEngine(
            json.encodeToString(config.toCoreConfig()),
            EngineCallbacksAdapter(callbacks, onEngineEvent)
        )
    }

    fun stopEngine() {
        requireInitialized()
        Core.stopEngine()
    }

    fun onLightSleep() {
        requireInitialized()
        Core.onLightSleep()
    }

    fun onSleep() {
        requireInitialized()
        Core.onSleep()
    }

    fun onWake() {
        requireInitialized()
        Core.onWake()
    }

    fun onNetworkChange() {
        requireInitialized()
        Core.onNetworkChange()
    }

    fun checkUpdate(current: String): AppUpdate {
        val info = Core.checkUpdate(current)
            ?: throw IllegalStateException("core returned null update info")
        return AppUpdate(
            current = info.current.orEmpty(),
            latest = info.latest.orEmpty(),
            newer = info.newer,
            url = info.url.orEmpty(),
            notes = info.notes.orEmpty()
        )
    }

    fun probeDns(config: SnirectEngineConfig): DnsProbeSummary {
        requireInitialized()
        val raw = Core.probeDNS(json.encodeToString(config.toCoreConfig())).orEmpty()
        if (raw.isBlank()) {
            return DnsProbeSummary(ok = false, error = "empty response from core")
        }
        return json.decodeFromString(DnsProbeSummary.serializer(), raw)
    }

    fun testHost(host: String, config: SnirectEngineConfig): HostTestResult {
        requireInitialized()
        val raw = Core.testHost(host, json.encodeToString(config.toCoreConfig())).orEmpty()
        if (raw.isBlank()) {
            return HostTestResult(host = host, ok = false)
        }
        return json.decodeFromString(HostTestResult.serializer(), raw)
    }

    fun exportDiagnostics(
        config: SnirectEngineConfig,
        caInstalled: Boolean,
        appVersion: String,
        recentLogs: String
    ): DiagnosticExportResult {
        requireInitialized()
        val raw = Core.exportDiagnostics(
            json.encodeToString(config.toCoreConfig()),
            caInstalled,
            appVersion,
            recentLogs
        ).orEmpty()
        if (raw.isBlank()) {
            return DiagnosticExportResult(ok = false, error = "empty response from core")
        }
        return json.decodeFromString(DiagnosticExportResult.serializer(), raw)
    }

    fun reloadRules(
        customRulesJson: String? = null,
        excludeDomains: List<String>? = null,
        customRulesPath: String? = null
    ) {
        requireInitialized()
        val payload = buildJsonObject {
            if (customRulesPath != null) put("custom_rules_path", customRulesPath)
            if (customRulesJson != null) put("custom_rules_json", customRulesJson)
            if (excludeDomains != null) {
                putJsonArray("exclude_domains") {
                    excludeDomains.forEach { add(JsonPrimitive(it)) }
                }
            }
        }.toString()
        Core.reloadRules(payload)
    }

    fun syncUpstreamRules(urls: List<String> = emptyList()): RuleSyncInfo {
        requireInitialized()
        val urlsJson = if (urls.isEmpty()) "" else json.encodeToString(urls)
        val info = Core.syncUpstreamRules(urlsJson)
            ?: throw IllegalStateException("core returned null rule sync info")
        return RuleSyncInfo(
            sourceUrl = info.sourceURL.orEmpty(),
            hostsCount = info.hostsCount.toInt(),
            alterCount = info.alterCount.toInt(),
            changed = info.changed
        )
    }

    fun resetUpstreamRules() {
        requireInitialized()
        Core.resetUpstreamRules()
    }

    internal fun requireInitialized() {
        check(initializedDataDir != null) {
            "SnirectClient has not been initialized. Create it via SnirectClient.from(context) or SnirectClient.fromDataDir(dataDir)."
        }
    }

    /**
     * Adapts the app-facing [SnirectEngineCallbacks] to the generated gomobile
     * [EngineCallbacks] interface. Log lines and socket protection go straight
     * to the delegate; the engine lifecycle callbacks additionally feed the
     * client's state machine via [onEngineEvent].
     */
    private class EngineCallbacksAdapter(
        private val delegate: SnirectEngineCallbacks,
        private val onEngineEvent: (EngineEvent) -> Unit
    ) : EngineCallbacks {
        override fun onStatusChanged(status: String?) {
            delegate.onStatusChanged(status)
        }

        override fun protect(fd: Long): Boolean = delegate.protect(fd)

        override fun onEngineStarted() {
            onEngineEvent(EngineEvent.Started)
            delegate.onEngineStarted()
        }

        override fun onEngineError(reason: String) {
            onEngineEvent(EngineEvent.Error(reason))
            delegate.onEngineError(reason)
        }

        override fun onEngineStopped(reason: String) {
            onEngineEvent(EngineEvent.Stopped(reason))
            delegate.onEngineStopped(reason)
        }

        override fun onCertRejected(payload: String?) {
            if (payload != null) delegate.onCertRejected(payload)
        }
    }

    private fun SnirectEngineConfig.toCoreConfig(): CoreConfig = CoreConfig(
        nameservers = nameservers,
        bootstrapDns = bootstrapDns,
        checkHostname = checkHostname,
        mtu = mtu,
        enableIpv6 = enableIpv6,
        logLevel = logLevel,
        proxyAddress = proxyAddress,
        proxyPort = proxyPort,
        customRulesPath = customRulesPath.takeIf { it.isNotBlank() },
        customRulesJson = customRulesJson.takeIf { it.isNotBlank() },
        excludeDomains = excludeDomains.takeIf { it.isNotEmpty() },
        ruleUpdateUrls = ruleUpdateUrls.takeIf { it.isNotEmpty() }
    )
}
