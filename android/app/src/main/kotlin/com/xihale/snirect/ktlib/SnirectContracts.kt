package com.xihale.snirect.ktlib

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Kotlin-side engine state — the single source of truth for the UI.
 *
 * The gomobile engine reports its lifecycle through the three callbacks
 * (`onEngineStarted` / `onEngineError` / `onEngineStopped`); [SnirectClient]
 * maps them onto this state and exposes it as a [kotlinx.coroutines.flow.StateFlow].
 *
 * Transitions:
 * - `Idle -> Starting -> Running` on a successful start;
 * - `Starting -> Failed` on startup failure, `Running -> Failed` on runtime death;
 * - `Running -> Stopped` on an explicit [SnirectClient.stopEngine].
 *
 * [Failed] is terminal: only the next user-initiated [SnirectClient.startEngine]
 * (which moves the state back to [Starting]) resets it.
 */
sealed interface EngineState {
    /** No engine has been started in this process yet. */
    data object Idle : EngineState

    /** `startEngine` has been issued; the core is still initializing. */
    data object Starting : EngineState

    /** The whole engine is ready (proxy listening, TUN bridged). */
    data object Running : EngineState

    /** Startup failed, or the engine died at runtime. Terminal until the next start. */
    data class Failed(val reason: String) : EngineState

    /** A running engine was stopped explicitly and shut down cleanly. */
    data class Stopped(val reason: String) : EngineState
}

/** Result of [SnirectClient.checkUpdate]. */
data class AppUpdate(
    val current: String,
    val latest: String,
    val newer: Boolean,
    val url: String,
    val notes: String,
)

/** Result of [SnirectClient.syncUpstreamRules]. */
data class RuleSyncInfo(
    val sourceUrl: String,
    val hostsCount: Int,
    val alterCount: Int,
    val changed: Boolean,
)

data class SnirectEngineConfig(
    val nameservers: List<String> = emptyList(),
    val bootstrapDns: List<String> = emptyList(),
    val checkHostname: Boolean = false,
    val mtu: Int = 1500,
    val enableIpv6: Boolean = false,
    val logLevel: String = "info",
    val proxyAddress: String = "127.0.0.1",
    val proxyPort: Int = 8080,
    val customRulesPath: String = "",
    val customRulesJson: String = "",
    val excludeDomains: List<String> = emptyList(),
    val ruleUpdateUrls: List<String> = emptyList(),
) {
    class Builder {
        private var nameservers: List<String> = emptyList()
        private var bootstrapDns: List<String> = emptyList()
        private var checkHostname: Boolean = false
        private var mtu: Int = 1500
        private var enableIpv6: Boolean = false
        private var logLevel: String = "info"
        private var proxyAddress: String = "127.0.0.1"
        private var proxyPort: Int = 8080
        private var customRulesPath: String = ""
        private var customRulesJson: String = ""
        private var excludeDomains: List<String> = emptyList()
        private var ruleUpdateUrls: List<String> = emptyList()

        fun nameservers(value: List<String>) = apply { nameservers = value }

        fun bootstrapDns(value: List<String>) = apply { bootstrapDns = value }

        fun checkHostname(value: Boolean) = apply { checkHostname = value }

        fun mtu(value: Int) = apply { mtu = value }

        fun enableIpv6(value: Boolean) = apply { enableIpv6 = value }

        fun logLevel(value: String) = apply { logLevel = value }

        fun proxyAddress(value: String) = apply { proxyAddress = value }

        fun proxyPort(value: Int) = apply { proxyPort = value }
        fun customRulesPath(value: String) = apply { customRulesPath = value }

        fun customRulesJson(value: String) = apply { customRulesJson = value }

        fun excludeDomains(value: List<String>) = apply { excludeDomains = value }

        fun ruleUpdateUrls(value: List<String>) = apply { ruleUpdateUrls = value }

        fun build(): SnirectEngineConfig = SnirectEngineConfig(
            nameservers = nameservers,
            bootstrapDns = bootstrapDns,
            checkHostname = checkHostname,
            mtu = mtu,
            enableIpv6 = enableIpv6,
            logLevel = logLevel,
            proxyAddress = proxyAddress,
            proxyPort = proxyPort,
            customRulesPath = customRulesPath,
            customRulesJson = customRulesJson,
            excludeDomains = excludeDomains,
            ruleUpdateUrls = ruleUpdateUrls,
        )
    }
}

@Serializable
data class DnsProbeResult(
    @SerialName("upstream") val upstream: String = "",
    @SerialName("scheme") val scheme: String = "",
    @SerialName("ok") val ok: Boolean = false,
    @SerialName("duration_ms") val durationMs: Long = 0,
    @SerialName("addresses") val addresses: List<String> = emptyList(),
    @SerialName("category") val category: String = "",
    @SerialName("error") val error: String = "",
    @SerialName("hint") val hint: String = "",
)

@Serializable
data class DnsProbeSummary(
    @SerialName("probe_host") val probeHost: String = "",
    @SerialName("ok") val ok: Boolean = false,
    @SerialName("results") val results: List<DnsProbeResult> = emptyList(),
    @SerialName("error") val error: String = "",
)

@Serializable
data class DiagnosticStageResult(
    @SerialName("name") val name: String = "",
    @SerialName("ok") val ok: Boolean = false,
    @SerialName("skipped") val skipped: Boolean = false,
    @SerialName("duration_ms") val durationMs: Long = 0,
    @SerialName("category") val category: String = "",
    @SerialName("detail") val detail: String = "",
    @SerialName("error") val error: String = "",
    @SerialName("hint") val hint: String = "",
)

@Serializable
data class HostTestResult(
    @SerialName("host") val host: String = "",
    @SerialName("port") val port: String = "443",
    @SerialName("ok") val ok: Boolean = false,
    @SerialName("sni_action") val sniAction: String = "",
    @SerialName("effective_sni") val effectiveSni: String = "",
    @SerialName("cert_policy") val certPolicy: String = "",
    @SerialName("resolved_ip") val resolvedIp: String = "",
    @SerialName("dns_source") val dnsSource: String = "",
    @SerialName("tls_version") val tlsVersion: String = "",
    @SerialName("alpn") val alpn: String = "",
    @SerialName("total_duration_ms") val totalDurationMs: Long = 0,
    @SerialName("stages") val stages: List<DiagnosticStageResult> = emptyList(),
)

@Serializable
data class DiagnosticExportResult(
    @SerialName("ok") val ok: Boolean = false,
    @SerialName("text") val text: String = "",
    @SerialName("error") val error: String = "",
)
