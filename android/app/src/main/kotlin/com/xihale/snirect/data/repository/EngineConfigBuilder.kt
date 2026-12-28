package com.xihale.snirect.data.repository

import com.xihale.snirect.ktlib.SnirectEngineConfig

/**
 * Shared builder for assembling [SnirectEngineConfig] across VPN Mode,
 * Standalone Proxy Mode, and Diagnostics so common resolver, logging,
 * IPv6, and rule fields stay in sync.
 */
object EngineConfigBuilder {

    /**
     * Reads a single atomic [ConfigSnapshot] from [repository] and builds a
     * [SnirectEngineConfig] with optional mode-specific overrides.
     */
    suspend fun fromRepository(
        repository: ConfigRepository,
        mtu: Int? = null,
        proxyAddress: String? = null,
        proxyPort: Int? = null
    ): SnirectEngineConfig = fromSnapshot(
        snapshot = repository.readConfigSnapshot(),
        mtu = mtu,
        proxyAddress = proxyAddress,
        proxyPort = proxyPort
    )

    /**
     * Builds a [SnirectEngineConfig] from an already-loaded [ConfigSnapshot]
     * with optional mode-specific overrides (avoiding extra DataStore reads
     * when the caller already loaded the snapshot for mode-specific setup).
     */
    fun fromSnapshot(
        snapshot: ConfigSnapshot,
        mtu: Int? = null,
        proxyAddress: String? = null,
        proxyPort: Int? = null
    ): SnirectEngineConfig = build(
        nameservers = snapshot.nameservers,
        bootstrapDns = snapshot.bootstrapDns,
        checkHostname = snapshot.checkHostname,
        ipv6Mode = snapshot.ipv6Mode,
        logLevel = snapshot.logLevel,
        customRulesJson = snapshot.customRulesJson,
        excludeDomains = snapshot.excludeDomains,
        ruleUpdateUrls = snapshot.ruleUpdateUrls,
        mtu = mtu,
        proxyAddress = proxyAddress,
        proxyPort = proxyPort
    )

    /**
     * Single source of truth for mapping common Android configuration fields
     * and optional mode-specific inputs into [SnirectEngineConfig].
     */
    fun build(
        nameservers: List<String>,
        bootstrapDns: List<String>,
        checkHostname: Boolean,
        ipv6Mode: Int,
        logLevel: String,
        customRulesJson: String = "",
        excludeDomains: List<String> = emptyList(),
        ruleUpdateUrls: List<String> = emptyList(),
        mtu: Int? = null,
        proxyAddress: String? = null,
        proxyPort: Int? = null
    ): SnirectEngineConfig {
        val builder = SnirectEngineConfig.Builder()
            .nameservers(nameservers)
            .bootstrapDns(bootstrapDns)
            .checkHostname(checkHostname)
            .enableIpv6(ipv6Mode == ConfigRepository.IPV6_MODE_FULL_V6)
            .logLevel(logLevel)
            .customRulesJson(customRulesJson)
            .excludeDomains(excludeDomains)
            .ruleUpdateUrls(ruleUpdateUrls)

        if (mtu != null) {
            builder.mtu(mtu)
        }
        if (proxyAddress != null) {
            builder.proxyAddress(proxyAddress)
        }
        if (proxyPort != null) {
            builder.proxyPort(proxyPort)
        }

        return builder.build()
    }
}
