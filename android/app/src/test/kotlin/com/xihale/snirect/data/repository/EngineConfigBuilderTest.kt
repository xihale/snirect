package com.xihale.snirect.data.repository

import android.content.Context
import androidx.datastore.preferences.core.edit
import com.xihale.snirect.ktlib.SnirectEngineConfig
import com.xihale.snirect.service.VpnStatusManager
import com.xihale.snirect.ui.screens.buildDiagnosticsEngineConfig
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class EngineConfigBuilderTest {

    private lateinit var context: Context
    private lateinit var repository: ConfigRepository

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        runBlocking {
            context.dataStore.edit { it.clear() }
        }
        VpnStatusManager.resetForTest()
        repository = ConfigRepository(context)
    }

    @After
    fun tearDown() {
        runBlocking {
            context.dataStore.edit { it.clear() }
        }
        VpnStatusManager.resetForTest()
    }

    @Test
    fun fromRepository_returnsDefaultsAndPerformsSingleDataStoreRead() = runTest {
        val countingStore = CountingDataStore(context.dataStore)
        val countingRepo = ConfigRepository(countingStore)
        countingStore.readCount.set(0)

        val config = EngineConfigBuilder.fromRepository(countingRepo)

        assertEquals(1, countingStore.readCount.get())
        assertEquals(
            ConfigRepository.DEFAULT_NAMESERVERS.split(",").filter { it.isNotBlank() },
            config.nameservers
        )
        assertEquals(
            ConfigRepository.DEFAULT_BOOTSTRAP_DNS.split(",").filter { it.isNotBlank() },
            config.bootstrapDns
        )
        assertTrue(config.checkHostname)
        assertFalse(config.enableIpv6)
        assertEquals(1500, config.mtu)
        assertEquals("info", config.logLevel)
        assertEquals(ConfigRepository.DEFAULT_PROXY_HOST, config.proxyAddress)
        assertEquals(ConfigRepository.DEFAULT_PROXY_PORT, config.proxyPort)
        assertEquals("", config.customRulesJson)
        assertEquals(emptyList<String>(), config.excludeDomains)
        assertEquals(emptyList<String>(), config.ruleUpdateUrls)
    }

    @Test
    fun build_mapsIpv6ModesCorrectly() {
        val onlyV4 = EngineConfigBuilder.build(
            nameservers = emptyList(),
            bootstrapDns = emptyList(),
            checkHostname = true,
            ipv6Mode = ConfigRepository.IPV6_MODE_ONLY_V4,
            logLevel = "info"
        )
        val excludeV6 = EngineConfigBuilder.build(
            nameservers = emptyList(),
            bootstrapDns = emptyList(),
            checkHostname = true,
            ipv6Mode = ConfigRepository.IPV6_MODE_EXCLUDE_V6,
            logLevel = "info"
        )
        val fullV6 = EngineConfigBuilder.build(
            nameservers = emptyList(),
            bootstrapDns = emptyList(),
            checkHostname = true,
            ipv6Mode = ConfigRepository.IPV6_MODE_FULL_V6,
            logLevel = "info"
        )

        assertFalse(onlyV4.enableIpv6)
        assertFalse(excludeV6.enableIpv6)
        assertTrue(fullV6.enableIpv6)
    }

    @Test
    fun fromRepository_forwardsCustomRulesExcludeDomainsRuleUpdateUrlsAndModeOverrides() = runTest {
        val customRules = """{"alter_hostname":{"example.com":"edge.example.com"}}"""
        val excluded = listOf("corp.internal", "lan.local")
        val updateUrls = listOf(
            "https://rules.example.com/primary.toml",
            "https://rules.example.com/fallback.toml"
        )

        repository.setNameservers(listOf("https://dns.example.com/dns-query"))
        repository.setBootstrapDns(listOf("tls://1.1.1.1"))
        repository.setCheckHostname(false)
        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_FULL_V6)
        repository.setLogLevel("debug")
        repository.setMtu(1420)
        repository.setCustomRulesJson(customRules)
        repository.setExcludeDomains(excluded)
        repository.setRuleUpdateUrls(updateUrls)

        val snapshot = repository.readConfigSnapshot()

        val vpnConfig = EngineConfigBuilder.fromSnapshot(snapshot = snapshot, mtu = snapshot.mtu)
        assertEquals(listOf("https://dns.example.com/dns-query"), vpnConfig.nameservers)
        assertEquals(listOf("tls://1.1.1.1"), vpnConfig.bootstrapDns)
        assertFalse(vpnConfig.checkHostname)
        assertTrue(vpnConfig.enableIpv6)
        assertEquals("debug", vpnConfig.logLevel)
        assertEquals(1420, vpnConfig.mtu)
        assertEquals(SnirectEngineConfig().proxyAddress, vpnConfig.proxyAddress)
        assertEquals(SnirectEngineConfig().proxyPort, vpnConfig.proxyPort)
        assertEquals(customRules, vpnConfig.customRulesJson)
        assertEquals(excluded, vpnConfig.excludeDomains)
        assertEquals(updateUrls, vpnConfig.ruleUpdateUrls)

        val proxyConfig = EngineConfigBuilder.fromSnapshot(
            snapshot = snapshot,
            proxyAddress = "0.0.0.0",
            proxyPort = 10808
        )
        assertEquals(vpnConfig.nameservers, proxyConfig.nameservers)
        assertEquals(vpnConfig.bootstrapDns, proxyConfig.bootstrapDns)
        assertEquals(vpnConfig.checkHostname, proxyConfig.checkHostname)
        assertEquals(vpnConfig.enableIpv6, proxyConfig.enableIpv6)
        assertEquals(vpnConfig.logLevel, proxyConfig.logLevel)
        assertEquals(vpnConfig.customRulesJson, proxyConfig.customRulesJson)
        assertEquals(vpnConfig.excludeDomains, proxyConfig.excludeDomains)
        assertEquals(vpnConfig.ruleUpdateUrls, proxyConfig.ruleUpdateUrls)
        assertEquals(SnirectEngineConfig().mtu, proxyConfig.mtu)
        assertEquals("0.0.0.0", proxyConfig.proxyAddress)
        assertEquals(10808, proxyConfig.proxyPort)

        val diagnosticsConfig = buildDiagnosticsEngineConfig(
            nameservers = snapshot.nameservers,
            bootstrapDns = snapshot.bootstrapDns,
            checkHostname = snapshot.checkHostname,
            ipv6Mode = snapshot.ipv6Mode,
            mtu = snapshot.mtu,
            logLevel = snapshot.logLevel,
            customRulesJson = snapshot.customRulesJson,
            excludeDomains = snapshot.excludeDomains,
            ruleUpdateUrls = snapshot.ruleUpdateUrls
        )
        assertEquals(vpnConfig, diagnosticsConfig)
        assertEquals(vpnConfig, EngineConfigBuilder.fromRepository(repository, mtu = snapshot.mtu))
    }
}
