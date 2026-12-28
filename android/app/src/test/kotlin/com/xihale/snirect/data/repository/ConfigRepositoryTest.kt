package com.xihale.snirect.data.repository

import android.content.Context
import androidx.datastore.preferences.core.edit
import com.xihale.snirect.service.VpnStatusManager
import kotlinx.coroutines.flow.first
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
class ConfigRepositoryTest {

    private lateinit var context: Context
    private lateinit var repository: ConfigRepository

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        runBlocking {
            context.dataStore.edit { it.clear() }
        }
        VpnStatusManager.resetForTest()
        VpnStatusManager.onRunning()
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
    fun writingDefaultValues_doesNotMarkPendingChanges() = runTest {
        repository.setNameservers(ConfigRepository.DEFAULT_NAMESERVERS.split(","))
        repository.setBootstrapDns(ConfigRepository.DEFAULT_BOOTSTRAP_DNS.split(","))
        repository.setCheckHostname(true)
        repository.setMtu(1500)
        repository.setLogLevel("info")
        repository.setFilterMode(ConfigRepository.FILTER_MODE_NONE)
        repository.setWhitelistPackages(emptySet())
        repository.setAutoExcludedPackages(emptySet())
        repository.setBypassLan(true)
        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_EXCLUDE_V6)
        repository.setRunMode(ConfigRepository.MODE_VPN)
        repository.setProxyHost(ConfigRepository.DEFAULT_PROXY_HOST)
        repository.setProxyPort(ConfigRepository.DEFAULT_PROXY_PORT)

        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun updatePreferenceSetters_persistChangesAndMarkPendingOnlyWhenValueDiffers() = runTest {
        repository.setNameservers(listOf("https://1.1.1.1/dns-query"))
        assertEquals(listOf("https://1.1.1.1/dns-query"), repository.nameservers.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setNameservers(listOf("https://1.1.1.1/dns-query"))
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setBootstrapDns(listOf("tls://1.1.1.1"))
        assertEquals(listOf("tls://1.1.1.1"), repository.bootstrapDns.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setBootstrapDns(listOf("tls://1.1.1.1"))
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setCheckHostname(false)
        assertEquals(false, repository.checkHostname.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setCheckHostname(false)
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setMtu(1400)
        assertEquals(1400, repository.mtu.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setMtu(1400)
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setLogLevel("debug")
        assertEquals("debug", repository.logLevel.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setLogLevel("debug")
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setFilterMode(ConfigRepository.FILTER_MODE_WHITELIST)
        assertEquals(ConfigRepository.FILTER_MODE_WHITELIST, repository.filterMode.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setFilterMode(ConfigRepository.FILTER_MODE_WHITELIST)
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setBypassLan(false)
        assertEquals(false, repository.bypassLan.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setBypassLan(false)
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setRunMode(ConfigRepository.MODE_PROXY)
        assertEquals(ConfigRepository.MODE_PROXY, repository.runMode.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setRunMode(ConfigRepository.MODE_PROXY)
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setProxyHost("0.0.0.0")
        assertEquals("0.0.0.0", repository.proxyHost.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setProxyHost("0.0.0.0")
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setProxyPort(8888)
        assertEquals(8888, repository.proxyPort.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.clearPendingChanges()
        repository.setProxyPort(8888)
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun updateWhileVpnDisconnected_persistsWithoutMarkingPendingChanges() = runTest {
        VpnStatusManager.onDisconnected()

        repository.setMtu(1280)

        assertEquals(1280, repository.mtu.first())
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun setWhitelistPackages_comparesAsSetIgnoringOrderAndBlankEntries() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_WHITELIST_PACKAGES] = "com.alpha,,com.beta,"
        }

        repository.setWhitelistPackages(linkedSetOf("com.beta", "com.alpha"))
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setWhitelistPackages(setOf("com.alpha", "com.beta", "com.gamma"))
        assertEquals(setOf("com.alpha", "com.beta", "com.gamma"), repository.whitelistPackages.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.clearPendingChanges()
        repository.setWhitelistPackages(linkedSetOf("com.gamma", "com.alpha", "com.beta"))
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun setAutoExcludedPackages_comparesAsSetAndTracksChanges() = runTest {
        repository.setAutoExcludedPackages(setOf("com.one", "com.two"))
        assertEquals(setOf("com.one", "com.two"), repository.autoExcludedPackages.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.clearPendingChanges()
        repository.setAutoExcludedPackages(linkedSetOf("com.two", "com.one"))
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        repository.setAutoExcludedPackages(emptySet())
        assertEquals(emptySet<String>(), repository.autoExcludedPackages.first())
        assertTrue(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun setIpv6Mode_migratesLegacyBlockKeyWithoutPendingChangesWhenModeUnchanged() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_BLOCK_IPV6] = true
            prefs[ConfigRepository.KEY_ENABLE_IPV6] = false
        }

        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_ONLY_V4)

        val stored = context.dataStore.data.first()
        assertEquals(ConfigRepository.IPV6_MODE_ONLY_V4, stored[ConfigRepository.KEY_IPV6_MODE])
        assertFalse(stored.contains(ConfigRepository.KEY_BLOCK_IPV6))
        assertFalse(stored.contains(ConfigRepository.KEY_ENABLE_IPV6))
        assertEquals(ConfigRepository.IPV6_MODE_ONLY_V4, repository.ipv6Mode.first())
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun setIpv6Mode_migratesLegacyEnableKeyWithoutPendingChangesWhenModeUnchanged() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_ENABLE_IPV6] = true
        }

        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_FULL_V6)

        val stored = context.dataStore.data.first()
        assertEquals(ConfigRepository.IPV6_MODE_FULL_V6, stored[ConfigRepository.KEY_IPV6_MODE])
        assertFalse(stored.contains(ConfigRepository.KEY_BLOCK_IPV6))
        assertFalse(stored.contains(ConfigRepository.KEY_ENABLE_IPV6))
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun setIpv6Mode_migratesLegacyKeysAndMarksPendingChangesWhenModeChanges() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_BLOCK_IPV6] = true
            prefs[ConfigRepository.KEY_ENABLE_IPV6] = false
        }

        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_FULL_V6)

        val stored = context.dataStore.data.first()
        assertEquals(ConfigRepository.IPV6_MODE_FULL_V6, stored[ConfigRepository.KEY_IPV6_MODE])
        assertFalse(stored.contains(ConfigRepository.KEY_BLOCK_IPV6))
        assertFalse(stored.contains(ConfigRepository.KEY_ENABLE_IPV6))
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.clearPendingChanges()
        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_FULL_V6)
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun nonRestartSetters_persistWithoutMarkingPendingChanges() = runTest {
        repository.setActivateOnStartup(false)
        repository.setActivateOnBoot(true)
        repository.setSkipCertCheck(true)
        repository.setLanguage("zh")
        repository.setAutoBlacklistEnabled(true)
        repository.setAutoUpdateCheck(false)
        repository.setUpdateCheckInterval(ConfigRepository.UPDATE_INTERVAL_WEEKLY)
        repository.setLastUpdateCheck(123456789L)

        assertEquals(false, repository.activateOnStartup.first())
        assertEquals(true, repository.activateOnBoot.first())
        assertEquals(true, repository.skipCertCheck.first())
        assertEquals("zh", repository.language.first())
        assertEquals(true, repository.autoBlacklistEnabled.first())
        assertEquals(false, repository.autoUpdateCheck.first())
        assertEquals(ConfigRepository.UPDATE_INTERVAL_WEEKLY, repository.updateCheckInterval.first())
        assertEquals(123456789L, repository.lastUpdateCheck.first())
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun readConfigSnapshot_returnsExactDefaultsOnEmptyStore() = runTest {
        val snapshot = repository.readConfigSnapshot()

        assertEquals(
            ConfigRepository.DEFAULT_NAMESERVERS.split(",").filter { it.isNotBlank() },
            snapshot.nameservers
        )
        assertEquals(
            ConfigRepository.DEFAULT_BOOTSTRAP_DNS.split(",").filter { it.isNotBlank() },
            snapshot.bootstrapDns
        )
        assertTrue(snapshot.checkHostname)
        assertEquals(1500, snapshot.mtu)
        assertEquals("info", snapshot.logLevel)
        assertTrue(snapshot.activateOnStartup)
        assertFalse(snapshot.activateOnBoot)
        assertFalse(snapshot.skipCertCheck)
        assertEquals(ConfigRepository.LANGUAGE_SYSTEM, snapshot.language)
        assertEquals(ConfigRepository.FILTER_MODE_NONE, snapshot.filterMode)
        assertEquals(emptySet<String>(), snapshot.whitelistPackages)
        assertFalse(snapshot.autoBlacklistEnabled)
        assertEquals(emptySet<String>(), snapshot.autoExcludedPackages)
        assertTrue(snapshot.bypassLan)
        assertEquals(ConfigRepository.IPV6_MODE_EXCLUDE_V6, snapshot.ipv6Mode)
        assertTrue(snapshot.autoUpdateCheck)
        assertEquals(ConfigRepository.UPDATE_INTERVAL_DAILY, snapshot.updateCheckInterval)
        assertEquals(0L, snapshot.lastUpdateCheck)
        assertEquals(ConfigRepository.MODE_VPN, snapshot.runMode)
        assertEquals(ConfigRepository.DEFAULT_PROXY_HOST, snapshot.proxyHost)
        assertEquals(ConfigRepository.DEFAULT_PROXY_PORT, snapshot.proxyPort)
        assertEquals("", snapshot.customRulesJson)
        assertEquals(emptyList<String>(), snapshot.excludeDomains)
        assertEquals(emptyList<String>(), snapshot.ruleUpdateUrls)
    }

    @Test
    fun readConfigSnapshot_decodesLegacyIpv6KeysWithExactPrecedence() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_BLOCK_IPV6] = true
            prefs[ConfigRepository.KEY_ENABLE_IPV6] = true
        }
        assertEquals(ConfigRepository.IPV6_MODE_ONLY_V4, repository.readConfigSnapshot().ipv6Mode)
        assertEquals(repository.ipv6Mode.first(), repository.readConfigSnapshot().ipv6Mode)

        context.dataStore.edit { prefs ->
            prefs.clear()
            prefs[ConfigRepository.KEY_ENABLE_IPV6] = true
        }
        assertEquals(ConfigRepository.IPV6_MODE_FULL_V6, repository.readConfigSnapshot().ipv6Mode)
        assertEquals(repository.ipv6Mode.first(), repository.readConfigSnapshot().ipv6Mode)

        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_IPV6_MODE] = ConfigRepository.IPV6_MODE_EXCLUDE_V6
            prefs[ConfigRepository.KEY_BLOCK_IPV6] = true
        }
        assertEquals(ConfigRepository.IPV6_MODE_EXCLUDE_V6, repository.readConfigSnapshot().ipv6Mode)
        assertEquals(repository.ipv6Mode.first(), repository.readConfigSnapshot().ipv6Mode)
    }

    @Test
    fun readConfigSnapshot_matchesEveryPerKeyFlowValueIncludingTrimmingAndBlankFallbacks() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_NAMESERVERS] = "https://1.1.1.1/dns-query,,tls://8.8.8.8,"
            prefs[ConfigRepository.KEY_BOOTSTRAP_DNS] = "tls://1.1.1.1,,"
            prefs[ConfigRepository.KEY_CHECK_HOSTNAME] = false
            prefs[ConfigRepository.KEY_MTU] = 1420
            prefs[ConfigRepository.KEY_LOG_LEVEL] = "debug"
            prefs[ConfigRepository.KEY_ACTIVATE_ON_STARTUP] = false
            prefs[ConfigRepository.KEY_ACTIVATE_ON_BOOT] = true
            prefs[ConfigRepository.KEY_SKIP_CERT_CHECK] = true
            prefs[ConfigRepository.KEY_LANGUAGE] = "zh"
            prefs[ConfigRepository.KEY_FILTER_MODE] = ConfigRepository.FILTER_MODE_BLACKLIST
            prefs[ConfigRepository.KEY_WHITELIST_PACKAGES] = "com.alpha,,com.beta,"
            prefs[ConfigRepository.KEY_AUTO_BLACKLIST_ENABLED] = true
            prefs[ConfigRepository.KEY_AUTO_EXCLUDED_PACKAGES] = "com.pinned,,com.other"
            prefs[ConfigRepository.KEY_BYPASS_LAN] = false
            prefs[ConfigRepository.KEY_IPV6_MODE] = ConfigRepository.IPV6_MODE_FULL_V6
            prefs[ConfigRepository.KEY_AUTO_UPDATE_CHECK] = false
            prefs[ConfigRepository.KEY_UPDATE_CHECK_INTERVAL] = ConfigRepository.UPDATE_INTERVAL_WEEKLY
            prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] = 987654321L
            prefs[ConfigRepository.KEY_RUN_MODE] = ConfigRepository.MODE_PROXY
            prefs[ConfigRepository.KEY_PROXY_HOST] = "   "
            prefs[ConfigRepository.KEY_PROXY_PORT] = 9090
            prefs[ConfigRepository.KEY_CUSTOM_RULES_JSON] = """{"hosts":{"a.test":"1.2.3.4"}}"""
            prefs[ConfigRepository.KEY_EXCLUDE_DOMAINS] = " example.com , , *.pinned.test "
            prefs[ConfigRepository.KEY_RULE_UPDATE_URLS] = " https://a.test/rules.json \n\n https://b.test/rules.json "
        }

        val snapshot = repository.readConfigSnapshot()

        assertEquals(repository.nameservers.first(), snapshot.nameservers)
        assertEquals(repository.bootstrapDns.first(), snapshot.bootstrapDns)
        assertEquals(repository.checkHostname.first(), snapshot.checkHostname)
        assertEquals(repository.mtu.first(), snapshot.mtu)
        assertEquals(repository.logLevel.first(), snapshot.logLevel)
        assertEquals(repository.activateOnStartup.first(), snapshot.activateOnStartup)
        assertEquals(repository.activateOnBoot.first(), snapshot.activateOnBoot)
        assertEquals(repository.skipCertCheck.first(), snapshot.skipCertCheck)
        assertEquals(repository.language.first(), snapshot.language)
        assertEquals(repository.filterMode.first(), snapshot.filterMode)
        assertEquals(repository.whitelistPackages.first(), snapshot.whitelistPackages)
        assertEquals(repository.autoBlacklistEnabled.first(), snapshot.autoBlacklistEnabled)
        assertEquals(repository.autoExcludedPackages.first(), snapshot.autoExcludedPackages)
        assertEquals(repository.bypassLan.first(), snapshot.bypassLan)
        assertEquals(repository.ipv6Mode.first(), snapshot.ipv6Mode)
        assertEquals(repository.autoUpdateCheck.first(), snapshot.autoUpdateCheck)
        assertEquals(repository.updateCheckInterval.first(), snapshot.updateCheckInterval)
        assertEquals(repository.lastUpdateCheck.first(), snapshot.lastUpdateCheck)
        assertEquals(repository.runMode.first(), snapshot.runMode)
        assertEquals(ConfigRepository.DEFAULT_PROXY_HOST, snapshot.proxyHost)
        assertEquals(repository.proxyHost.first(), snapshot.proxyHost)
        assertEquals(repository.proxyPort.first(), snapshot.proxyPort)
        assertEquals(repository.customRulesJson.first(), snapshot.customRulesJson)
        assertEquals(repository.excludeDomains.first(), snapshot.excludeDomains)
        assertEquals(repository.ruleUpdateUrls.first(), snapshot.ruleUpdateUrls)
    }

    @Test
    fun readConfigSnapshot_executesSingleDataStoreReadComparedToSequentialBaseline() = runTest {
        val countingStore = CountingDataStore(context.dataStore)
        val countingRepo = ConfigRepository(countingStore)

        // Warm DataStore cache before measuring.
        countingRepo.readConfigSnapshot()

        val iterations = 100
        countingStore.readCount.set(0)
        val baselineStartNs = System.nanoTime()
        repeat(iterations) {
            countingRepo.nameservers.first()
            countingRepo.bootstrapDns.first()
            countingRepo.checkHostname.first()
            countingRepo.mtu.first()
            countingRepo.ipv6Mode.first()
            countingRepo.logLevel.first()
            countingRepo.filterMode.first()
            countingRepo.whitelistPackages.first()
            countingRepo.autoExcludedPackages.first()
            countingRepo.bypassLan.first()
            countingRepo.customRulesJson.first()
            countingRepo.excludeDomains.first()
            countingRepo.ruleUpdateUrls.first()
        }
        val baselineElapsedNs = System.nanoTime() - baselineStartNs
        val baselineReadsPerLoad = countingStore.readCount.get() / iterations

        countingStore.readCount.set(0)
        val snapshotStartNs = System.nanoTime()
        repeat(iterations) {
            countingRepo.readConfigSnapshot()
        }
        val snapshotElapsedNs = System.nanoTime() - snapshotStartNs
        val snapshotReadsPerLoad = countingStore.readCount.get() / iterations

        println(
            "ConfigRepository benchmark ($iterations iters): " +
                "baseline=$baselineReadsPerLoad reads/load (${baselineElapsedNs / 1_000_000.0} ms), " +
                "snapshot=$snapshotReadsPerLoad read/load (${snapshotElapsedNs / 1_000_000.0} ms)"
        )

        assertEquals(13, baselineReadsPerLoad)
        assertEquals(1, snapshotReadsPerLoad)
    }
}
