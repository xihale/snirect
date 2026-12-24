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
}
