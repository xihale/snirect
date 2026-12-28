package com.xihale.snirect.data.repository

import android.content.Context
import com.xihale.snirect.service.VpnStatusManager
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ConfigRepositoryBackupTest {

    private lateinit var repository: ConfigRepository

    @Before
    fun setUp() = runTest {
        val context: Context = RuntimeEnvironment.getApplication()
        repository = ConfigRepository(context)
        repository.resetToDefaults()
        repository.setLastUpdateCheck(0L)
        VpnStatusManager.resetForTest()
    }

    @After
    fun tearDown() = runTest {
        repository.resetToDefaults()
        VpnStatusManager.resetForTest()
    }

    @Test
    fun exportAndImport_roundTripsAndMarksPendingVpnChangesWhenRunning() = runTest {
        repository.setNameservers(listOf("https://dns.alidns.com/dns-query"))
        repository.setBootstrapDns(listOf("1.1.1.1"))
        repository.setCheckHostname(false)
        repository.setMtu(1400)
        repository.setLogLevel("debug")
        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_FULL_V6)
        repository.setBypassLan(false)
        repository.setFilterMode(ConfigRepository.FILTER_MODE_BLACKLIST)
        repository.setWhitelistPackages(setOf("com.example.one", "com.example.two"))
        repository.setAutoBlacklistEnabled(true)
        repository.setAutoExcludedPackages(setOf("com.pinned.app"))
        repository.setRunMode(ConfigRepository.MODE_PROXY)
        repository.setProxyHost("0.0.0.0")
        repository.setProxyPort(9090)
        repository.setLanguage("en")
        repository.setLastUpdateCheck(123456789L)

        val exported = repository.exportBackupJson()
        assertFalse(exported.contains("last_update_check"))

        repository.resetToDefaults()
        assertEquals(1500, repository.mtu.first())
        assertEquals(ConfigRepository.FILTER_MODE_NONE, repository.filterMode.first())
        assertTrue(repository.whitelistPackages.first().isEmpty())
        assertEquals(ConfigRepository.MODE_VPN, repository.runMode.first())
        assertEquals(ConfigRepository.DEFAULT_PROXY_HOST, repository.proxyHost.first())
        assertEquals(ConfigRepository.DEFAULT_PROXY_PORT, repository.proxyPort.first())
        assertEquals(123456789L, repository.lastUpdateCheck.first())

        VpnStatusManager.onRunning()
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        val result = repository.importBackupJson(exported)
        assertTrue(result.restoredGeneralSettings)
        assertTrue(result.restoredAppFilterLists)
        assertTrue(result.vpnSettingsChanged)
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        assertEquals(listOf("https://dns.alidns.com/dns-query"), repository.nameservers.first())
        assertEquals(listOf("1.1.1.1"), repository.bootstrapDns.first())
        assertEquals(false, repository.checkHostname.first())
        assertEquals(1400, repository.mtu.first())
        assertEquals("debug", repository.logLevel.first())
        assertEquals(ConfigRepository.IPV6_MODE_FULL_V6, repository.ipv6Mode.first())
        assertEquals(false, repository.bypassLan.first())
        assertEquals(ConfigRepository.FILTER_MODE_BLACKLIST, repository.filterMode.first())
        assertEquals(setOf("com.example.one", "com.example.two"), repository.whitelistPackages.first())
        assertEquals(true, repository.autoBlacklistEnabled.first())
        assertEquals(setOf("com.pinned.app"), repository.autoExcludedPackages.first())
        assertEquals(ConfigRepository.MODE_PROXY, repository.runMode.first())
        assertEquals("0.0.0.0", repository.proxyHost.first())
        assertEquals(9090, repository.proxyPort.first())
        assertEquals("en", repository.language.first())
    }

    @Test
    fun selectiveImport_restoresOnlyRequestedSection() = runTest {
        val backupJson = """
            {
              "schema_version": 1,
              "platform": "android",
              "shared": {
                "nameservers": ["tls://1.1.1.1"],
                "log_level": "error"
              },
              "android": {
                "mtu": 1380,
                "filter_mode": 1,
                "whitelist_packages": ["com.new.app"],
                "auto_blacklist_enabled": true,
                "auto_excluded_packages": ["com.auto.app"]
              }
            }
        """.trimIndent()

        // Seed existing filter lists and MTU
        repository.setMtu(1450)
        repository.setFilterMode(ConfigRepository.FILTER_MODE_BLACKLIST)
        repository.setWhitelistPackages(setOf("com.existing.app"))

        // Import general settings only -> app filter lists remain untouched
        val generalOnly = repository.importBackupJson(
            backupJson,
            BackupImportOptions(importGeneralSettings = true, importAppFilterLists = false)
        )
        assertTrue(generalOnly.restoredGeneralSettings)
        assertFalse(generalOnly.restoredAppFilterLists)
        assertEquals(1380, repository.mtu.first())
        assertEquals(listOf("tls://1.1.1.1"), repository.nameservers.first())
        assertEquals(ConfigRepository.FILTER_MODE_BLACKLIST, repository.filterMode.first())
        assertEquals(setOf("com.existing.app"), repository.whitelistPackages.first())

        // Reset MTU to 1450, then import app filters only -> MTU remains 1450
        repository.setMtu(1450)
        val filtersOnly = repository.importBackupJson(
            backupJson,
            BackupImportOptions(importGeneralSettings = false, importAppFilterLists = true)
        )
        assertFalse(filtersOnly.restoredGeneralSettings)
        assertTrue(filtersOnly.restoredAppFilterLists)
        assertEquals(1450, repository.mtu.first())
        assertEquals(ConfigRepository.FILTER_MODE_WHITELIST, repository.filterMode.first())
        assertEquals(setOf("com.new.app"), repository.whitelistPackages.first())
        assertEquals(true, repository.autoBlacklistEnabled.first())
        assertEquals(setOf("com.auto.app"), repository.autoExcludedPackages.first())
    }

    @Test
    fun failedImport_doesNotAlterExistingSettingsOrMarkPendingChanges() = runTest {
        repository.setMtu(1440)
        repository.setLogLevel("warn")
        VpnStatusManager.onRunning()
        VpnStatusManager.clearPendingChanges()

        val invalidBackup = """
            {
              "schema_version": 1,
              "shared": {
                "log_level": "debug"
              },
              "android": {
                "mtu": 99999
              }
            }
        """.trimIndent()

        try {
            repository.importBackupJson(invalidBackup)
            fail("Expected BackupValidationException")
        } catch (_: BackupValidationException) {
            // expected
        }

        assertEquals(1440, repository.mtu.first())
        assertEquals("warn", repository.logLevel.first())
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun resetToDefaults_marksPendingVpnChangesWhenRunningAndModified() = runTest {
        repository.setMtu(1420)
        VpnStatusManager.onRunning()
        VpnStatusManager.clearPendingChanges()

        val vpnChanged = repository.resetToDefaults()
        assertTrue(vpnChanged)
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        assertEquals(1500, repository.mtu.first())
    }

    @Test
    fun customRulesAndExcludes_persistRoundTripAndDoNotMarkPendingVpnChanges() = runTest {
        VpnStatusManager.onRunning()
        VpnStatusManager.clearPendingChanges()

        val rulesJson =
            """{"alter_hostname":{"*.example.com":"front.example.com"},""" +
                """"hosts":{"*.example.com":"104.18.0.1"}}"""
        repository.setCustomRulesJson(rulesJson)
        repository.setExcludeDomains(listOf("excluded.example.com", "*.pinned.test"))
        repository.setRuleUpdateUrls(listOf("https://mirror.example.com/rules.json"))
        repository.setLastRuleSyncMetadata(
            RuleSyncMetadata(
                syncedAtMs = 1700000000000L,
                sourceUrl = "https://mirror.example.com/rules.json",
                hostsCount = 120,
                alterCount = 340
            )
        )

        // Hot-reloaded rule changes must not trigger pending VPN restart banner.
        assertFalse(VpnStatusManager.hasPendingChanges.value)
        assertEquals(rulesJson, repository.customRulesJson.first())
        assertEquals(listOf("excluded.example.com", "*.pinned.test"), repository.excludeDomains.first())
        assertTrue(repository.lastRuleSyncMetadata.first().hasSynced)

        val exported = repository.exportBackupJson()

        // Factory reset clears custom rules, excluded domains, URLs, and sync metadata.
        repository.resetToDefaults()
        assertEquals("", repository.customRulesJson.first())
        assertTrue(repository.excludeDomains.first().isEmpty())
        assertTrue(repository.ruleUpdateUrls.first().isEmpty())
        assertFalse(repository.lastRuleSyncMetadata.first().hasSynced)

        // Re-import restores custom rules and excluded domains cleanly.
        val importResult = repository.importBackupJson(exported)
        assertTrue(importResult.restoredGeneralSettings)
        assertEquals(rulesJson, repository.customRulesJson.first())
        assertEquals(listOf("*.pinned.test", "excluded.example.com"), repository.excludeDomains.first())
        assertEquals(listOf("https://mirror.example.com/rules.json"), repository.ruleUpdateUrls.first())
    }

    @Test
    fun previewBackupJson_exposesRunModeProxyAndRuleCounts() = runTest {
        repository.setRunMode(ConfigRepository.MODE_PROXY)
        repository.setProxyHost("127.0.0.1")
        repository.setProxyPort(7890)
        repository.setCustomRulesJson(
            """{"alter_hostname":{"*.example.com":"front.example.com"}}"""
        )
        repository.setExcludeDomains(listOf("a.example.com", "b.example.com"))
        repository.setRuleUpdateUrls(listOf("https://mirror.example.com/rules.json"))

        val preview = repository.previewBackupJson(repository.exportBackupJson())
        assertEquals(ConfigRepository.MODE_PROXY, preview.runMode)
        assertEquals("127.0.0.1", preview.proxyHost)
        assertEquals(7890, preview.proxyPort)
        assertEquals(1, preview.customRuleCount)
        assertEquals(2, preview.excludeDomainCount)
        assertEquals(1, preview.ruleUpdateUrlCount)
    }

    @Test
    fun importBackupJson_throwsTypedErrorsForEmptyOrUnavailableSections() = runTest {
        val generalOnlyBackup = """
            {
              "schema_version": 1,
              "platform": "ios",
              "shared": {
                "nameservers": ["tls://1.1.1.1"]
              }
            }
        """.trimIndent()

        try {
            repository.importBackupJson(
                generalOnlyBackup,
                BackupImportOptions(importGeneralSettings = false, importAppFilterLists = false)
            )
            fail("Expected BackupValidationException for no sections selected")
        } catch (e: BackupValidationException) {
            assertEquals(BackupValidationError.NoSectionsSelected, e.error)
        }

        try {
            repository.importBackupJson(
                generalOnlyBackup,
                BackupImportOptions(importGeneralSettings = false, importAppFilterLists = true)
            )
            fail("Expected BackupValidationException for unavailable selected sections")
        } catch (e: BackupValidationException) {
            assertEquals(BackupValidationError.SelectedSectionsUnavailable, e.error)
        }
    }
}
