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
        repository.setLanguage("en")
        repository.setLastUpdateCheck(123456789L)
        repository.setExcludeDomains(listOf("api.broken-site.org", "*.internal.corp"))
        repository.setCustomRulesJson("""{"hosts":{"custom.example":"10.1.2.3"}}""")
        repository.setRuleUpdateUrls(listOf("https://mirror.example.com/rules.json"))

        val exported = repository.exportBackupJson()
        assertFalse(exported.contains("last_update_check"))

        repository.resetToDefaults()
        assertEquals(1500, repository.mtu.first())
        assertEquals(ConfigRepository.FILTER_MODE_NONE, repository.filterMode.first())
        assertTrue(repository.whitelistPackages.first().isEmpty())
        assertTrue(repository.excludeDomains.first().isEmpty())
        assertEquals("", repository.customRulesJson.first())
        assertTrue(repository.ruleUpdateUrls.first().isEmpty())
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
        assertEquals("en", repository.language.first())
        assertEquals(listOf("api.broken-site.org", "*.internal.corp"), repository.excludeDomains.first())
        assertEquals("""{"hosts":{"custom.example":"10.1.2.3"}}""", repository.customRulesJson.first())
        assertEquals(listOf("https://mirror.example.com/rules.json"), repository.ruleUpdateUrls.first())
    }

    @Test
    fun ruleEdits_doNotMarkPendingVpnChangesWhenRunning() = runTest {
        VpnStatusManager.onRunning()
        VpnStatusManager.clearPendingChanges()

        repository.setExcludeDomains(listOf("*.internal.corp"))
        repository.setCustomRulesPath("custom_rules.json")
        repository.setCustomRulesJson("""{"hosts":{"a.test":"1.2.3.4"}}""")
        repository.setRuleUpdateUrls(listOf("https://mirror.example.com/rules.json"))
        repository.setRulesSyncMetadata(1_700_000_000_000L, "https://mirror.example.com/rules.json", 1420, 680)

        assertFalse(VpnStatusManager.hasPendingChanges.value)
        assertEquals(listOf("*.internal.corp"), repository.excludeDomains.first())
        assertEquals("custom_rules.json", repository.customRulesPath.first())
        assertEquals("""{"hosts":{"a.test":"1.2.3.4"}}""", repository.customRulesJson.first())
        assertEquals(listOf("https://mirror.example.com/rules.json"), repository.ruleUpdateUrls.first())
        val meta = repository.rulesSyncMetadata.first()
        assertTrue(meta.hasSynced)
        assertEquals(1420, meta.hostsCount)
        assertEquals(680, meta.alterCount)

        repository.clearRulesSyncMetadata()
        assertFalse(repository.rulesSyncMetadata.first().hasSynced)
        assertFalse(VpnStatusManager.hasPendingChanges.value)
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
}
