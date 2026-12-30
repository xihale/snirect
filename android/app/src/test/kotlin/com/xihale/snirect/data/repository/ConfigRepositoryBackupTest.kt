package com.xihale.snirect.data.repository

import android.content.Context
import com.xihale.snirect.service.VpnStatusManager
import com.xihale.snirect.util.CustomRulesOverlayCodec
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.asCoroutineDispatcher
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

    @Test
    fun backupCodecOperations_executeOnInjectedCpuDispatcher() = runTest {
        val workerThreadName = "test-backup-cpu-worker"
        val workerDispatcher = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, workerThreadName).apply { isDaemon = true }
        }.asCoroutineDispatcher()
        val encodeThreads = CopyOnWriteArrayList<String>()
        val parseThreads = CopyOnWriteArrayList<String>()
        SettingsBackupCodec.onEncodeForTest = { encodeThreads.add(Thread.currentThread().name) }
        SettingsBackupCodec.onParseAndValidateForTest = { parseThreads.add(Thread.currentThread().name) }
        try {
            val context: Context = RuntimeEnvironment.getApplication()
            val offloadedRepo = ConfigRepository(context, cpuDispatcher = workerDispatcher)
            val callerThread = Thread.currentThread().name

            val exported = offloadedRepo.exportBackupJson()
            assertEquals(listOf(workerThreadName), encodeThreads)
            assertFalse(encodeThreads.contains(callerThread))

            offloadedRepo.previewBackupJson(exported)
            val prepared = offloadedRepo.prepareBackupImport(exported)
            offloadedRepo.importBackupJson(exported)
            assertEquals(listOf(workerThreadName, workerThreadName, workerThreadName), parseThreads)
            assertFalse(parseThreads.contains(callerThread))

            parseThreads.clear()
            offloadedRepo.importPreparedBackup(prepared)
            assertTrue("importPreparedBackup must not re-parse backup JSON", parseThreads.isEmpty())
        } finally {
            SettingsBackupCodec.onEncodeForTest = null
            SettingsBackupCodec.onParseAndValidateForTest = null
            workerDispatcher.close()
        }
    }

    @Test
    fun prepareAndImportPreparedBackup_parsesBackupAndCustomRulesOnce() = runTest {
        val rulesJson =
            """{"alter_hostname":{"*.alpha.example":"front.alpha.example","*.beta.example":""},""" +
                """"hosts":{"*.alpha.example":"104.18.0.1","*.gamma.example":"104.18.0.2"}}"""
        repository.setMtu(1390)
        repository.setCustomRulesJson(rulesJson)
        repository.setExcludeDomains(listOf("skip.example.com"))
        val exported = repository.exportBackupJson()
        repository.resetToDefaults()

        val backupParseCount = AtomicInteger(0)
        val customRulesParseCount = AtomicInteger(0)
        SettingsBackupCodec.onParseAndValidateForTest = { backupParseCount.incrementAndGet() }
        CustomRulesOverlayCodec.onParseForTest = { customRulesParseCount.incrementAndGet() }
        try {
            val prepared = repository.prepareBackupImport(exported)
            assertEquals(3, prepared.preview.customRuleCount)
            assertEquals(1, prepared.preview.excludeDomainCount)
            assertEquals(1, backupParseCount.get())
            assertEquals(1, customRulesParseCount.get())

            val result = repository.importPreparedBackup(prepared)
            assertTrue(result.restoredGeneralSettings)
            assertTrue(result.restoredAppFilterLists)
            assertEquals(1, backupParseCount.get())
            assertEquals(1, customRulesParseCount.get())
            assertEquals(1390, repository.mtu.first())
            assertEquals(rulesJson, repository.customRulesJson.first())
            assertEquals(listOf("skip.example.com"), repository.excludeDomains.first())
        } finally {
            SettingsBackupCodec.onParseAndValidateForTest = null
            CustomRulesOverlayCodec.onParseForTest = null
        }
    }

    @Test
    fun benchmark_preparedImportReuseIsFasterThanDoubleParseOnNearOneMiBPayload() = runTest {
        val payload = buildNearOneMiBBackupPayload()
        val payloadBytes = SettingsBackupCodec.utf8ByteLengthBounded(payload, SettingsBackupCodec.MAX_BACKUP_BYTES)
        assertTrue("Expected near-1 MiB payload (>= 800 KiB), got $payloadBytes bytes", payloadBytes >= 800_000)
        assertTrue(
            "Expected payload <= 1 MiB, got $payloadBytes bytes",
            payloadBytes <= SettingsBackupCodec.MAX_BACKUP_BYTES
        )

        // Warm up JIT for both paths.
        repeat(2) {
            repository.previewBackupJson(payload)
            repository.importBackupJson(payload)
            val prepared = repository.prepareBackupImport(payload)
            repository.importPreparedBackup(prepared)
        }

        val iterations = 5
        var doubleParseNanos = 0L
        var preparedReuseNanos = 0L
        repeat(iterations) {
            val doubleStart = System.nanoTime()
            repository.previewBackupJson(payload)
            repository.importBackupJson(payload)
            doubleParseNanos += System.nanoTime() - doubleStart

            val preparedStart = System.nanoTime()
            val prepared = repository.prepareBackupImport(payload)
            repository.importPreparedBackup(prepared)
            preparedReuseNanos += System.nanoTime() - preparedStart
        }

        println(
            "Backup import benchmark ($payloadBytes bytes, $iterations iters): " +
                "doubleParse=${doubleParseNanos / 1_000_000}ms, " +
                "preparedReuse=${preparedReuseNanos / 1_000_000}ms"
        )
        assertTrue(
            "Expected prepared reuse (${preparedReuseNanos / 1_000_000}ms) " +
                "to be faster than double parse (${doubleParseNanos / 1_000_000}ms)",
            preparedReuseNanos < doubleParseNanos
        )
    }

    private fun buildNearOneMiBBackupPayload(): String {
        val alterEntries = (1..6500).joinToString(",") { i ->
            "\"rule-$i.sub.example.com\":\"front-$i.edge.example.com\""
        }
        val hostEntries = (1..6500).joinToString(",") { i ->
            "\"rule-$i.sub.example.com\":\"104.18.${(i / 250) % 256}.${i % 250 + 1}\""
        }
        val customRulesJson = """{"alter_hostname":{$alterEntries},"hosts":{$hostEntries}}"""
        val whitelistPackages = (1..2500).map { i -> "com.example.largeapp.package$i" }.toSet()
        val excludeDomains = (1..2500).map { i -> "exclude-$i.internal.example.com" }
        val snapshot = ConfigSnapshot(
            nameservers = listOf("https://dns.alidns.com/dns-query", "tls://223.5.5.5"),
            bootstrapDns = listOf("tls://223.5.5.5", "1.1.1.1"),
            checkHostname = true,
            mtu = 1420,
            logLevel = "info",
            activateOnStartup = true,
            activateOnBoot = false,
            skipCertCheck = false,
            language = "en",
            filterMode = ConfigRepository.FILTER_MODE_WHITELIST,
            whitelistPackages = whitelistPackages,
            autoBlacklistEnabled = true,
            autoExcludedPackages = setOf("com.bank.app"),
            bypassLan = true,
            ipv6Mode = ConfigRepository.IPV6_MODE_EXCLUDE_V6,
            autoUpdateCheck = true,
            updateCheckInterval = ConfigRepository.UPDATE_INTERVAL_DAILY,
            runMode = ConfigRepository.MODE_VPN,
            proxyHost = ConfigRepository.DEFAULT_PROXY_HOST,
            proxyPort = ConfigRepository.DEFAULT_PROXY_PORT,
            customRulesJson = customRulesJson,
            excludeDomains = excludeDomains,
            ruleUpdateUrls = listOf("https://rules.example.com/cealing.json")
        )
        return SettingsBackupCodec.encode(snapshot, exportedAt = "2026-12-29T00:00:00Z")
    }
}
