package com.xihale.snirect.data.repository

import android.content.Context
import androidx.core.os.LocaleListCompat
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import com.xihale.snirect.applyApplicationLocalesIfChanged
import com.xihale.snirect.service.VpnStatusManager
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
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


    private suspend fun <T> awaitRealTime(timeoutMs: Long = 5_000L, block: suspend () -> T): T =
        withContext(Dispatchers.Default) {
            withTimeout(timeoutMs) {
                block()
            }
        }

    private fun allFlows(repo: ConfigRepository): Map<String, Flow<Any>> = linkedMapOf(
        "nameservers" to repo.nameservers,
        "bootstrapDns" to repo.bootstrapDns,
        "checkHostname" to repo.checkHostname,
        "mtu" to repo.mtu,
        "logLevel" to repo.logLevel,
        "activateOnStartup" to repo.activateOnStartup,
        "activateOnBoot" to repo.activateOnBoot,
        "skipCertCheck" to repo.skipCertCheck,
        "language" to repo.language,
        "filterMode" to repo.filterMode,
        "whitelistPackages" to repo.whitelistPackages,
        "autoBlacklistEnabled" to repo.autoBlacklistEnabled,
        "autoExcludedPackages" to repo.autoExcludedPackages,
        "bypassLan" to repo.bypassLan,
        "autoUpdateCheck" to repo.autoUpdateCheck,
        "updateCheckInterval" to repo.updateCheckInterval,
        "lastUpdateCheck" to repo.lastUpdateCheck,
        "runMode" to repo.runMode,
        "proxyHost" to repo.proxyHost,
        "proxyPort" to repo.proxyPort,
        "customRulesJson" to repo.customRulesJson,
        "excludeDomains" to repo.excludeDomains,
        "ruleUpdateUrls" to repo.ruleUpdateUrls,
        "lastRuleSyncMetadata" to repo.lastRuleSyncMetadata,
        "ipv6Mode" to repo.ipv6Mode
    )

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun all25Flows_emitOnlyInitialValueOnUnrelatedPreferenceWrites() = runTest {
        val flows = allFlows(repository)
        assertEquals(25, flows.size)

        val dispatcher = UnconfinedTestDispatcher(testScheduler)
        val counts = flows.keys.associateWith { AtomicInteger(0) }
        val initialReady = flows.keys.associateWith { CompletableDeferred<Unit>() }
        val lastUpdateTarget = CompletableDeferred<Unit>()
        val mtuTarget = CompletableDeferred<Unit>()

        val jobs = flows.map { (name, flow) ->
            backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
                flow.collect { value ->
                    counts.getValue(name).incrementAndGet()
                    initialReady.getValue(name).complete(Unit)
                    if (name == "lastUpdateCheck" && value == 987_654_321L) {
                        lastUpdateTarget.complete(Unit)
                    }
                    if (name == "mtu" && value == 1400) {
                        mtuTarget.complete(Unit)
                    }
                }
            }
        }

        // Trailing raw DataStore observer guarantees every earlier collector has processed each Preferences emission.
        val rawSawLastUpdate = CompletableDeferred<Unit>()
        val rawSawMtu = CompletableDeferred<Unit>()
        val rawJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            context.dataStore.data.collect { prefs ->
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 987_654_321L) {
                    rawSawLastUpdate.complete(Unit)
                }
                if (prefs[ConfigRepository.KEY_MTU] == 1400) {
                    rawSawMtu.complete(Unit)
                }
            }
        }

        awaitRealTime {
            initialReady.values.forEach { it.await() }
        }
        flows.keys.forEach { name ->
            assertEquals("Initial emission count for $name", 1, counts.getValue(name).get())
        }

        repository.setLastUpdateCheck(987_654_321L)
        awaitRealTime {
            lastUpdateTarget.await()
            rawSawLastUpdate.await()
        }

        flows.keys.forEach { name ->
            val expected = if (name == "lastUpdateCheck") 2 else 1
            assertEquals(
                "Emission count for $name after KEY_LAST_UPDATE_CHECK write",
                expected,
                counts.getValue(name).get()
            )
        }

        repository.setMtu(1400)
        awaitRealTime {
            mtuTarget.await()
            rawSawMtu.await()
        }

        flows.keys.forEach { name ->
            val expected = when (name) {
                "lastUpdateCheck", "mtu" -> 2
                else -> 1
            }
            assertEquals("Emission count for $name after KEY_MTU write", expected, counts.getValue(name).get())
        }

        jobs.forEach { it.cancel() }
        rawJob.cancel()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun parsedCollectionFlows_skipParsingAndEmissionOnUnrelatedWrites() = runTest {
        val parseCounts = ConcurrentHashMap<Preferences.Key<String>, AtomicInteger>()
        val instrumentedRepo = ConfigRepository(context) { key ->
            parseCounts.computeIfAbsent(key) { AtomicInteger(0) }.incrementAndGet()
        }

        val parsedKeys = listOf(
            ConfigRepository.KEY_NAMESERVERS,
            ConfigRepository.KEY_BOOTSTRAP_DNS,
            ConfigRepository.KEY_WHITELIST_PACKAGES,
            ConfigRepository.KEY_AUTO_EXCLUDED_PACKAGES,
            ConfigRepository.KEY_EXCLUDE_DOMAINS,
            ConfigRepository.KEY_RULE_UPDATE_URLS
        )
        val parsedFlows: Map<Preferences.Key<String>, Flow<Any>> = linkedMapOf(
            ConfigRepository.KEY_NAMESERVERS to instrumentedRepo.nameservers,
            ConfigRepository.KEY_BOOTSTRAP_DNS to instrumentedRepo.bootstrapDns,
            ConfigRepository.KEY_WHITELIST_PACKAGES to instrumentedRepo.whitelistPackages,
            ConfigRepository.KEY_AUTO_EXCLUDED_PACKAGES to instrumentedRepo.autoExcludedPackages,
            ConfigRepository.KEY_EXCLUDE_DOMAINS to instrumentedRepo.excludeDomains,
            ConfigRepository.KEY_RULE_UPDATE_URLS to instrumentedRepo.ruleUpdateUrls
        )

        val dispatcher = UnconfinedTestDispatcher(testScheduler)
        val emissionCounts = parsedKeys.associateWith { AtomicInteger(0) }
        val initialReady = parsedKeys.associateWith { CompletableDeferred<Unit>() }
        val nameserversUpdated = CompletableDeferred<Unit>()
        val rawSawUpdateCheck = CompletableDeferred<Unit>()
        val rawSawNameservers = CompletableDeferred<Unit>()

        val jobs = parsedFlows.map { (key, flow) ->
            backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
                flow.collect { value ->
                    emissionCounts.getValue(key).incrementAndGet()
                    initialReady.getValue(key).complete(Unit)
                    if (key == ConfigRepository.KEY_NAMESERVERS && value == listOf("https://1.1.1.1/dns-query")) {
                        nameserversUpdated.complete(Unit)
                    }
                }
            }
        }
        val rawJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            context.dataStore.data.collect { prefs ->
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 111_222L) {
                    rawSawUpdateCheck.complete(Unit)
                }
                if (prefs[ConfigRepository.KEY_NAMESERVERS] == "https://1.1.1.1/dns-query") {
                    rawSawNameservers.complete(Unit)
                }
            }
        }

        awaitRealTime {
            initialReady.values.forEach { it.await() }
        }
        parsedKeys.forEach { key ->
            assertEquals("Initial parse count for ${key.name}", 1, parseCounts.getValue(key).get())
            assertEquals("Initial emission count for ${key.name}", 1, emissionCounts.getValue(key).get())
        }

        instrumentedRepo.setLastUpdateCheck(111_222L)
        awaitRealTime { rawSawUpdateCheck.await() }

        parsedKeys.forEach { key ->
            assertEquals("Parse count for ${key.name} after unrelated write", 1, parseCounts.getValue(key).get())
            assertEquals("Emission count for ${key.name} after unrelated write", 1, emissionCounts.getValue(key).get())
        }

        instrumentedRepo.setNameservers(listOf("https://1.1.1.1/dns-query"))
        awaitRealTime {
            nameserversUpdated.await()
            rawSawNameservers.await()
        }

        parsedKeys.forEach { key ->
            val expected = if (key == ConfigRepository.KEY_NAMESERVERS) 2 else 1
            assertEquals(
                "Parse count for ${key.name} after KEY_NAMESERVERS write",
                expected,
                parseCounts.getValue(key).get()
            )
            assertEquals(
                "Emission count for ${key.name} after KEY_NAMESERVERS write",
                expected,
                emissionCounts.getValue(key).get()
            )
        }

        jobs.forEach { it.cancel() }
        rawJob.cancel()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun parsedCollectionFlows_deduplicateEquivalentRawFormattingAfterParsing() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_NAMESERVERS] = "https://1.1.1.1/dns-query"
            prefs[ConfigRepository.KEY_BOOTSTRAP_DNS] = "tls://1.1.1.1"
            prefs[ConfigRepository.KEY_WHITELIST_PACKAGES] = "com.a,com.b"
            prefs[ConfigRepository.KEY_AUTO_EXCLUDED_PACKAGES] = "com.x,com.y"
            prefs[ConfigRepository.KEY_EXCLUDE_DOMAINS] = "a.com,b.com"
            prefs[ConfigRepository.KEY_RULE_UPDATE_URLS] = "https://a.test\nhttps://b.test"
        }

        val parsedFlows: Map<String, Flow<Any>> = linkedMapOf(
            "nameservers" to repository.nameservers,
            "bootstrapDns" to repository.bootstrapDns,
            "whitelistPackages" to repository.whitelistPackages,
            "autoExcludedPackages" to repository.autoExcludedPackages,
            "excludeDomains" to repository.excludeDomains,
            "ruleUpdateUrls" to repository.ruleUpdateUrls
        )
        val dispatcher = UnconfinedTestDispatcher(testScheduler)
        val counts = parsedFlows.keys.associateWith { AtomicInteger(0) }
        val initialReady = parsedFlows.keys.associateWith { CompletableDeferred<Unit>() }
        val rawSawMarker = CompletableDeferred<Unit>()

        val jobs = parsedFlows.map { (name, flow) ->
            backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
                flow.collect {
                    counts.getValue(name).incrementAndGet()
                    initialReady.getValue(name).complete(Unit)
                }
            }
        }
        val rawJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            context.dataStore.data.collect { prefs ->
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 333L) {
                    rawSawMarker.complete(Unit)
                }
            }
        }

        awaitRealTime {
            initialReady.values.forEach { it.await() }
        }

        // Raw strings differ, but every parsed collection is structurally equal to the initial value.
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_NAMESERVERS] = "https://1.1.1.1/dns-query,,"
            prefs[ConfigRepository.KEY_BOOTSTRAP_DNS] = ",tls://1.1.1.1,"
            prefs[ConfigRepository.KEY_WHITELIST_PACKAGES] = "com.b,,com.a,"
            prefs[ConfigRepository.KEY_AUTO_EXCLUDED_PACKAGES] = "com.y,com.x,"
            prefs[ConfigRepository.KEY_EXCLUDE_DOMAINS] = " a.com , , b.com "
            prefs[ConfigRepository.KEY_RULE_UPDATE_URLS] = " https://a.test \n\n https://b.test "
            prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] = 333L
        }
        awaitRealTime { rawSawMarker.await() }

        parsedFlows.keys.forEach { name ->
            assertEquals("Post-parse deduplication failed for $name", 1, counts.getValue(name).get())
        }

        jobs.forEach { it.cancel() }
        rawJob.cancel()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun multiKeyDerivedFlows_deduplicateUnrelatedEditsAndNoOpLegacyMigration() = runTest {
        context.dataStore.edit { prefs ->
            prefs[ConfigRepository.KEY_BLOCK_IPV6] = true
        }

        val dispatcher = UnconfinedTestDispatcher(testScheduler)
        val ipv6Values = mutableListOf<Int>()
        val syncValues = mutableListOf<RuleSyncMetadata>()
        val ipv6Initial = CompletableDeferred<Unit>()
        val syncInitial = CompletableDeferred<Unit>()
        val ipv6Full = CompletableDeferred<Unit>()
        val syncUpdated = CompletableDeferred<Unit>()
        val rawSawMarker = CompletableDeferred<Unit>()

        val ipv6Job = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            repository.ipv6Mode.collect { mode ->
                ipv6Values += mode
                ipv6Initial.complete(Unit)
                if (mode == ConfigRepository.IPV6_MODE_FULL_V6) ipv6Full.complete(Unit)
            }
        }
        val syncJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            repository.lastRuleSyncMetadata.collect { meta ->
                syncValues += meta
                syncInitial.complete(Unit)
                if (meta.syncedAtMs == 42L) syncUpdated.complete(Unit)
            }
        }
        val rawJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            context.dataStore.data.collect { prefs ->
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 444L) rawSawMarker.complete(Unit)
            }
        }

        awaitRealTime {
            ipv6Initial.await()
            syncInitial.await()
        }

        // Legacy migration preserving effective mode should not re-emit ipv6Mode.
        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_ONLY_V4)
        repository.setIpv6Mode(ConfigRepository.IPV6_MODE_FULL_V6)
        awaitRealTime { ipv6Full.await() }

        val metadata = RuleSyncMetadata(
            syncedAtMs = 42L,
            sourceUrl = "https://rules.test/rules.json",
            hostsCount = 10,
            alterCount = 2
        )
        repository.setLastRuleSyncMetadata(metadata)
        awaitRealTime { syncUpdated.await() }
        // Writing identical metadata + unrelated key should not emit again.
        repository.setLastRuleSyncMetadata(metadata)
        repository.setLastUpdateCheck(444L)
        awaitRealTime { rawSawMarker.await() }

        assertEquals(
            listOf(ConfigRepository.IPV6_MODE_ONLY_V4, ConfigRepository.IPV6_MODE_FULL_V6),
            ipv6Values
        )
        assertEquals(listOf(RuleSyncMetadata(), metadata), syncValues)

        ipv6Job.cancel()
        syncJob.cancel()
        rawJob.cancel()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun dnsScreenBootstrapDraft_isNotOverwrittenByNameserverOrUnrelatedWrites() = runTest {
        val dispatcher = UnconfinedTestDispatcher(testScheduler)
        var bootstrapDnsText = ""
        val bootstrapEmissions = AtomicInteger(0)
        val initialReady = CompletableDeferred<Unit>()
        val rawSawMarker = CompletableDeferred<Unit>()

        val bootstrapJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            repository.bootstrapDns.collect { bootstrapDns ->
                bootstrapEmissions.incrementAndGet()
                bootstrapDnsText = bootstrapDns.joinToString(",")
                initialReady.complete(Unit)
            }
        }
        val rawJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            context.dataStore.data.collect { prefs ->
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 555_555L) {
                    rawSawMarker.complete(Unit)
                }
            }
        }

        awaitRealTime { initialReady.await() }
        assertEquals(ConfigRepository.DEFAULT_BOOTSTRAP_DNS, bootstrapDnsText)

        // Simulate user typing an unsaved draft into DnsScreen's bootstrap field.
        bootstrapDnsText = "tls://9.9.9.9"

        // Editing nameservers and saving a background update check timestamp must not overwrite the draft.
        repository.setNameservers(listOf("https://1.1.1.1/dns-query"))
        repository.setLastUpdateCheck(555_555L)
        awaitRealTime { rawSawMarker.await() }

        assertEquals("tls://9.9.9.9", bootstrapDnsText)
        assertEquals(1, bootstrapEmissions.get())

        bootstrapJob.cancel()
        rawJob.cancel()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun mainActivityLocaleAndLogLevel_skipRedundantUpdatesOnUnrelatedWritesAndMatchingLocale() = runTest {
        var appliedLocales = LocaleListCompat.getEmptyLocaleList()
        val setLocaleCalls = AtomicInteger(0)
        val setLogLevelCalls = AtomicInteger(0)
        val dispatcher = UnconfinedTestDispatcher(testScheduler)
        val langInitial = CompletableDeferred<Unit>()
        val logInitial = CompletableDeferred<Unit>()
        val langChanged = CompletableDeferred<Unit>()
        val rawSawStartupCheck = CompletableDeferred<Unit>()
        val rawSawSecondCheck = CompletableDeferred<Unit>()

        val langJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            repository.language.collect { lang ->
                applyApplicationLocalesIfChanged(
                    lang = lang,
                    getCurrentLocales = { appliedLocales },
                    setLocales = { next ->
                        appliedLocales = next
                        setLocaleCalls.incrementAndGet()
                    }
                )
                langInitial.complete(Unit)
                if (lang == "zh") langChanged.complete(Unit)
            }
        }
        val logJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            repository.logLevel.collect {
                setLogLevelCalls.incrementAndGet()
                logInitial.complete(Unit)
            }
        }
        val rawJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            context.dataStore.data.collect { prefs ->
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 600_001L) rawSawStartupCheck.complete(Unit)
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 600_002L) rawSawSecondCheck.complete(Unit)
            }
        }

        awaitRealTime {
            langInitial.await()
            logInitial.await()
        }
        // Initial system locale matches empty locale list -> zero setApplicationLocales calls.
        assertEquals(0, setLocaleCalls.get())
        assertEquals(1, setLogLevelCalls.get())

        // Startup update check writes KEY_LAST_UPDATE_CHECK -> zero locale or log-level updates.
        repository.setLastUpdateCheck(600_001L)
        awaitRealTime { rawSawStartupCheck.await() }
        assertEquals(0, setLocaleCalls.get())
        assertEquals(1, setLogLevelCalls.get())

        // Changing language to "zh" applies locale once.
        repository.setLanguage("zh")
        awaitRealTime { langChanged.await() }
        assertEquals(1, setLocaleCalls.get())
        assertEquals(LocaleListCompat.forLanguageTags("zh"), appliedLocales)

        // Direct guard check when locale already matches returns false without invoking setter.
        assertFalse(
            applyApplicationLocalesIfChanged(
                lang = "zh",
                getCurrentLocales = { appliedLocales },
                setLocales = { setLocaleCalls.incrementAndGet() }
            )
        )
        assertEquals(1, setLocaleCalls.get())

        // Subsequent unrelated write still triggers zero locale or log-level updates.
        repository.setLastUpdateCheck(600_002L)
        awaitRealTime { rawSawSecondCheck.await() }
        assertEquals(1, setLocaleCalls.get())
        assertEquals(1, setLogLevelCalls.get())

        langJob.cancel()
        logJob.cancel()
        rawJob.cancel()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun beforeAndAfterBenchmark_measuresWakeupAndParseReduction() = runTest {
        val afterParseCount = AtomicInteger(0)
        val instrumentedRepo = ConfigRepository(context) { afterParseCount.incrementAndGet() }

        val beforeParseCount = AtomicInteger(0)
        val beforeFlows: List<Flow<Any>> = listOf(
            context.dataStore.data.map { prefs ->
                beforeParseCount.incrementAndGet()
                (prefs[ConfigRepository.KEY_NAMESERVERS] ?: ConfigRepository.DEFAULT_NAMESERVERS)
                    .split(",").filter { it.isNotBlank() }
            },
            context.dataStore.data.map { prefs ->
                beforeParseCount.incrementAndGet()
                (prefs[ConfigRepository.KEY_BOOTSTRAP_DNS] ?: ConfigRepository.DEFAULT_BOOTSTRAP_DNS)
                    .split(",").filter { it.isNotBlank() }
            },
            context.dataStore.data.map { it[ConfigRepository.KEY_CHECK_HOSTNAME] ?: true },
            context.dataStore.data.map { it[ConfigRepository.KEY_MTU] ?: 1500 },
            context.dataStore.data.map { it[ConfigRepository.KEY_LOG_LEVEL] ?: "info" },
            context.dataStore.data.map { it[ConfigRepository.KEY_ACTIVATE_ON_STARTUP] ?: true },
            context.dataStore.data.map { it[ConfigRepository.KEY_ACTIVATE_ON_BOOT] ?: false },
            context.dataStore.data.map { it[ConfigRepository.KEY_SKIP_CERT_CHECK] ?: false },
            context.dataStore.data.map { it[ConfigRepository.KEY_LANGUAGE] ?: ConfigRepository.LANGUAGE_SYSTEM },
            context.dataStore.data.map { it[ConfigRepository.KEY_FILTER_MODE] ?: ConfigRepository.FILTER_MODE_NONE },
            context.dataStore.data.map { prefs ->
                beforeParseCount.incrementAndGet()
                prefs[ConfigRepository.KEY_WHITELIST_PACKAGES]?.split(",")?.filter { it.isNotBlank() }?.toSet()
                    ?: emptySet()
            },
            context.dataStore.data.map { it[ConfigRepository.KEY_AUTO_BLACKLIST_ENABLED] ?: false },
            context.dataStore.data.map { prefs ->
                beforeParseCount.incrementAndGet()
                prefs[ConfigRepository.KEY_AUTO_EXCLUDED_PACKAGES]?.split(",")?.filter { it.isNotBlank() }?.toSet()
                    ?: emptySet()
            },
            context.dataStore.data.map { it[ConfigRepository.KEY_BYPASS_LAN] ?: true },
            context.dataStore.data.map { it[ConfigRepository.KEY_AUTO_UPDATE_CHECK] ?: true },
            context.dataStore.data.map {
                it[ConfigRepository.KEY_UPDATE_CHECK_INTERVAL] ?: ConfigRepository.UPDATE_INTERVAL_DAILY
            },
            context.dataStore.data.map { it[ConfigRepository.KEY_LAST_UPDATE_CHECK] ?: 0L },
            context.dataStore.data.map { prefs ->
                if (prefs[ConfigRepository.KEY_RUN_MODE] == ConfigRepository.MODE_PROXY) {
                    ConfigRepository.MODE_PROXY
                } else {
                    ConfigRepository.MODE_VPN
                }
            },
            context.dataStore.data.map { prefs ->
                prefs[ConfigRepository.KEY_PROXY_HOST]?.takeIf { it.isNotBlank() }
                    ?: ConfigRepository.DEFAULT_PROXY_HOST
            },
            context.dataStore.data.map { it[ConfigRepository.KEY_PROXY_PORT] ?: ConfigRepository.DEFAULT_PROXY_PORT },
            context.dataStore.data.map { it[ConfigRepository.KEY_CUSTOM_RULES_JSON].orEmpty() },
            context.dataStore.data.map { prefs ->
                beforeParseCount.incrementAndGet()
                prefs[ConfigRepository.KEY_EXCLUDE_DOMAINS]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }
                    ?: emptyList()
            },
            context.dataStore.data.map { prefs ->
                beforeParseCount.incrementAndGet()
                prefs[ConfigRepository.KEY_RULE_UPDATE_URLS]?.split("\n")?.map { it.trim() }?.filter { it.isNotEmpty() }
                    ?: emptyList()
            },
            context.dataStore.data.map { prefs ->
                RuleSyncMetadata(
                    syncedAtMs = prefs[ConfigRepository.KEY_LAST_RULES_SYNC_TIME] ?: 0L,
                    sourceUrl = prefs[ConfigRepository.KEY_LAST_RULES_SYNC_SOURCE].orEmpty(),
                    hostsCount = prefs[ConfigRepository.KEY_LAST_RULES_SYNC_HOSTS_COUNT] ?: 0,
                    alterCount = prefs[ConfigRepository.KEY_LAST_RULES_SYNC_ALTER_COUNT] ?: 0
                )
            },
            context.dataStore.data.map { prefs ->
                prefs[ConfigRepository.KEY_IPV6_MODE] ?: ConfigRepository.IPV6_MODE_EXCLUDE_V6
            }
        )
        val afterFlows = allFlows(instrumentedRepo).values.toList()
        assertEquals(25, beforeFlows.size)
        assertEquals(25, afterFlows.size)

        val dispatcher = UnconfinedTestDispatcher(testScheduler)
        val beforeEmissions = AtomicInteger(0)
        val afterEmissions = AtomicInteger(0)
        val beforeInitial = List(beforeFlows.size) { CompletableDeferred<Unit>() }
        val afterInitial = List(afterFlows.size) { CompletableDeferred<Unit>() }
        val rawSawWrite = CompletableDeferred<Unit>()

        val beforeJobs = beforeFlows.mapIndexed { index, flow ->
            backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
                flow.collect {
                    beforeEmissions.incrementAndGet()
                    beforeInitial[index].complete(Unit)
                }
            }
        }
        val afterJobs = afterFlows.mapIndexed { index, flow ->
            backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
                flow.collect {
                    afterEmissions.incrementAndGet()
                    afterInitial[index].complete(Unit)
                }
            }
        }
        val rawJob = backgroundScope.launch(dispatcher, start = CoroutineStart.UNDISPATCHED) {
            context.dataStore.data.collect { prefs ->
                if (prefs[ConfigRepository.KEY_LAST_UPDATE_CHECK] == 777_777L) {
                    rawSawWrite.complete(Unit)
                }
            }
        }

        awaitRealTime {
            beforeInitial.forEach { it.await() }
            afterInitial.forEach { it.await() }
        }

        val beforeEmissionsAtStart = beforeEmissions.get()
        val afterEmissionsAtStart = afterEmissions.get()
        val beforeParsesAtStart = beforeParseCount.get()
        val afterParsesAtStart = afterParseCount.get()

        instrumentedRepo.setLastUpdateCheck(777_777L)
        awaitRealTime { rawSawWrite.await() }

        val beforeEmissionsDelta = beforeEmissions.get() - beforeEmissionsAtStart
        val afterEmissionsDelta = afterEmissions.get() - afterEmissionsAtStart
        val beforeParsesDelta = beforeParseCount.get() - beforeParsesAtStart
        val afterParsesDelta = afterParseCount.get() - afterParsesAtStart

        // Before: O(active_collectors) = 25 wakeups & 6 collection parses per write.
        // After: 1 wakeup for the modified key & 0 collection parses for unchanged collection keys.
        assertEquals(25, beforeEmissionsDelta)
        assertEquals(1, afterEmissionsDelta)
        assertEquals(6, beforeParsesDelta)
        assertEquals(0, afterParsesDelta)

        beforeJobs.forEach { it.cancel() }
        afterJobs.forEach { it.cancel() }
        rawJob.cancel()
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
