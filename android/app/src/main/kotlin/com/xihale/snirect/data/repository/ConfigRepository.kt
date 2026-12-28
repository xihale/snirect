package com.xihale.snirect.data.repository

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.xihale.snirect.service.VpnStatusManager
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "settings")

data class RuleSyncMetadata(
    val syncedAtMs: Long = 0L,
    val sourceUrl: String = "",
    val hostsCount: Int = 0,
    val alterCount: Int = 0
) {
    val hasSynced: Boolean get() = syncedAtMs > 0L
}

data class ConfigSnapshot(
    val nameservers: List<String>,
    val bootstrapDns: List<String>,
    val checkHostname: Boolean,
    val mtu: Int,
    val logLevel: String,
    val activateOnStartup: Boolean,
    val activateOnBoot: Boolean,
    val skipCertCheck: Boolean,
    val language: String,
    val filterMode: Int,
    val whitelistPackages: Set<String>,
    val autoBlacklistEnabled: Boolean,
    val autoExcludedPackages: Set<String>,
    val bypassLan: Boolean,
    val ipv6Mode: Int,
    val autoUpdateCheck: Boolean,
    val updateCheckInterval: Int,
    val lastUpdateCheck: Long = 0L,
    val runMode: String = ConfigRepository.MODE_VPN,
    val proxyHost: String = ConfigRepository.DEFAULT_PROXY_HOST,
    val proxyPort: Int = ConfigRepository.DEFAULT_PROXY_PORT,
    val customRulesJson: String = "",
    val excludeDomains: List<String> = emptyList(),
    val ruleUpdateUrls: List<String> = emptyList()
) {
    internal fun toAndroidSettingsSnapshot(): AndroidSettingsSnapshot = AndroidSettingsSnapshot(
        nameservers = nameservers,
        bootstrapDns = bootstrapDns,
        checkHostname = checkHostname,
        mtu = mtu,
        logLevel = logLevel,
        activateOnStartup = activateOnStartup,
        activateOnBoot = activateOnBoot,
        skipCertCheck = skipCertCheck,
        language = language,
        filterMode = filterMode,
        whitelistPackages = whitelistPackages,
        autoBlacklistEnabled = autoBlacklistEnabled,
        autoExcludedPackages = autoExcludedPackages,
        bypassLan = bypassLan,
        ipv6Mode = ipv6Mode,
        autoUpdateCheck = autoUpdateCheck,
        updateCheckInterval = updateCheckInterval,
        runMode = runMode,
        proxyHost = proxyHost,
        proxyPort = proxyPort,
        customRulesJson = customRulesJson,
        excludeDomains = excludeDomains,
        ruleUpdateUrls = ruleUpdateUrls
    )
}

class ConfigRepository internal constructor(
    private val dataStore: DataStore<Preferences>,
    private val onCollectionParse: ((Preferences.Key<String>) -> Unit)? = null
) {
    constructor(context: Context) : this(context.dataStore)
    constructor(
        context: Context,
        onCollectionParse: ((Preferences.Key<String>) -> Unit)?
    ) : this(context.dataStore, onCollectionParse)
    companion object {
        val KEY_NAMESERVERS = stringPreferencesKey("nameservers")
        val KEY_BOOTSTRAP_DNS = stringPreferencesKey("bootstrap_dns")
        val KEY_CHECK_HOSTNAME = booleanPreferencesKey("check_hostname")
        val KEY_MTU = intPreferencesKey("mtu")
        val KEY_LOG_LEVEL = stringPreferencesKey("log_level")
        val KEY_ACTIVATE_ON_STARTUP = booleanPreferencesKey("activate_on_startup")
        val KEY_ACTIVATE_ON_BOOT = booleanPreferencesKey("activate_on_boot")
        val KEY_SKIP_CERT_CHECK = booleanPreferencesKey("skip_cert_check")
        val KEY_LANGUAGE = stringPreferencesKey("language")
        val KEY_FILTER_MODE = intPreferencesKey("filter_mode") // 0: None, 1: Whitelist, 2: Blacklist
        val KEY_WHITELIST_PACKAGES = stringPreferencesKey("whitelist_packages")
        val KEY_AUTO_BLACKLIST_ENABLED = booleanPreferencesKey("auto_blacklist_enabled")
        val KEY_AUTO_EXCLUDED_PACKAGES = stringPreferencesKey("auto_excluded_packages")
        val KEY_BYPASS_LAN = booleanPreferencesKey("bypass_lan")
        val KEY_IPV6_MODE = intPreferencesKey("ipv6_mode")
        val KEY_AUTO_UPDATE_CHECK = booleanPreferencesKey("auto_update_check")
        val KEY_UPDATE_CHECK_INTERVAL = intPreferencesKey("update_check_interval")
        val KEY_LAST_UPDATE_CHECK = longPreferencesKey("last_update_check")
        val KEY_RUN_MODE = stringPreferencesKey("run_mode")
        val KEY_PROXY_HOST = stringPreferencesKey("proxy_host")
        val KEY_PROXY_PORT = intPreferencesKey("proxy_port")
        val KEY_CUSTOM_RULES_JSON = stringPreferencesKey("custom_rules_json")
        val KEY_EXCLUDE_DOMAINS = stringPreferencesKey("exclude_domains")
        val KEY_RULE_UPDATE_URLS = stringPreferencesKey("rule_update_urls")
        val KEY_LAST_RULES_SYNC_TIME = longPreferencesKey("last_rules_sync_time")
        val KEY_LAST_RULES_SYNC_SOURCE = stringPreferencesKey("last_rules_sync_source")
        val KEY_LAST_RULES_SYNC_HOSTS_COUNT = intPreferencesKey("last_rules_sync_hosts_count")
        val KEY_LAST_RULES_SYNC_ALTER_COUNT = intPreferencesKey("last_rules_sync_alter_count")

        // Legacy keys, read once to migrate into KEY_IPV6_MODE.
        val KEY_ENABLE_IPV6 = booleanPreferencesKey("enable_ipv6")
        val KEY_BLOCK_IPV6 = booleanPreferencesKey("block_ipv6")

        const val MODE_VPN = "vpn"
        const val MODE_PROXY = "proxy"
        const val DEFAULT_PROXY_HOST = "127.0.0.1"
        const val DEFAULT_PROXY_PORT = 8080

        const val FILTER_MODE_NONE = 0
        const val FILTER_MODE_WHITELIST = 1
        const val FILTER_MODE_BLACKLIST = 2

        const val IPV6_MODE_ONLY_V4 = 0 // TUN has no v6 route; engine IPv6 off
        const val IPV6_MODE_EXCLUDE_V6 = 1 // v6 bypasses VPN; engine IPv6 off (default)
        const val IPV6_MODE_FULL_V6 = 2 // v6 through VPN; engine IPv6 on

        // Default upstream resolver.
        // Users can add/remove upstreams in the DNS screen.
        const val DEFAULT_NAMESERVERS = "https://dnschina1.soraharu.com/dns-query,tls://223.5.5.5"
        const val DEFAULT_BOOTSTRAP_DNS = "tls://223.5.5.5"
        const val LANGUAGE_SYSTEM = "system"

        // Auto update-check frequency (Settings → About).
        const val UPDATE_INTERVAL_EVERY_LAUNCH = 0
        const val UPDATE_INTERVAL_DAILY = 1
        const val UPDATE_INTERVAL_WEEKLY = 2

        /** Interval mode → minimum gap between two auto checks. */
        fun updateIntervalMs(mode: Int): Long = when (mode) {
            UPDATE_INTERVAL_EVERY_LAUNCH -> 0L
            UPDATE_INTERVAL_WEEKLY -> 7L * 24 * 60 * 60 * 1000
            else -> 24L * 60 * 60 * 1000
        }
    }

    private fun <T> parsedCollectionFlow(key: Preferences.Key<String>, parse: (String?) -> T): Flow<T> = dataStore.data
        .map { prefs -> prefs[key] }
        .distinctUntilChanged()
        .map { raw ->
            onCollectionParse?.invoke(key)
            parse(raw)
        }
        .distinctUntilChanged()

    val nameservers: Flow<List<String>> = parsedCollectionFlow(KEY_NAMESERVERS) { raw ->
        (raw ?: DEFAULT_NAMESERVERS).split(",").filter { it.isNotBlank() }
    }

    val bootstrapDns: Flow<List<String>> = parsedCollectionFlow(KEY_BOOTSTRAP_DNS) { raw ->
        (raw ?: DEFAULT_BOOTSTRAP_DNS).split(",").filter { it.isNotBlank() }
    }

    val checkHostname: Flow<Boolean> =
        dataStore.data.map { prefs ->
            prefs[KEY_CHECK_HOSTNAME] ?: true
        }.distinctUntilChanged()

    val mtu: Flow<Int> = dataStore.data.map { it[KEY_MTU] ?: 1500 }.distinctUntilChanged()
    val logLevel: Flow<String> = dataStore.data.map { it[KEY_LOG_LEVEL] ?: "info" }.distinctUntilChanged()
    val activateOnStartup: Flow<Boolean> =
        dataStore.data.map { it[KEY_ACTIVATE_ON_STARTUP] ?: true }.distinctUntilChanged()
    val activateOnBoot: Flow<Boolean> =
        dataStore.data.map { it[KEY_ACTIVATE_ON_BOOT] ?: false }.distinctUntilChanged()
    val skipCertCheck: Flow<Boolean> =
        dataStore.data.map { it[KEY_SKIP_CERT_CHECK] ?: false }.distinctUntilChanged()
    val language: Flow<String> =
        dataStore.data.map { it[KEY_LANGUAGE] ?: LANGUAGE_SYSTEM }.distinctUntilChanged()
    val filterMode: Flow<Int> =
        dataStore.data.map { it[KEY_FILTER_MODE] ?: FILTER_MODE_NONE }.distinctUntilChanged()
    val whitelistPackages: Flow<Set<String>> = parsedCollectionFlow(KEY_WHITELIST_PACKAGES) { raw ->
        raw?.split(",")?.filter { p -> p.isNotBlank() }?.toSet() ?: emptySet()
    }
    val autoBlacklistEnabled: Flow<Boolean> =
        dataStore.data.map { it[KEY_AUTO_BLACKLIST_ENABLED] ?: false }.distinctUntilChanged()
    val autoExcludedPackages: Flow<Set<String>> = parsedCollectionFlow(KEY_AUTO_EXCLUDED_PACKAGES) { raw ->
        raw?.split(",")?.filter { p -> p.isNotBlank() }?.toSet() ?: emptySet()
    }
    val bypassLan: Flow<Boolean> = dataStore.data.map { it[KEY_BYPASS_LAN] ?: true }.distinctUntilChanged()
    val autoUpdateCheck: Flow<Boolean> =
        dataStore.data.map { it[KEY_AUTO_UPDATE_CHECK] ?: true }.distinctUntilChanged()
    val updateCheckInterval: Flow<Int> =
        dataStore.data.map { it[KEY_UPDATE_CHECK_INTERVAL] ?: UPDATE_INTERVAL_DAILY }.distinctUntilChanged()
    val lastUpdateCheck: Flow<Long> =
        dataStore.data.map { it[KEY_LAST_UPDATE_CHECK] ?: 0L }.distinctUntilChanged()
    val runMode: Flow<String> = dataStore.data.map { prefs ->
        when (prefs[KEY_RUN_MODE]) {
            MODE_PROXY -> MODE_PROXY
            else -> MODE_VPN
        }
    }.distinctUntilChanged()
    val proxyHost: Flow<String> = dataStore.data.map { prefs ->
        prefs[KEY_PROXY_HOST]?.takeIf { it.isNotBlank() } ?: DEFAULT_PROXY_HOST
    }.distinctUntilChanged()
    val proxyPort: Flow<Int> =
        dataStore.data.map { it[KEY_PROXY_PORT] ?: DEFAULT_PROXY_PORT }.distinctUntilChanged()

    val customRulesJson: Flow<String> =
        dataStore.data.map { it[KEY_CUSTOM_RULES_JSON].orEmpty() }.distinctUntilChanged()
    val excludeDomains: Flow<List<String>> = parsedCollectionFlow(KEY_EXCLUDE_DOMAINS) { raw ->
        raw
            ?.split(",")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?: emptyList()
    }
    val ruleUpdateUrls: Flow<List<String>> = parsedCollectionFlow(KEY_RULE_UPDATE_URLS) { raw ->
        raw
            ?.split("\n")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?: emptyList()
    }
    val lastRuleSyncMetadata: Flow<RuleSyncMetadata> = dataStore.data.map { prefs ->
        RuleSyncMetadata(
            syncedAtMs = prefs[KEY_LAST_RULES_SYNC_TIME] ?: 0L,
            sourceUrl = prefs[KEY_LAST_RULES_SYNC_SOURCE].orEmpty(),
            hostsCount = prefs[KEY_LAST_RULES_SYNC_HOSTS_COUNT] ?: 0,
            alterCount = prefs[KEY_LAST_RULES_SYNC_ALTER_COUNT] ?: 0
        )
    }.distinctUntilChanged()

    val ipv6Mode: Flow<Int> = dataStore.data.map { prefs ->
        prefs[KEY_IPV6_MODE] ?: when {
            prefs[KEY_BLOCK_IPV6] == true -> IPV6_MODE_ONLY_V4
            prefs[KEY_ENABLE_IPV6] == true -> IPV6_MODE_FULL_V6
            else -> IPV6_MODE_EXCLUDE_V6
        }
    }.distinctUntilChanged()

    /**
     * Reads all portable user preferences plus [ConfigSnapshot.lastUpdateCheck]
     * from a single atomic DataStore snapshot.
     */
    suspend fun readConfigSnapshot(): ConfigSnapshot = decodeConfigSnapshot(dataStore.data.first())

    private suspend fun editAndTrack(transform: (MutablePreferences) -> Boolean) {
        var changed = false
        dataStore.edit { prefs ->
            changed = transform(prefs)
        }
        if (changed) VpnStatusManager.markPendingChanges()
    }

    private suspend fun <T> updatePreference(key: Preferences.Key<T>, default: T, value: T) {
        editAndTrack { prefs ->
            val current = prefs[key] ?: default
            if (current != value) {
                prefs[key] = value
                true
            } else {
                false
            }
        }
    }

    private suspend fun updatePackageSet(key: Preferences.Key<String>, packages: Set<String>) {
        editAndTrack { prefs ->
            val current = prefs[key]?.split(",")?.filter { p -> p.isNotBlank() }?.toSet() ?: emptySet()
            if (current != packages) {
                prefs[key] = packages.joinToString(",")
                true
            } else {
                false
            }
        }
    }

    suspend fun setNameservers(servers: List<String>) =
        updatePreference(KEY_NAMESERVERS, DEFAULT_NAMESERVERS, servers.joinToString(","))

    suspend fun setBootstrapDns(dns: List<String>) =
        updatePreference(KEY_BOOTSTRAP_DNS, DEFAULT_BOOTSTRAP_DNS, dns.joinToString(","))

    suspend fun setCheckHostname(check: Boolean) = updatePreference(KEY_CHECK_HOSTNAME, true, check)

    suspend fun setMtu(mtu: Int) = updatePreference(KEY_MTU, 1500, mtu)

    suspend fun setLogLevel(level: String) = updatePreference(KEY_LOG_LEVEL, "info", level)

    suspend fun setActivateOnStartup(enable: Boolean) = dataStore.edit { it[KEY_ACTIVATE_ON_STARTUP] = enable }
    suspend fun setActivateOnBoot(enable: Boolean) = dataStore.edit { it[KEY_ACTIVATE_ON_BOOT] = enable }
    suspend fun setSkipCertCheck(skip: Boolean) = dataStore.edit { it[KEY_SKIP_CERT_CHECK] = skip }
    suspend fun setLanguage(lang: String) = dataStore.edit { it[KEY_LANGUAGE] = lang }

    suspend fun setFilterMode(mode: Int) = updatePreference(KEY_FILTER_MODE, FILTER_MODE_NONE, mode)

    suspend fun setWhitelistPackages(packages: Set<String>) = updatePackageSet(KEY_WHITELIST_PACKAGES, packages)

    suspend fun setAutoBlacklistEnabled(enable: Boolean) = dataStore.edit {
        it[KEY_AUTO_BLACKLIST_ENABLED] = enable
    }

    suspend fun setAutoExcludedPackages(packages: Set<String>) = updatePackageSet(KEY_AUTO_EXCLUDED_PACKAGES, packages)

    suspend fun setBypassLan(enable: Boolean) = updatePreference(KEY_BYPASS_LAN, true, enable)

    suspend fun setRunMode(mode: String) {
        val normalized = if (mode == MODE_PROXY) MODE_PROXY else MODE_VPN
        updatePreference(KEY_RUN_MODE, MODE_VPN, normalized)
    }

    suspend fun setProxyHost(host: String) = updatePreference(KEY_PROXY_HOST, DEFAULT_PROXY_HOST, host.trim())

    suspend fun setProxyPort(port: Int) = updatePreference(KEY_PROXY_PORT, DEFAULT_PROXY_PORT, port)

    suspend fun setAutoUpdateCheck(enable: Boolean) = dataStore.edit { it[KEY_AUTO_UPDATE_CHECK] = enable }
    suspend fun setUpdateCheckInterval(mode: Int) = dataStore.edit { it[KEY_UPDATE_CHECK_INTERVAL] = mode }
    suspend fun setLastUpdateCheck(epochMs: Long) = dataStore.edit { it[KEY_LAST_UPDATE_CHECK] = epochMs }

    // Rule edits are hot-reloaded in-place via ReloadRules, so they intentionally
    // do not call VpnStatusManager.markPendingChanges().
    suspend fun setCustomRulesJson(json: String) = dataStore.edit { prefs ->
        val trimmed = json.trim()
        if (trimmed.isEmpty()) {
            prefs -= KEY_CUSTOM_RULES_JSON
        } else {
            prefs[KEY_CUSTOM_RULES_JSON] = trimmed
        }
    }

    suspend fun setExcludeDomains(domains: List<String>) = dataStore.edit { prefs ->
        val normalized = domains.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (normalized.isEmpty()) {
            prefs -= KEY_EXCLUDE_DOMAINS
        } else {
            prefs[KEY_EXCLUDE_DOMAINS] = normalized.joinToString(",")
        }
    }

    suspend fun setRuleUpdateUrls(urls: List<String>) = dataStore.edit { prefs ->
        val normalized = urls.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (normalized.isEmpty()) {
            prefs -= KEY_RULE_UPDATE_URLS
        } else {
            prefs[KEY_RULE_UPDATE_URLS] = normalized.joinToString("\n")
        }
    }

    suspend fun setLastRuleSyncMetadata(metadata: RuleSyncMetadata) = dataStore.edit { prefs ->
        prefs[KEY_LAST_RULES_SYNC_TIME] = metadata.syncedAtMs
        prefs[KEY_LAST_RULES_SYNC_SOURCE] = metadata.sourceUrl
        prefs[KEY_LAST_RULES_SYNC_HOSTS_COUNT] = metadata.hostsCount
        prefs[KEY_LAST_RULES_SYNC_ALTER_COUNT] = metadata.alterCount
    }

    suspend fun clearLastRuleSyncMetadata() = dataStore.edit { prefs ->
        prefs -= KEY_LAST_RULES_SYNC_TIME
        prefs -= KEY_LAST_RULES_SYNC_SOURCE
        prefs -= KEY_LAST_RULES_SYNC_HOSTS_COUNT
        prefs -= KEY_LAST_RULES_SYNC_ALTER_COUNT
    }

    suspend fun setIpv6Mode(mode: Int) {
        editAndTrack { prefs ->
            val current = prefs[KEY_IPV6_MODE] ?: when {
                prefs[KEY_BLOCK_IPV6] == true -> IPV6_MODE_ONLY_V4
                prefs[KEY_ENABLE_IPV6] == true -> IPV6_MODE_FULL_V6
                else -> IPV6_MODE_EXCLUDE_V6
            }
            if (current != mode || prefs.contains(KEY_BLOCK_IPV6) || prefs.contains(KEY_ENABLE_IPV6)) {
                prefs[KEY_IPV6_MODE] = mode
                prefs.remove(KEY_BLOCK_IPV6)
                prefs.remove(KEY_ENABLE_IPV6)
                current != mode
            } else {
                false
            }
        }
    }

    /**
     * Exports all portable user preferences as a versioned (`schema_version: 1`) UTF-8 JSON string.
     * Excludes device-local runtime metadata (`last_update_check`), CA keys/certificates, and logs.
     */
    suspend fun exportBackupJson(): String {
        val prefs = dataStore.data.first()
        val snapshot = readSnapshot(prefs)
        return SettingsBackupCodec.encode(snapshot)
    }

    /**
     * Parses and validates a backup JSON string without modifying any stored preferences.
     * Throws [BackupValidationException] if the file is malformed, oversized, unsupported, or invalid.
     */
    fun previewBackupJson(jsonText: String): BackupPreview = SettingsBackupCodec.parseAndValidate(jsonText).toPreview()

    /**
     * Validates and atomically imports selected sections from a JSON backup string.
     * Throws [BackupValidationException] before modifying DataStore if any field is invalid.
     */
    suspend fun importBackupJson(
        jsonText: String,
        options: BackupImportOptions = BackupImportOptions()
    ): BackupImportResult {
        val validated = SettingsBackupCodec.parseAndValidate(jsonText)
        if (!options.importGeneralSettings && !options.importAppFilterLists) {
            throw BackupValidationException(
                error = BackupValidationError.NoSectionsSelected,
                message = "Select at least one section to restore."
            )
        }

        val applyGeneral = options.importGeneralSettings && !validated.general.isEmpty
        val applyAppFilters = options.importAppFilterLists && !validated.appFilters.isEmpty
        if (!applyGeneral && !applyAppFilters) {
            throw BackupValidationException(
                error = BackupValidationError.SelectedSectionsUnavailable,
                message = "The selected sections are not present in this backup."
            )
        }

        var vpnChanged = false
        dataStore.edit { prefs ->
            val before = readSnapshot(prefs)

            if (applyGeneral) {
                val g = validated.general
                g.nameservers?.let { next ->
                    val serialized = next.joinToString(",")
                    if (before.nameservers != next) vpnChanged = true
                    prefs[KEY_NAMESERVERS] = serialized
                }
                g.bootstrapDns?.let { next ->
                    val serialized = next.joinToString(",")
                    if (before.bootstrapDns != next) vpnChanged = true
                    prefs[KEY_BOOTSTRAP_DNS] = serialized
                }
                g.checkHostname?.let { next ->
                    if (before.checkHostname != next) vpnChanged = true
                    prefs[KEY_CHECK_HOSTNAME] = next
                }
                g.mtu?.let { next ->
                    if (before.mtu != next) vpnChanged = true
                    prefs[KEY_MTU] = next
                }
                g.logLevel?.let { next ->
                    if (before.logLevel != next) vpnChanged = true
                    prefs[KEY_LOG_LEVEL] = next
                }
                g.ipv6Mode?.let { next ->
                    if (before.ipv6Mode != next) vpnChanged = true
                    prefs[KEY_IPV6_MODE] = next
                    prefs -= KEY_BLOCK_IPV6
                    prefs -= KEY_ENABLE_IPV6
                }
                g.bypassLan?.let { next ->
                    if (before.bypassLan != next) vpnChanged = true
                    prefs[KEY_BYPASS_LAN] = next
                }
                g.runMode?.let { next ->
                    if (before.runMode != next) vpnChanged = true
                    prefs[KEY_RUN_MODE] = next
                }
                g.proxyHost?.let { next ->
                    if (before.proxyHost != next) vpnChanged = true
                    prefs[KEY_PROXY_HOST] = next
                }
                g.proxyPort?.let { next ->
                    if (before.proxyPort != next) vpnChanged = true
                    prefs[KEY_PROXY_PORT] = next
                }
                g.activateOnStartup?.let { prefs[KEY_ACTIVATE_ON_STARTUP] = it }
                g.activateOnBoot?.let { prefs[KEY_ACTIVATE_ON_BOOT] = it }
                g.skipCertCheck?.let { prefs[KEY_SKIP_CERT_CHECK] = it }
                g.language?.let { prefs[KEY_LANGUAGE] = it }
                g.autoUpdateCheck?.let { prefs[KEY_AUTO_UPDATE_CHECK] = it }
                g.updateCheckInterval?.let { prefs[KEY_UPDATE_CHECK_INTERVAL] = it }
                g.customRulesJson?.let { next ->
                    if (next.isBlank()) {
                        prefs -= KEY_CUSTOM_RULES_JSON
                    } else {
                        prefs[KEY_CUSTOM_RULES_JSON] = next
                    }
                }
                g.excludeDomains?.let { next ->
                    if (next.isEmpty()) {
                        prefs -= KEY_EXCLUDE_DOMAINS
                    } else {
                        prefs[KEY_EXCLUDE_DOMAINS] = next.joinToString(",")
                    }
                }
                g.ruleUpdateUrls?.let { next ->
                    if (next.isEmpty()) {
                        prefs -= KEY_RULE_UPDATE_URLS
                    } else {
                        prefs[KEY_RULE_UPDATE_URLS] = next.joinToString("\n")
                    }
                }
            }

            if (applyAppFilters) {
                val f = validated.appFilters
                f.filterMode?.let { next ->
                    if (before.filterMode != next) vpnChanged = true
                    prefs[KEY_FILTER_MODE] = next
                }
                f.whitelistPackages?.let { next ->
                    if (before.whitelistPackages != next) vpnChanged = true
                    prefs[KEY_WHITELIST_PACKAGES] = next.joinToString(",")
                }
                f.autoBlacklistEnabled?.let { prefs[KEY_AUTO_BLACKLIST_ENABLED] = it }
                f.autoExcludedPackages?.let { next ->
                    if (before.autoExcludedPackages != next) vpnChanged = true
                    prefs[KEY_AUTO_EXCLUDED_PACKAGES] = next.joinToString(",")
                }
            }
        }

        if (vpnChanged) VpnStatusManager.markPendingChanges()
        return BackupImportResult(
            sourcePlatform = validated.sourcePlatform,
            restoredGeneralSettings = applyGeneral,
            restoredAppFilterLists = applyAppFilters,
            vpnSettingsChanged = vpnChanged
        )
    }

    /**
     * Restores all user preferences to factory defaults atomically while keeping
     * the local CA certificate, private key, and runtime metadata untouched.
     */
    suspend fun resetToDefaults(): Boolean {
        val defaultNameservers = DEFAULT_NAMESERVERS.split(",").filter { it.isNotBlank() }
        val defaultBootstrapDns = DEFAULT_BOOTSTRAP_DNS.split(",").filter { it.isNotBlank() }
        var vpnChanged = false

        dataStore.edit { prefs ->
            val before = readSnapshot(prefs)
            vpnChanged = before.nameservers != defaultNameservers ||
                before.bootstrapDns != defaultBootstrapDns ||
                before.checkHostname != true ||
                before.mtu != 1500 ||
                before.logLevel != "info" ||
                before.filterMode != FILTER_MODE_NONE ||
                before.whitelistPackages.isNotEmpty() ||
                before.autoExcludedPackages.isNotEmpty() ||
                before.bypassLan != true ||
                before.ipv6Mode != IPV6_MODE_EXCLUDE_V6 ||
                before.runMode != MODE_VPN ||
                before.proxyHost != DEFAULT_PROXY_HOST ||
                before.proxyPort != DEFAULT_PROXY_PORT

            prefs -= KEY_NAMESERVERS
            prefs -= KEY_BOOTSTRAP_DNS
            prefs -= KEY_CHECK_HOSTNAME
            prefs -= KEY_MTU
            prefs -= KEY_LOG_LEVEL
            prefs -= KEY_ACTIVATE_ON_STARTUP
            prefs -= KEY_ACTIVATE_ON_BOOT
            prefs -= KEY_SKIP_CERT_CHECK
            prefs -= KEY_LANGUAGE
            prefs -= KEY_FILTER_MODE
            prefs -= KEY_WHITELIST_PACKAGES
            prefs -= KEY_AUTO_BLACKLIST_ENABLED
            prefs -= KEY_AUTO_EXCLUDED_PACKAGES
            prefs -= KEY_BYPASS_LAN
            prefs -= KEY_IPV6_MODE
            prefs -= KEY_AUTO_UPDATE_CHECK
            prefs -= KEY_UPDATE_CHECK_INTERVAL
            prefs -= KEY_RUN_MODE
            prefs -= KEY_PROXY_HOST
            prefs -= KEY_PROXY_PORT
            prefs -= KEY_ENABLE_IPV6
            prefs -= KEY_BLOCK_IPV6
            prefs -= KEY_CUSTOM_RULES_JSON
            prefs -= KEY_EXCLUDE_DOMAINS
            prefs -= KEY_RULE_UPDATE_URLS
            prefs -= KEY_LAST_RULES_SYNC_TIME
            prefs -= KEY_LAST_RULES_SYNC_SOURCE
            prefs -= KEY_LAST_RULES_SYNC_HOSTS_COUNT
            prefs -= KEY_LAST_RULES_SYNC_ALTER_COUNT
        }

        if (vpnChanged) VpnStatusManager.markPendingChanges()
        return vpnChanged
    }

    private fun readSnapshot(prefs: Preferences): AndroidSettingsSnapshot =
        decodeConfigSnapshot(prefs).toAndroidSettingsSnapshot()

    private fun decodeConfigSnapshot(prefs: Preferences): ConfigSnapshot {
        val effectiveIpv6Mode = prefs[KEY_IPV6_MODE] ?: when {
            prefs[KEY_BLOCK_IPV6] == true -> IPV6_MODE_ONLY_V4
            prefs[KEY_ENABLE_IPV6] == true -> IPV6_MODE_FULL_V6
            else -> IPV6_MODE_EXCLUDE_V6
        }
        return ConfigSnapshot(
            nameservers = (prefs[KEY_NAMESERVERS] ?: DEFAULT_NAMESERVERS).split(",").filter { it.isNotBlank() },
            bootstrapDns = (prefs[KEY_BOOTSTRAP_DNS] ?: DEFAULT_BOOTSTRAP_DNS).split(",").filter { it.isNotBlank() },
            checkHostname = prefs[KEY_CHECK_HOSTNAME] ?: true,
            mtu = prefs[KEY_MTU] ?: 1500,
            logLevel = prefs[KEY_LOG_LEVEL] ?: "info",
            activateOnStartup = prefs[KEY_ACTIVATE_ON_STARTUP] ?: true,
            activateOnBoot = prefs[KEY_ACTIVATE_ON_BOOT] ?: false,
            skipCertCheck = prefs[KEY_SKIP_CERT_CHECK] ?: false,
            language = prefs[KEY_LANGUAGE] ?: LANGUAGE_SYSTEM,
            filterMode = prefs[KEY_FILTER_MODE] ?: FILTER_MODE_NONE,
            whitelistPackages =
                prefs[KEY_WHITELIST_PACKAGES]?.split(",")?.filter { it.isNotBlank() }?.toSet() ?: emptySet(),
            autoBlacklistEnabled = prefs[KEY_AUTO_BLACKLIST_ENABLED] ?: false,
            autoExcludedPackages =
                prefs[KEY_AUTO_EXCLUDED_PACKAGES]?.split(",")?.filter { it.isNotBlank() }?.toSet() ?: emptySet(),
            bypassLan = prefs[KEY_BYPASS_LAN] ?: true,
            ipv6Mode = effectiveIpv6Mode,
            autoUpdateCheck = prefs[KEY_AUTO_UPDATE_CHECK] ?: true,
            updateCheckInterval = prefs[KEY_UPDATE_CHECK_INTERVAL] ?: UPDATE_INTERVAL_DAILY,
            lastUpdateCheck = prefs[KEY_LAST_UPDATE_CHECK] ?: 0L,
            runMode = when (prefs[KEY_RUN_MODE]) {
                MODE_PROXY -> MODE_PROXY
                else -> MODE_VPN
            },
            proxyHost = prefs[KEY_PROXY_HOST]?.takeIf { it.isNotBlank() } ?: DEFAULT_PROXY_HOST,
            proxyPort = prefs[KEY_PROXY_PORT] ?: DEFAULT_PROXY_PORT,
            customRulesJson = prefs[KEY_CUSTOM_RULES_JSON].orEmpty(),
            excludeDomains = prefs[KEY_EXCLUDE_DOMAINS]
                ?.split(",")
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList(),
            ruleUpdateUrls = prefs[KEY_RULE_UPDATE_URLS]
                ?.split("\n")
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList()
        )
    }
}
