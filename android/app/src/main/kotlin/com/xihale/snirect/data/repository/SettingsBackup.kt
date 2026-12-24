package com.xihale.snirect.data.repository

import com.xihale.snirect.util.SettingsValidator
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import java.time.Instant

/**
 * Options controlling which sections of a validated backup are restored on Android.
 */
data class BackupImportOptions(
    val importGeneralSettings: Boolean = true,
    val importAppFilterLists: Boolean = true,
)

/**
 * Summary of a validated backup file presented to the user before confirming restore.
 */
data class BackupPreview(
    val schemaVersion: Int,
    val sourcePlatform: String?,
    val hasGeneralSettings: Boolean,
    val hasAppFilterLists: Boolean,
    val nameserverCount: Int,
    val bootstrapDnsCount: Int,
    val whitelistPackageCount: Int,
    val autoExcludedPackageCount: Int,
)

/**
 * Outcome of an applied backup import.
 */
data class BackupImportResult(
    val sourcePlatform: String?,
    val restoredGeneralSettings: Boolean,
    val restoredAppFilterLists: Boolean,
    val vpnSettingsChanged: Boolean,
)

/**
 * Typed validation error thrown before any preference is modified.
 */
class BackupValidationException(message: String, cause: Throwable? = null) : Exception(message, cause)

@Serializable
internal data class SettingsBackupDocument(
    @SerialName("schema_version") val schemaVersion: Int? = null,
    @SerialName("platform") val platform: String? = null,
    @SerialName("exported_at") val exportedAt: String? = null,
    @SerialName("shared") val shared: SharedSettingsBackup? = null,
    @SerialName("android") val android: AndroidSettingsBackup? = null,
)

@Serializable
internal data class SharedSettingsBackup(
    @SerialName("nameservers") val nameservers: List<String>? = null,
    @SerialName("bootstrap_dns") val bootstrapDns: List<String>? = null,
    @SerialName("log_level") val logLevel: String? = null,
    @SerialName("ipv6") val ipv6: Boolean? = null,
    @SerialName("check_hostname") val checkHostname: JsonElement? = null,
    @SerialName("exclude_domains") val excludeDomains: List<String>? = null,
    @SerialName("custom_rules_json") val customRulesJson: String? = null,
    @SerialName("rule_update_urls") val ruleUpdateUrls: List<String>? = null,
)

@Serializable
internal data class AndroidSettingsBackup(
    @SerialName("mtu") val mtu: Int? = null,
    @SerialName("ipv6_mode") val ipv6Mode: Int? = null,
    @SerialName("bypass_lan") val bypassLan: Boolean? = null,
    @SerialName("activate_on_startup") val activateOnStartup: Boolean? = null,
    @SerialName("activate_on_boot") val activateOnBoot: Boolean? = null,
    @SerialName("skip_cert_check") val skipCertCheck: Boolean? = null,
    @SerialName("language") val language: String? = null,
    @SerialName("auto_update_check") val autoUpdateCheck: Boolean? = null,
    @SerialName("update_check_interval") val updateCheckInterval: Int? = null,
    @SerialName("filter_mode") val filterMode: Int? = null,
    @SerialName("whitelist_packages") val whitelistPackages: List<String>? = null,
    @SerialName("auto_blacklist_enabled") val autoBlacklistEnabled: Boolean? = null,
    @SerialName("auto_excluded_packages") val autoExcludedPackages: List<String>? = null,
)

internal data class ValidatedGeneralSettings(
    val nameservers: List<String>? = null,
    val bootstrapDns: List<String>? = null,
    val logLevel: String? = null,
    val checkHostname: Boolean? = null,
    val excludeDomains: List<String>? = null,
    val customRulesJson: String? = null,
    val ruleUpdateUrls: List<String>? = null,
    val mtu: Int? = null,
    val ipv6Mode: Int? = null,
    val bypassLan: Boolean? = null,
    val activateOnStartup: Boolean? = null,
    val activateOnBoot: Boolean? = null,
    val skipCertCheck: Boolean? = null,
    val language: String? = null,
    val autoUpdateCheck: Boolean? = null,
    val updateCheckInterval: Int? = null,
) {
    val isEmpty: Boolean
        get() = nameservers == null &&
            bootstrapDns == null &&
            logLevel == null &&
            checkHostname == null &&
            excludeDomains == null &&
            customRulesJson == null &&
            ruleUpdateUrls == null &&
            mtu == null &&
            ipv6Mode == null &&
            bypassLan == null &&
            activateOnStartup == null &&
            activateOnBoot == null &&
            skipCertCheck == null &&
            language == null &&
            autoUpdateCheck == null &&
            updateCheckInterval == null
}

internal data class ValidatedAppFilterLists(
    val filterMode: Int? = null,
    val whitelistPackages: Set<String>? = null,
    val autoBlacklistEnabled: Boolean? = null,
    val autoExcludedPackages: Set<String>? = null,
) {
    val isEmpty: Boolean
        get() = filterMode == null &&
            whitelistPackages == null &&
            autoBlacklistEnabled == null &&
            autoExcludedPackages == null
}

internal data class ValidatedAndroidBackup(
    val schemaVersion: Int,
    val sourcePlatform: String?,
    val general: ValidatedGeneralSettings,
    val appFilters: ValidatedAppFilterLists,
) {
    fun toPreview(): BackupPreview = BackupPreview(
        schemaVersion = schemaVersion,
        sourcePlatform = sourcePlatform,
        hasGeneralSettings = !general.isEmpty,
        hasAppFilterLists = !appFilters.isEmpty,
        nameserverCount = general.nameservers?.size ?: 0,
        bootstrapDnsCount = general.bootstrapDns?.size ?: 0,
        whitelistPackageCount = appFilters.whitelistPackages?.size ?: 0,
        autoExcludedPackageCount = appFilters.autoExcludedPackages?.size ?: 0,
    )
}

internal data class AndroidSettingsSnapshot(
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
    val excludeDomains: List<String> = emptyList(),
    val customRulesJson: String = "",
    val ruleUpdateUrls: List<String> = emptyList(),
)

/**
 * Pure JVM codec and validator for cross-platform Snirect JSON backups (`schema_version: 1`).
 */
object SettingsBackupCodec {
    const val CURRENT_SCHEMA_VERSION = 1
    const val MAX_BACKUP_BYTES = 1_048_576 // 1 MiB
    const val DEFAULT_BACKUP_FILENAME = "snirect-settings-backup.json"

    private val VALID_LOG_LEVELS = setOf("debug", "info", "warn", "error")
    private val VALID_LANGUAGES = setOf(ConfigRepository.LANGUAGE_SYSTEM, "en", "zh")
    private val VALID_IPV6_MODES = setOf(
        ConfigRepository.IPV6_MODE_ONLY_V4,
        ConfigRepository.IPV6_MODE_EXCLUDE_V6,
        ConfigRepository.IPV6_MODE_FULL_V6,
    )
    private val VALID_FILTER_MODES = setOf(
        ConfigRepository.FILTER_MODE_NONE,
        ConfigRepository.FILTER_MODE_WHITELIST,
        ConfigRepository.FILTER_MODE_BLACKLIST,
    )
    private val VALID_UPDATE_INTERVALS = setOf(
        ConfigRepository.UPDATE_INTERVAL_EVERY_LAUNCH,
        ConfigRepository.UPDATE_INTERVAL_DAILY,
        ConfigRepository.UPDATE_INTERVAL_WEEKLY,
    )

    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
        encodeDefaults = true
        explicitNulls = false
    }

    internal fun encode(
        snapshot: AndroidSettingsSnapshot,
        exportedAt: String = Instant.now().toString(),
    ): String {
        val doc = SettingsBackupDocument(
            schemaVersion = CURRENT_SCHEMA_VERSION,
            platform = "android",
            exportedAt = exportedAt,
            shared = SharedSettingsBackup(
                nameservers = snapshot.nameservers,
                bootstrapDns = snapshot.bootstrapDns,
                logLevel = snapshot.logLevel.lowercase(),
                ipv6 = snapshot.ipv6Mode == ConfigRepository.IPV6_MODE_FULL_V6,
                checkHostname = JsonPrimitive(if (snapshot.checkHostname) "loose" else "off"),
                excludeDomains = snapshot.excludeDomains,
                customRulesJson = snapshot.customRulesJson,
                ruleUpdateUrls = snapshot.ruleUpdateUrls,
            ),
            android = AndroidSettingsBackup(
                mtu = snapshot.mtu,
                ipv6Mode = snapshot.ipv6Mode,
                bypassLan = snapshot.bypassLan,
                activateOnStartup = snapshot.activateOnStartup,
                activateOnBoot = snapshot.activateOnBoot,
                skipCertCheck = snapshot.skipCertCheck,
                language = snapshot.language,
                autoUpdateCheck = snapshot.autoUpdateCheck,
                updateCheckInterval = snapshot.updateCheckInterval,
                filterMode = snapshot.filterMode,
                whitelistPackages = snapshot.whitelistPackages.sorted(),
                autoBlacklistEnabled = snapshot.autoBlacklistEnabled,
                autoExcludedPackages = snapshot.autoExcludedPackages.sorted(),
            ),
        )
        return json.encodeToString(doc)
    }

    internal fun parseAndValidate(jsonText: String): ValidatedAndroidBackup {
        val byteSize = jsonText.toByteArray(Charsets.UTF_8).size
        if (byteSize > MAX_BACKUP_BYTES) {
            throw BackupValidationException(
                "Backup file exceeds the 1 MiB size limit ($byteSize bytes)."
            )
        }
        if (jsonText.isBlank()) {
            throw BackupValidationException("Backup file is empty.")
        }

        val doc = try {
            json.decodeFromString<SettingsBackupDocument>(jsonText)
        } catch (e: SerializationException) {
            throw BackupValidationException("Invalid JSON backup format: ${e.message ?: "malformed JSON"}", e)
        } catch (e: IllegalArgumentException) {
            throw BackupValidationException("Invalid JSON backup format: ${e.message ?: "malformed JSON"}", e)
        }

        val schemaVersion = doc.schemaVersion
            ?: throw BackupValidationException("Missing required field 'schema_version'.")
        if (schemaVersion > CURRENT_SCHEMA_VERSION) {
            throw BackupValidationException(
                "Unsupported backup schema_version $schemaVersion (maximum supported is $CURRENT_SCHEMA_VERSION)."
            )
        }
        if (schemaVersion < 1) {
            throw BackupValidationException("Invalid backup schema_version: $schemaVersion.")
        }

        val shared = doc.shared
        val android = doc.android

        val validatedNameservers = shared?.nameservers?.let { validateNameservers(it) }
        val validatedBootstrapDns = shared?.bootstrapDns?.let { validateBootstrapDns(it) }
        val validatedLogLevel = shared?.logLevel?.let { validateLogLevel(it) }
        val validatedCheckHostname = shared?.checkHostname?.let { parseCheckHostname(it) }
        val validatedExcludeDomains = shared?.excludeDomains?.let { validateExcludeDomains(it) }
        val validatedCustomRulesJson = shared?.customRulesJson?.let { validateCustomRulesJson(it) }
        val validatedRuleUpdateUrls = shared?.ruleUpdateUrls?.let { validateRuleUpdateUrls(it) }

        val validatedMtu = android?.mtu?.let { mtu ->
            when (val result = SettingsValidator.validateMtu(mtu.toString())) {
                is SettingsValidator.MtuValidationResult.Valid -> result.value
                SettingsValidator.MtuValidationResult.OutOfRange ->
                    throw BackupValidationException(
                        "Invalid MTU '$mtu': must be between ${SettingsValidator.MIN_MTU} and ${SettingsValidator.MAX_MTU}."
                    )
            }
        }

        val validatedIpv6Mode = when {
            android?.ipv6Mode != null -> {
                if (android.ipv6Mode !in VALID_IPV6_MODES) {
                    throw BackupValidationException("Invalid ipv6_mode '${android.ipv6Mode}'.")
                }
                android.ipv6Mode
            }
            shared?.ipv6 != null -> {
                if (shared.ipv6) ConfigRepository.IPV6_MODE_FULL_V6 else ConfigRepository.IPV6_MODE_EXCLUDE_V6
            }
            else -> null
        }

        val validatedLanguage = android?.language?.let { lang ->
            if (lang !in VALID_LANGUAGES) {
                throw BackupValidationException("Invalid language '$lang'.")
            }
            lang
        }

        val validatedUpdateInterval = android?.updateCheckInterval?.let { interval ->
            if (interval !in VALID_UPDATE_INTERVALS) {
                throw BackupValidationException("Invalid update_check_interval '$interval'.")
            }
            interval
        }

        val validatedFilterMode = android?.filterMode?.let { mode ->
            if (mode !in VALID_FILTER_MODES) {
                throw BackupValidationException("Invalid filter_mode '$mode'.")
            }
            mode
        }

        val validatedWhitelist = android?.whitelistPackages?.let {
            validatePackageList(it, "whitelist_packages")
        }
        val validatedAutoExcluded = android?.autoExcludedPackages?.let {
            validatePackageList(it, "auto_excluded_packages")
        }

        val general = ValidatedGeneralSettings(
            nameservers = validatedNameservers,
            bootstrapDns = validatedBootstrapDns,
            logLevel = validatedLogLevel,
            checkHostname = validatedCheckHostname,
            excludeDomains = validatedExcludeDomains,
            customRulesJson = validatedCustomRulesJson,
            ruleUpdateUrls = validatedRuleUpdateUrls,
            mtu = validatedMtu,
            ipv6Mode = validatedIpv6Mode,
            bypassLan = android?.bypassLan,
            activateOnStartup = android?.activateOnStartup,
            activateOnBoot = android?.activateOnBoot,
            skipCertCheck = android?.skipCertCheck,
            language = validatedLanguage,
            autoUpdateCheck = android?.autoUpdateCheck,
            updateCheckInterval = validatedUpdateInterval,
        )

        val appFilters = ValidatedAppFilterLists(
            filterMode = validatedFilterMode,
            whitelistPackages = validatedWhitelist,
            autoBlacklistEnabled = android?.autoBlacklistEnabled,
            autoExcludedPackages = validatedAutoExcluded,
        )

        if (general.isEmpty && appFilters.isEmpty) {
            throw BackupValidationException("Backup file contains no recognized settings to restore.")
        }

        return ValidatedAndroidBackup(
            schemaVersion = schemaVersion,
            sourcePlatform = doc.platform?.trim()?.lowercase()?.takeIf { it.isNotEmpty() },
            general = general,
            appFilters = appFilters,
        )
    }

    private fun validateNameservers(entries: List<String>): List<String> {
        val validated = mutableListOf<String>()
        for (raw in entries) {
            when (val result = SettingsValidator.validateUpstreamDns(raw, validated)) {
                is SettingsValidator.UpstreamDnsValidationResult.Valid -> validated.add(result.normalized)
                SettingsValidator.UpstreamDnsValidationResult.Blank ->
                    throw BackupValidationException("Upstream DNS list contains an empty entry.")
                SettingsValidator.UpstreamDnsValidationResult.InvalidFormat ->
                    throw BackupValidationException("Invalid upstream DNS entry: '$raw'.")
                SettingsValidator.UpstreamDnsValidationResult.Duplicate ->
                    throw BackupValidationException("Duplicate upstream DNS entry: '$raw'.")
            }
        }
        return validated
    }

    private fun validateBootstrapDns(entries: List<String>): List<String> {
        val cleaned = mutableListOf<String>()
        for (raw in entries) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.contains(',')) {
                throw BackupValidationException("Invalid bootstrap DNS entry: '$raw'.")
            }
            when (val result = SettingsValidator.validateBootstrapDns(trimmed)) {
                is SettingsValidator.BootstrapDnsValidationResult.Valid -> {
                    if (result.entries.size != 1) {
                        throw BackupValidationException("Invalid bootstrap DNS entry: '$raw'.")
                    }
                    cleaned.add(result.entries.first())
                }
                is SettingsValidator.BootstrapDnsValidationResult.Invalid ->
                    throw BackupValidationException("Invalid bootstrap DNS entry: '${result.invalidEntry}'.")
            }
        }
        return cleaned
    }

    private fun validateLogLevel(raw: String): String {
        val normalized = raw.trim().lowercase()
        if (normalized !in VALID_LOG_LEVELS) {
            throw BackupValidationException("Invalid log_level '$raw': expected debug, info, warn, or error.")
        }
        return normalized
    }

    private fun parseCheckHostname(element: JsonElement): Boolean {
        val primitive = element as? JsonPrimitive
            ?: throw BackupValidationException("Invalid check_hostname value: expected boolean or string.")
        if (!primitive.isString) {
            return primitive.booleanOrNull
                ?: throw BackupValidationException("Invalid check_hostname value: '${primitive.content}'.")
        }
        return when (primitive.content.trim().lowercase()) {
            "strict", "loose" -> true
            "off" -> false
            else -> throw BackupValidationException(
                "Invalid check_hostname value '${primitive.content}': expected strict, loose, off, or boolean."
            )
        }
    }

    private fun validatePackageList(entries: List<String>, fieldName: String): Set<String> {
        val result = linkedSetOf<String>()
        for (raw in entries) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.contains(',') || trimmed.any { it.isWhitespace() }) {
                throw BackupValidationException("Invalid package name '$raw' in '$fieldName'.")
            }
            result.add(trimmed)
        }
        return result
    }

    private fun validateExcludeDomains(entries: List<String>): List<String> {
        val validated = mutableListOf<String>()
        for (raw in entries) {
            when (val result = SettingsValidator.validateExcludeDomainPattern(raw, validated)) {
                is SettingsValidator.ExcludeDomainValidationResult.Valid -> validated.add(result.normalized)
                SettingsValidator.ExcludeDomainValidationResult.Blank ->
                    throw BackupValidationException("Excluded domain list contains an empty entry.")
                SettingsValidator.ExcludeDomainValidationResult.InvalidFormat ->
                    throw BackupValidationException("Invalid excluded domain pattern: '$raw'.")
                SettingsValidator.ExcludeDomainValidationResult.Duplicate ->
                    throw BackupValidationException("Duplicate excluded domain pattern: '$raw'.")
            }
        }
        return validated
    }

    private fun validateCustomRulesJson(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val element = try {
            json.parseToJsonElement(trimmed)
        } catch (e: SerializationException) {
            throw BackupValidationException("Invalid custom_rules_json: ${e.message ?: "malformed JSON"}", e)
        } catch (e: IllegalArgumentException) {
            throw BackupValidationException("Invalid custom_rules_json: ${e.message ?: "malformed JSON"}", e)
        }
        if (element !is JsonObject && element !is JsonArray) {
            throw BackupValidationException("Invalid custom_rules_json: expected a JSON object or array.")
        }
        return trimmed
    }

    private fun validateRuleUpdateUrls(entries: List<String>): List<String> {
        val validated = mutableListOf<String>()
        for (raw in entries) {
            when (val result = SettingsValidator.validateRuleUpdateUrl(raw, validated)) {
                is SettingsValidator.RuleUpdateUrlValidationResult.Valid -> validated.add(result.normalized)
                SettingsValidator.RuleUpdateUrlValidationResult.Blank ->
                    throw BackupValidationException("Rule update URL list contains an empty entry.")
                SettingsValidator.RuleUpdateUrlValidationResult.InvalidFormat ->
                    throw BackupValidationException("Invalid rule update URL: '$raw'.")
                SettingsValidator.RuleUpdateUrlValidationResult.Duplicate ->
                    throw BackupValidationException("Duplicate rule update URL: '$raw'.")
            }
        }
        return validated
    }
}
