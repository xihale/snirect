package com.xihale.snirect.data.repository

import com.xihale.snirect.util.CustomRulesOverlayCodec
import com.xihale.snirect.util.OverlayParseException
import com.xihale.snirect.util.RuleValidator
import com.xihale.snirect.util.SettingsValidator
import java.time.Instant
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/**
 * Options controlling which sections of a validated backup are restored on Android.
 */
data class BackupImportOptions(val importGeneralSettings: Boolean = true, val importAppFilterLists: Boolean = true)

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
    val customRuleCount: Int = 0,
    val excludeDomainCount: Int = 0,
    val runMode: String? = null,
    val proxyHost: String? = null,
    val proxyPort: Int? = null,
    val ruleUpdateUrlCount: Int = 0
)

/**
 * Validated backup payload and its UI preview prepared off the main thread for reuse on import confirmation.
 */
class PreparedBackupImport internal constructor(
    val preview: BackupPreview,
    internal val validated: ValidatedAndroidBackup
)

/**
 * Outcome of an applied backup import.
 */
data class BackupImportResult(
    val sourcePlatform: String?,
    val restoredGeneralSettings: Boolean,
    val restoredAppFilterLists: Boolean,
    val vpnSettingsChanged: Boolean
)

/**
 * Typed, UI-agnostic validation failure reasons for backup parsing and import.
 * Mapped to localized user-facing messages in the Android UI layer.
 */
sealed interface BackupValidationError {
    data object FileTooLarge : BackupValidationError
    data object EmptyFile : BackupValidationError
    data object InvalidJson : BackupValidationError
    data object MissingSchemaVersion : BackupValidationError
    data class UnsupportedSchemaVersion(val version: Int, val maxSupported: Int) : BackupValidationError
    data class InvalidSchemaVersion(val version: Int) : BackupValidationError
    data object NoRecognizedSettings : BackupValidationError
    data object NoSectionsSelected : BackupValidationError
    data object SelectedSectionsUnavailable : BackupValidationError
    data class InvalidMtu(val min: Int, val max: Int) : BackupValidationError
    data object InvalidIpv6Mode : BackupValidationError
    data object InvalidLanguage : BackupValidationError
    data object InvalidUpdateCheckInterval : BackupValidationError
    data object InvalidFilterMode : BackupValidationError
    data object InvalidRunMode : BackupValidationError
    data object InvalidProxyHost : BackupValidationError
    data class InvalidProxyPort(val min: Int, val max: Int) : BackupValidationError
    data object EmptyUpstreamDnsEntry : BackupValidationError
    data object InvalidUpstreamDns : BackupValidationError
    data object DuplicateUpstreamDns : BackupValidationError
    data object InvalidBootstrapDns : BackupValidationError
    data object InvalidLogLevel : BackupValidationError
    data object InvalidCheckHostname : BackupValidationError
    data object InvalidPackageName : BackupValidationError
    data object InvalidCustomRules : BackupValidationError
    data object InvalidExcludeDomain : BackupValidationError
    data object InvalidRuleUpdateUrl : BackupValidationError
}

/**
 * Typed validation error thrown before any preference is modified.
 */
class BackupValidationException(
    val error: BackupValidationError,
    message: String = error.toString(),
    cause: Throwable? = null
) : Exception(message, cause)

@Serializable
internal data class SettingsBackupDocument(
    @SerialName("schema_version") val schemaVersion: Int? = null,
    @SerialName("platform") val platform: String? = null,
    @SerialName("exported_at") val exportedAt: String? = null,
    @SerialName("shared") val shared: SharedSettingsBackup? = null,
    @SerialName("android") val android: AndroidSettingsBackup? = null
)

@Serializable
internal data class SharedSettingsBackup(
    @SerialName("nameservers") val nameservers: List<String>? = null,
    @SerialName("bootstrap_dns") val bootstrapDns: List<String>? = null,
    @SerialName("log_level") val logLevel: String? = null,
    @SerialName("ipv6") val ipv6: Boolean? = null,
    @SerialName("check_hostname") val checkHostname: JsonElement? = null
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
    @SerialName("run_mode") val runMode: String? = null,
    @SerialName("proxy_host") val proxyHost: String? = null,
    @SerialName("proxy_port") val proxyPort: Int? = null,
    @SerialName("custom_rules_json") val customRulesJson: String? = null,
    @SerialName("exclude_domains") val excludeDomains: List<String>? = null,
    @SerialName("rule_update_urls") val ruleUpdateUrls: List<String>? = null
)

internal data class ValidatedGeneralSettings(
    val nameservers: List<String>? = null,
    val bootstrapDns: List<String>? = null,
    val logLevel: String? = null,
    val checkHostname: Boolean? = null,
    val mtu: Int? = null,
    val ipv6Mode: Int? = null,
    val bypassLan: Boolean? = null,
    val activateOnStartup: Boolean? = null,
    val activateOnBoot: Boolean? = null,
    val skipCertCheck: Boolean? = null,
    val language: String? = null,
    val autoUpdateCheck: Boolean? = null,
    val updateCheckInterval: Int? = null,
    val runMode: String? = null,
    val proxyHost: String? = null,
    val proxyPort: Int? = null,
    val customRulesJson: String? = null,
    val customRuleCount: Int = 0,
    val excludeDomains: List<String>? = null,
    val ruleUpdateUrls: List<String>? = null
) {
    val isEmpty: Boolean
        get() = nameservers == null &&
            bootstrapDns == null &&
            logLevel == null &&
            checkHostname == null &&
            mtu == null &&
            ipv6Mode == null &&
            bypassLan == null &&
            activateOnStartup == null &&
            activateOnBoot == null &&
            skipCertCheck == null &&
            language == null &&
            autoUpdateCheck == null &&
            updateCheckInterval == null &&
            runMode == null &&
            proxyHost == null &&
            proxyPort == null &&
            customRulesJson == null &&
            excludeDomains == null &&
            ruleUpdateUrls == null
}

internal data class ValidatedAppFilterLists(
    val filterMode: Int? = null,
    val whitelistPackages: Set<String>? = null,
    val autoBlacklistEnabled: Boolean? = null,
    val autoExcludedPackages: Set<String>? = null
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
    val appFilters: ValidatedAppFilterLists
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
        customRuleCount = general.customRuleCount,
        excludeDomainCount = general.excludeDomains?.size ?: 0,
        runMode = general.runMode,
        proxyHost = general.proxyHost,
        proxyPort = general.proxyPort,
        ruleUpdateUrlCount = general.ruleUpdateUrls?.size ?: 0
    )
}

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
        ConfigRepository.IPV6_MODE_FULL_V6
    )
    private val VALID_FILTER_MODES = setOf(
        ConfigRepository.FILTER_MODE_NONE,
        ConfigRepository.FILTER_MODE_WHITELIST,
        ConfigRepository.FILTER_MODE_BLACKLIST
    )
    private val VALID_UPDATE_INTERVALS = setOf(
        ConfigRepository.UPDATE_INTERVAL_EVERY_LAUNCH,
        ConfigRepository.UPDATE_INTERVAL_DAILY,
        ConfigRepository.UPDATE_INTERVAL_WEEKLY
    )
    private val VALID_RUN_MODES = setOf(
        ConfigRepository.MODE_VPN,
        ConfigRepository.MODE_PROXY
    )

    private data class ValidatedCustomRules(val normalizedJson: String, val ruleCount: Int)

    @Volatile
    internal var onEncodeForTest: (() -> Unit)? = null

    @Volatile
    internal var onParseAndValidateForTest: (() -> Unit)? = null

    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
        encodeDefaults = true
        explicitNulls = false
    }

    internal fun utf8ByteLengthBounded(text: String, maxBytes: Int): Int {
        var bytes = 0
        var index = 0
        val length = text.length
        while (index < length) {
            val ch = text[index]
            val code = ch.code
            val charBytes = when {
                code < 0x80 -> 1

                code < 0x800 -> 2

                Character.isHighSurrogate(ch) &&
                    index + 1 < length &&
                    Character.isLowSurrogate(text[index + 1]) -> {
                    index++
                    4
                }

                Character.isSurrogate(ch) -> 1

                else -> 3
            }
            bytes += charBytes
            if (bytes > maxBytes) {
                return bytes
            }
            index++
        }
        return bytes
    }

    internal fun encode(snapshot: ConfigSnapshot, exportedAt: String = Instant.now().toString()): String {
        onEncodeForTest?.invoke()
        val doc = SettingsBackupDocument(
            schemaVersion = CURRENT_SCHEMA_VERSION,
            platform = "android",
            exportedAt = exportedAt,
            shared = SharedSettingsBackup(
                nameservers = snapshot.nameservers,
                bootstrapDns = snapshot.bootstrapDns,
                logLevel = snapshot.logLevel.lowercase(),
                ipv6 = snapshot.ipv6Mode == ConfigRepository.IPV6_MODE_FULL_V6,
                checkHostname = JsonPrimitive(if (snapshot.checkHostname) "loose" else "off")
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
                runMode = snapshot.runMode,
                proxyHost = snapshot.proxyHost,
                proxyPort = snapshot.proxyPort,
                customRulesJson = snapshot.customRulesJson.takeIf { it.isNotBlank() },
                excludeDomains = snapshot.excludeDomains.takeIf { it.isNotEmpty() }?.sorted(),
                ruleUpdateUrls = snapshot.ruleUpdateUrls.takeIf { it.isNotEmpty() }
            )
        )
        return json.encodeToString(doc)
    }

    internal fun parseAndValidate(jsonText: String): ValidatedAndroidBackup {
        onParseAndValidateForTest?.invoke()
        val byteSize = utf8ByteLengthBounded(jsonText, MAX_BACKUP_BYTES)
        if (byteSize > MAX_BACKUP_BYTES) {
            throw BackupValidationException(
                error = BackupValidationError.FileTooLarge,
                message = "Backup file exceeds the 1 MiB size limit (>$MAX_BACKUP_BYTES bytes)."
            )
        }
        if (jsonText.isBlank()) {
            throw BackupValidationException(
                error = BackupValidationError.EmptyFile,
                message = "Backup file is empty."
            )
        }

        val doc = try {
            json.decodeFromString<SettingsBackupDocument>(jsonText)
        } catch (e: SerializationException) {
            throw BackupValidationException(
                error = BackupValidationError.InvalidJson,
                message = "Invalid JSON backup format: ${e.message ?: "malformed JSON"}",
                cause = e
            )
        } catch (e: IllegalArgumentException) {
            throw BackupValidationException(
                error = BackupValidationError.InvalidJson,
                message = "Invalid JSON backup format: ${e.message ?: "malformed JSON"}",
                cause = e
            )
        }

        val schemaVersion = doc.schemaVersion
            ?: throw BackupValidationException(
                error = BackupValidationError.MissingSchemaVersion,
                message = "Missing required field 'schema_version'."
            )
        if (schemaVersion > CURRENT_SCHEMA_VERSION) {
            throw BackupValidationException(
                error = BackupValidationError.UnsupportedSchemaVersion(
                    version = schemaVersion,
                    maxSupported = CURRENT_SCHEMA_VERSION
                ),
                message = "Unsupported backup schema_version $schemaVersion " +
                    "(maximum supported is $CURRENT_SCHEMA_VERSION)."
            )
        }
        if (schemaVersion < 1) {
            throw BackupValidationException(
                error = BackupValidationError.InvalidSchemaVersion(version = schemaVersion),
                message = "Invalid backup schema_version: $schemaVersion."
            )
        }

        val shared = doc.shared
        val android = doc.android

        val validatedNameservers = shared?.nameservers?.let { validateNameservers(it) }
        val validatedBootstrapDns = shared?.bootstrapDns?.let { validateBootstrapDns(it) }
        val validatedLogLevel = shared?.logLevel?.let { validateLogLevel(it) }
        val validatedCheckHostname = shared?.checkHostname?.let { parseCheckHostname(it) }

        val validatedMtu = android?.mtu?.let { mtu ->
            when (val result = SettingsValidator.validateMtu(mtu.toString())) {
                is SettingsValidator.MtuValidationResult.Valid -> result.value

                SettingsValidator.MtuValidationResult.OutOfRange ->
                    throw BackupValidationException(
                        error = BackupValidationError.InvalidMtu(
                            min = SettingsValidator.MIN_MTU,
                            max = SettingsValidator.MAX_MTU
                        ),
                        message = "Invalid MTU '$mtu': must be between " +
                            "${SettingsValidator.MIN_MTU} and ${SettingsValidator.MAX_MTU}."
                    )
            }
        }

        val validatedIpv6Mode = when {
            android?.ipv6Mode != null -> {
                if (android.ipv6Mode !in VALID_IPV6_MODES) {
                    throw BackupValidationException(
                        error = BackupValidationError.InvalidIpv6Mode,
                        message = "Invalid ipv6_mode '${android.ipv6Mode}'."
                    )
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
                throw BackupValidationException(
                    error = BackupValidationError.InvalidLanguage,
                    message = "Invalid language '$lang'."
                )
            }
            lang
        }

        val validatedUpdateInterval = android?.updateCheckInterval?.let { interval ->
            if (interval !in VALID_UPDATE_INTERVALS) {
                throw BackupValidationException(
                    error = BackupValidationError.InvalidUpdateCheckInterval,
                    message = "Invalid update_check_interval '$interval'."
                )
            }
            interval
        }

        val validatedFilterMode = android?.filterMode?.let { mode ->
            if (mode !in VALID_FILTER_MODES) {
                throw BackupValidationException(
                    error = BackupValidationError.InvalidFilterMode,
                    message = "Invalid filter_mode '$mode'."
                )
            }
            mode
        }

        val validatedWhitelist = android?.whitelistPackages?.let {
            validatePackageList(it, "whitelist_packages")
        }
        val validatedAutoExcluded = android?.autoExcludedPackages?.let {
            validatePackageList(it, "auto_excluded_packages")
        }
        val validatedCustomRules = android?.customRulesJson?.let {
            validateCustomRulesJson(it)
        }
        val validatedExcludeDomains = android?.excludeDomains?.let {
            validateExcludeDomains(it)
        }
        val validatedRuleUpdateUrls = android?.ruleUpdateUrls?.let {
            validateRuleUpdateUrls(it)
        }

        val validatedRunMode = android?.runMode?.let { mode ->
            val normalized = mode.trim().lowercase()
            if (normalized !in VALID_RUN_MODES) {
                throw BackupValidationException(
                    error = BackupValidationError.InvalidRunMode,
                    message = "Invalid run_mode '$mode': expected vpn or proxy."
                )
            }
            normalized
        }

        val validatedProxyHost = android?.proxyHost?.let { host ->
            when (val result = SettingsValidator.validateProxyHost(host)) {
                is SettingsValidator.ProxyHostValidationResult.Valid -> result.normalized

                SettingsValidator.ProxyHostValidationResult.Invalid ->
                    throw BackupValidationException(
                        error = BackupValidationError.InvalidProxyHost,
                        message = "Invalid proxy_host '$host'."
                    )
            }
        }

        val validatedProxyPort = android?.proxyPort?.let { port ->
            when (val result = SettingsValidator.validateProxyPort(port.toString())) {
                is SettingsValidator.ProxyPortValidationResult.Valid -> result.value

                SettingsValidator.ProxyPortValidationResult.OutOfRange ->
                    throw BackupValidationException(
                        error = BackupValidationError.InvalidProxyPort(
                            min = SettingsValidator.MIN_PROXY_PORT,
                            max = SettingsValidator.MAX_PROXY_PORT
                        ),
                        message = "Invalid proxy_port '$port': must be between " +
                            "${SettingsValidator.MIN_PROXY_PORT} and ${SettingsValidator.MAX_PROXY_PORT}."
                    )
            }
        }

        val general = ValidatedGeneralSettings(
            nameservers = validatedNameservers,
            bootstrapDns = validatedBootstrapDns,
            logLevel = validatedLogLevel,
            checkHostname = validatedCheckHostname,
            mtu = validatedMtu,
            ipv6Mode = validatedIpv6Mode,
            bypassLan = android?.bypassLan,
            activateOnStartup = android?.activateOnStartup,
            activateOnBoot = android?.activateOnBoot,
            skipCertCheck = android?.skipCertCheck,
            language = validatedLanguage,
            autoUpdateCheck = android?.autoUpdateCheck,
            updateCheckInterval = validatedUpdateInterval,
            runMode = validatedRunMode,
            proxyHost = validatedProxyHost,
            proxyPort = validatedProxyPort,
            customRulesJson = validatedCustomRules?.normalizedJson,
            customRuleCount = validatedCustomRules?.ruleCount ?: 0,
            excludeDomains = validatedExcludeDomains,
            ruleUpdateUrls = validatedRuleUpdateUrls
        )

        val appFilters = ValidatedAppFilterLists(
            filterMode = validatedFilterMode,
            whitelistPackages = validatedWhitelist,
            autoBlacklistEnabled = android?.autoBlacklistEnabled,
            autoExcludedPackages = validatedAutoExcluded
        )

        if (general.isEmpty && appFilters.isEmpty) {
            throw BackupValidationException(
                error = BackupValidationError.NoRecognizedSettings,
                message = "Backup file contains no recognized settings to restore."
            )
        }

        return ValidatedAndroidBackup(
            schemaVersion = schemaVersion,
            sourcePlatform = doc.platform?.trim()?.lowercase()?.takeIf { it.isNotEmpty() },
            general = general,
            appFilters = appFilters
        )
    }

    private fun validateNameservers(entries: List<String>): List<String> {
        val validated = mutableListOf<String>()
        for (raw in entries) {
            when (val result = SettingsValidator.validateUpstreamDns(raw, validated)) {
                is SettingsValidator.UpstreamDnsValidationResult.Valid -> validated.add(result.normalized)

                SettingsValidator.UpstreamDnsValidationResult.Blank ->
                    throw BackupValidationException(
                        error = BackupValidationError.EmptyUpstreamDnsEntry,
                        message = "Upstream DNS list contains an empty entry."
                    )

                SettingsValidator.UpstreamDnsValidationResult.InvalidFormat ->
                    throw BackupValidationException(
                        error = BackupValidationError.InvalidUpstreamDns,
                        message = "Invalid upstream DNS entry: '$raw'."
                    )

                SettingsValidator.UpstreamDnsValidationResult.Duplicate ->
                    throw BackupValidationException(
                        error = BackupValidationError.DuplicateUpstreamDns,
                        message = "Duplicate upstream DNS entry: '$raw'."
                    )
            }
        }
        return validated
    }

    private fun validateBootstrapDns(entries: List<String>): List<String> {
        val cleaned = mutableListOf<String>()
        for (raw in entries) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.contains(',')) {
                throw BackupValidationException(
                    error = BackupValidationError.InvalidBootstrapDns,
                    message = "Invalid bootstrap DNS entry: '$raw'."
                )
            }
            when (val result = SettingsValidator.validateBootstrapDns(trimmed)) {
                is SettingsValidator.BootstrapDnsValidationResult.Valid -> {
                    if (result.entries.size != 1) {
                        throw BackupValidationException(
                            error = BackupValidationError.InvalidBootstrapDns,
                            message = "Invalid bootstrap DNS entry: '$raw'."
                        )
                    }
                    cleaned.add(result.entries.first())
                }

                is SettingsValidator.BootstrapDnsValidationResult.Invalid ->
                    throw BackupValidationException(
                        error = BackupValidationError.InvalidBootstrapDns,
                        message = "Invalid bootstrap DNS entry: '${result.invalidEntry}'."
                    )
            }
        }
        return cleaned
    }

    private fun validateLogLevel(raw: String): String {
        val normalized = raw.trim().lowercase()
        if (normalized !in VALID_LOG_LEVELS) {
            throw BackupValidationException(
                error = BackupValidationError.InvalidLogLevel,
                message = "Invalid log_level '$raw': expected debug, info, warn, or error."
            )
        }
        return normalized
    }

    private fun parseCheckHostname(element: JsonElement): Boolean {
        val primitive = element as? JsonPrimitive
            ?: throw BackupValidationException(
                error = BackupValidationError.InvalidCheckHostname,
                message = "Invalid check_hostname value: expected boolean or string."
            )
        if (!primitive.isString) {
            return primitive.booleanOrNull
                ?: throw BackupValidationException(
                    error = BackupValidationError.InvalidCheckHostname,
                    message = "Invalid check_hostname value: '${primitive.content}'."
                )
        }
        return when (primitive.content.trim().lowercase()) {
            "strict", "loose" -> true

            "off" -> false

            else -> throw BackupValidationException(
                error = BackupValidationError.InvalidCheckHostname,
                message = "Invalid check_hostname value '${primitive.content}': " +
                    "expected strict, loose, off, or boolean."
            )
        }
    }

    private fun validatePackageList(entries: List<String>, fieldName: String): Set<String> {
        val result = linkedSetOf<String>()
        for (raw in entries) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.contains(',') || trimmed.any { it.isWhitespace() }) {
                throw BackupValidationException(
                    error = BackupValidationError.InvalidPackageName,
                    message = "Invalid package name '$raw' in '$fieldName'."
                )
            }
            result.add(trimmed)
        }
        return result
    }

    private fun validateCustomRulesJson(raw: String): ValidatedCustomRules {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ValidatedCustomRules(normalizedJson = "", ruleCount = 0)
        val parsed = try {
            CustomRulesOverlayCodec.parse(trimmed)
        } catch (e: OverlayParseException) {
            throw BackupValidationException(
                error = BackupValidationError.InvalidCustomRules,
                message = e.message ?: "Invalid custom_rules_json.",
                cause = e
            )
        }
        return ValidatedCustomRules(
            normalizedJson = CustomRulesOverlayCodec.encode(parsed),
            ruleCount = parsed.toEntries().size
        )
    }

    private fun validateExcludeDomains(entries: List<String>): List<String> {
        val result = linkedSetOf<String>()
        for (raw in entries) {
            val err = RuleValidator.validatePattern(raw)
            if (err != null) {
                throw BackupValidationException(
                    error = BackupValidationError.InvalidExcludeDomain,
                    message = "Invalid exclude_domains entry '$raw': $err"
                )
            }
            result.add(RuleValidator.normalizeHost(raw))
        }
        return result.toList()
    }

    private fun validateRuleUpdateUrls(entries: List<String>): List<String> {
        val result = linkedSetOf<String>()
        for (raw in entries) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() ||
                (
                    !trimmed.startsWith(
                        "https://",
                        ignoreCase = true
                    ) && !trimmed.startsWith("http://", ignoreCase = true)
                    ) ||
                trimmed.any { it.isWhitespace() }
            ) {
                throw BackupValidationException(
                    error = BackupValidationError.InvalidRuleUpdateUrl,
                    message = "Invalid rule_update_urls entry '$raw'."
                )
            }
            result.add(trimmed)
        }
        return result.toList()
    }
}
