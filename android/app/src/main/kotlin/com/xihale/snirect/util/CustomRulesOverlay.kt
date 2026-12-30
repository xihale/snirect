package com.xihale.snirect.util

import kotlinx.coroutines.CancellationException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Pure-JVM validators for rule patterns, SNI targets, and host targets,
 * mirroring `internal/rules/layers.go` so invalid inputs fail inline before
 * invoking Go `ReloadRules`.
 */
object RuleValidator {
    private val DISALLOWED_PATTERN_CHARS = charArrayOf(' ', '\t', '\r', '\n', '/', '\\', ':', '?', '#', '@')
    private val DISALLOWED_HOST_TARGET_CHARS = charArrayOf(' ', '\t', '\r', '\n', '/', '\\', '?', '#')
    private val DISALLOWED_SNI_TARGET_CHARS = charArrayOf(' ', '\t', '\r', '\n', '/', '\\', ':', '?', '#', '*')

    fun normalizeHost(raw: String): String = raw.trim().lowercase().trimEnd('.')

    /** Returns `null` when valid, or a descriptive error message when invalid. */
    fun validatePattern(pattern: String): String? {
        val p = normalizeHost(pattern)
        if (p.isEmpty()) {
            return "Host pattern cannot be empty"
        }
        if (p.contains("://") || p.any { it in DISALLOWED_PATTERN_CHARS }) {
            return "Must be a domain or wildcard without scheme, path, or port"
        }
        if (p == "*" || p == "*.") {
            return "Wildcard must include a domain suffix"
        }
        val body = when {
            p.startsWith("*.") -> p.substring(2)
            p.startsWith("*") -> p.substring(1)
            else -> p
        }
        if (body.isEmpty() || body.contains('*')) {
            return "Only a single leading wildcard is supported"
        }
        for (c in body) {
            if (!isHostChar(c)) {
                return "Disallowed character '$c' in host pattern"
            }
        }
        return null
    }

    /** Returns `null` when valid (empty string means strip SNI), or an error message. */
    fun validateSniTarget(target: String): String? {
        val t = target.trim()
        if (t.isEmpty()) return null
        if (t.contains("://") || t.any { it in DISALLOWED_SNI_TARGET_CHARS }) {
            return "Must be a valid hostname without scheme, port, or wildcards"
        }
        val norm = normalizeHost(t)
        if (norm.isEmpty()) {
            return "Invalid SNI target"
        }
        for (c in norm) {
            if (!isHostChar(c)) {
                return "Disallowed character '$c' in SNI target"
            }
        }
        return null
    }

    /** Returns `null` when valid (IP address or hostname), or an error message. */
    fun validateHostTarget(target: String): String? {
        val t = target.trim()
        if (t.isEmpty()) {
            return "Host target cannot be empty"
        }
        if (t.contains("://") || t.any { it in DISALLOWED_HOST_TARGET_CHARS }) {
            return "Must be an IP address or hostname"
        }
        if (SettingsValidator.isValidIpv4(t) || SettingsValidator.isValidIpv6(t)) {
            return null
        }
        if (t.contains(':')) {
            return "Not a valid IP address or hostname"
        }
        val norm = normalizeHost(t)
        if (norm.isEmpty() || norm.contains('*')) {
            return "Invalid host target"
        }
        for (c in norm) {
            if (!isHostChar(c)) {
                return "Disallowed character '$c' in host target"
            }
        }
        return null
    }

    private fun isHostChar(c: Char): Boolean = (c in 'a'..'z') || (c in '0'..'9') || c == '.' || c == '-' || c == '_'
}

/**
 * Editable UI row combining `alter_hostname` and `hosts` entries for a single
 * normalized domain pattern.
 */
data class CustomRuleEntry(
    val pattern: String,
    val hasSniOverride: Boolean,
    val sniTarget: String = "",
    val hostTarget: String? = null
) {
    val isStripSni: Boolean get() = hasSniOverride && sniTarget.isEmpty()
}

/**
 * Structured representation of Snirect's `Overlay` JSON (`internal/rules/layers.go`).
 *
 * Preserves any existing `cert_verify`, `ignore_expiry`, and `exclude` keys
 * verbatim across structured edits so imported or advanced fields are never
 * silently dropped.
 */
data class CustomRulesOverlay(
    val alterHostname: Map<String, String> = emptyMap(),
    val hosts: Map<String, String> = emptyMap(),
    val preservedCertVerify: JsonObject? = null,
    val preservedIgnoreExpiry: JsonObject? = null,
    val preservedExclude: JsonArray? = null
) {
    val isEmpty: Boolean
        get() = alterHostname.isEmpty() &&
            hosts.isEmpty() &&
            (preservedCertVerify == null || preservedCertVerify.isEmpty()) &&
            (preservedIgnoreExpiry == null || preservedIgnoreExpiry.isEmpty()) &&
            (preservedExclude == null || preservedExclude.isEmpty())

    /**
     * Counts distinct patterns across [alterHostname] and [hosts] without
     * allocating a union [Set] or [CustomRuleEntry] list.
     */
    val ruleCount: Int
        get() {
            if (alterHostname.isEmpty()) return hosts.size
            if (hosts.isEmpty()) return alterHostname.size
            val (smaller, larger) = if (alterHostname.size <= hosts.size) {
                alterHostname to hosts
            } else {
                hosts to alterHostname
            }
            var count = larger.size
            for (key in smaller.keys) {
                if (!larger.containsKey(key)) {
                    count++
                }
            }
            return count
        }

    fun toEntries(): List<CustomRuleEntry> {
        val allPatterns = (alterHostname.keys + hosts.keys).toSortedSet()
        return allPatterns.map { pattern ->
            val hasSni = alterHostname.containsKey(pattern)
            CustomRuleEntry(
                pattern = pattern,
                hasSniOverride = hasSni,
                sniTarget = alterHostname[pattern].orEmpty(),
                hostTarget = hosts[pattern]
            )
        }
    }

    fun upsertRule(originalPattern: String?, entry: CustomRuleEntry): CustomRulesOverlay {
        val normPattern = RuleValidator.normalizeHost(entry.pattern)
        val nextAlter = alterHostname.toMutableMap()
        val nextHosts = hosts.toMutableMap()

        if (originalPattern != null) {
            val normOrig = RuleValidator.normalizeHost(originalPattern)
            if (normOrig != normPattern) {
                nextAlter.remove(normOrig)
                nextHosts.remove(normOrig)
            }
        }

        if (entry.hasSniOverride) {
            nextAlter[normPattern] = entry.sniTarget.trim()
        } else {
            nextAlter.remove(normPattern)
        }

        val trimmedHost = entry.hostTarget?.trim().orEmpty()
        if (trimmedHost.isNotEmpty()) {
            nextHosts[normPattern] = trimmedHost
        } else {
            nextHosts.remove(normPattern)
        }

        return copy(
            alterHostname = nextAlter.toSortedMap(),
            hosts = nextHosts.toSortedMap()
        )
    }

    fun deleteRule(pattern: String): CustomRulesOverlay {
        val norm = RuleValidator.normalizeHost(pattern)
        val nextAlter = alterHostname.toMutableMap().apply { remove(norm) }
        val nextHosts = hosts.toMutableMap().apply { remove(norm) }
        return copy(
            alterHostname = nextAlter.toSortedMap(),
            hosts = nextHosts.toSortedMap()
        )
    }
}

class OverlayParseException(message: String, cause: Throwable? = null) : Exception(message, cause)

data class ParsedCustomRulesState(
    val overlay: CustomRulesOverlay = CustomRulesOverlay(),
    val entries: List<CustomRuleEntry> = emptyList(),
    val parseError: String? = null
)

object CustomRulesOverlayCodec {
    private val ALLOWED_KEYS = setOf("alter_hostname", "hosts", "cert_verify", "ignore_expiry", "exclude")

    @Volatile
    internal var onParseForTest: (() -> Unit)? = null

    private val json = Json {
        prettyPrint = false
    }

    fun parse(rawJson: String): CustomRulesOverlay {
        onParseForTest?.invoke()
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty()) return CustomRulesOverlay()

        val root = try {
            json.parseToJsonElement(trimmed).jsonObject
        } catch (e: SerializationException) {
            throw OverlayParseException("Invalid custom rules JSON: ${e.message ?: "malformed JSON"}", e)
        } catch (e: IllegalArgumentException) {
            throw OverlayParseException("Invalid custom rules JSON: expected a JSON object", e)
        }

        for (key in root.keys) {
            if (key !in ALLOWED_KEYS) {
                throw OverlayParseException("Unknown field '$key' in custom rules JSON")
            }
        }

        val alterMap = linkedMapOf<String, String>()
        root["alter_hostname"]?.let { el ->
            val obj = el as? JsonObject
                ?: throw OverlayParseException("Field 'alter_hostname' must be a JSON object")
            for ((k, v) in obj) {
                RuleValidator.validatePattern(k)?.let { err ->
                    throw OverlayParseException("alter_hostname['$k']: $err")
                }
                val prim = v as? JsonPrimitive
                if (prim == null || !prim.isString) {
                    throw OverlayParseException("alter_hostname['$k']: value must be a string")
                }
                val target = prim.content
                RuleValidator.validateSniTarget(target)?.let { err ->
                    throw OverlayParseException("alter_hostname['$k']: $err")
                }
                alterMap[RuleValidator.normalizeHost(k)] = target.trim()
            }
        }

        val hostsMap = linkedMapOf<String, String>()
        root["hosts"]?.let { el ->
            val obj = el as? JsonObject
                ?: throw OverlayParseException("Field 'hosts' must be a JSON object")
            for ((k, v) in obj) {
                RuleValidator.validatePattern(k)?.let { err ->
                    throw OverlayParseException("hosts['$k']: $err")
                }
                val prim = v as? JsonPrimitive
                if (prim == null || !prim.isString) {
                    throw OverlayParseException("hosts['$k']: value must be a string")
                }
                val target = prim.content
                RuleValidator.validateHostTarget(target)?.let { err ->
                    throw OverlayParseException("hosts['$k']: $err")
                }
                hostsMap[RuleValidator.normalizeHost(k)] = target.trim()
            }
        }

        val certVerify = root["cert_verify"]?.let { el ->
            (el as? JsonObject) ?: throw OverlayParseException("Field 'cert_verify' must be a JSON object")
        }
        val ignoreExpiry = root["ignore_expiry"]?.let { el ->
            (el as? JsonObject) ?: throw OverlayParseException("Field 'ignore_expiry' must be a JSON object")
        }
        val exclude = root["exclude"]?.let { el ->
            val arr = (el as? JsonArray) ?: throw OverlayParseException("Field 'exclude' must be a JSON array")
            for (item in arr) {
                val prim = item as? JsonPrimitive
                if (prim == null || !prim.isString) {
                    throw OverlayParseException("Field 'exclude' must contain only strings")
                }
                RuleValidator.validatePattern(prim.content)?.let { err ->
                    throw OverlayParseException("exclude['${prim.content}']: $err")
                }
            }
            arr
        }

        return CustomRulesOverlay(
            alterHostname = alterMap.toSortedMap(),
            hosts = hostsMap.toSortedMap(),
            preservedCertVerify = certVerify?.takeIf { it.isNotEmpty() },
            preservedIgnoreExpiry = ignoreExpiry?.takeIf { it.isNotEmpty() },
            preservedExclude = exclude?.takeIf { it.isNotEmpty() }
        )
    }

    fun encode(overlay: CustomRulesOverlay): String {
        if (overlay.isEmpty) return ""
        val obj = buildJsonObject {
            if (overlay.alterHostname.isNotEmpty()) {
                put(
                    "alter_hostname",
                    buildJsonObject {
                        overlay.alterHostname.toSortedMap().forEach { (k, v) ->
                            put(k, JsonPrimitive(v))
                        }
                    }
                )
            }
            if (overlay.hosts.isNotEmpty()) {
                put(
                    "hosts",
                    buildJsonObject {
                        overlay.hosts.toSortedMap().forEach { (k, v) ->
                            put(k, JsonPrimitive(v))
                        }
                    }
                )
            }
            overlay.preservedCertVerify?.takeIf { it.isNotEmpty() }?.let {
                put("cert_verify", it)
            }
            overlay.preservedIgnoreExpiry?.takeIf { it.isNotEmpty() }?.let {
                put("ignore_expiry", it)
            }
            overlay.preservedExclude?.takeIf { it.isNotEmpty() }?.let {
                put("exclude", it)
            }
        }
        return obj.toString()
    }

    fun parseState(rawJson: String): ParsedCustomRulesState = try {
        val overlay = parse(rawJson)
        ParsedCustomRulesState(
            overlay = overlay,
            entries = overlay.toEntries(),
            parseError = null
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        ParsedCustomRulesState(
            overlay = CustomRulesOverlay(),
            entries = emptyList(),
            parseError = e.message
        )
    }

    fun parseRuleCount(rawJson: String): Int = try {
        parse(rawJson).ruleCount
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        0
    }
}
