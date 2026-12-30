package com.xihale.snirect.data.repository

import com.xihale.snirect.util.CustomRulesOverlayCodec
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SettingsBackupCodecTest {

    private fun sampleSnapshot() = ConfigSnapshot(
        nameservers = listOf("https://dns.alidns.com/dns-query", "tls://223.5.5.5"),
        bootstrapDns = listOf("tls://223.5.5.5", "1.1.1.1"),
        checkHostname = false,
        mtu = 1420,
        logLevel = "debug",
        activateOnStartup = false,
        activateOnBoot = true,
        skipCertCheck = true,
        language = "zh",
        filterMode = ConfigRepository.FILTER_MODE_WHITELIST,
        whitelistPackages = setOf("com.android.chrome", "org.mozilla.firefox"),
        autoBlacklistEnabled = true,
        autoExcludedPackages = setOf("com.bank.app"),
        bypassLan = false,
        ipv6Mode = ConfigRepository.IPV6_MODE_FULL_V6,
        autoUpdateCheck = false,
        updateCheckInterval = ConfigRepository.UPDATE_INTERVAL_WEEKLY,
        lastUpdateCheck = 1_700_000_000_000L,
        runMode = ConfigRepository.MODE_PROXY,
        proxyHost = "0.0.0.0",
        proxyPort = 9090,
        customRulesJson = """{"alter_hostname":{"*.example.com":""},"hosts":{"*.example.com":"104.18.0.1"}}""",
        excludeDomains = listOf("bank.example.com", "*.local.test"),
        ruleUpdateUrls = listOf("https://rules.example.com/cealing.json")
    )

    @Test
    fun encodeAndDecode_roundTripsAllAndroidFieldsAndExcludesSensitiveMetadata() {
        val snapshot = sampleSnapshot()
        val encoded = SettingsBackupCodec.encode(snapshot, exportedAt = "2026-12-22T00:00:00Z")

        val root = Json.parseToJsonElement(encoded).jsonObject
        assertEquals("1", root["schema_version"].toString())
        assertFalse("last_update_check must not be exported", encoded.contains("last_update_check"))
        assertFalse("ca.key must not be exported", encoded.contains("ca.key"))
        assertFalse("snirect.log must not be exported", encoded.contains("snirect.log"))

        val parsed = SettingsBackupCodec.parseAndValidate(encoded)
        assertEquals(1, parsed.schemaVersion)
        assertEquals("android", parsed.sourcePlatform)

        assertEquals(snapshot.nameservers, parsed.general.nameservers)
        assertEquals(snapshot.bootstrapDns, parsed.general.bootstrapDns)
        assertEquals(snapshot.checkHostname, parsed.general.checkHostname)
        assertEquals(snapshot.mtu, parsed.general.mtu)
        assertEquals(snapshot.logLevel, parsed.general.logLevel)
        assertEquals(snapshot.activateOnStartup, parsed.general.activateOnStartup)
        assertEquals(snapshot.activateOnBoot, parsed.general.activateOnBoot)
        assertEquals(snapshot.skipCertCheck, parsed.general.skipCertCheck)
        assertEquals(snapshot.language, parsed.general.language)
        assertEquals(snapshot.bypassLan, parsed.general.bypassLan)
        assertEquals(snapshot.ipv6Mode, parsed.general.ipv6Mode)
        assertEquals(snapshot.autoUpdateCheck, parsed.general.autoUpdateCheck)
        assertEquals(snapshot.updateCheckInterval, parsed.general.updateCheckInterval)
        assertEquals(snapshot.runMode, parsed.general.runMode)
        assertEquals(snapshot.proxyHost, parsed.general.proxyHost)
        assertEquals(snapshot.proxyPort, parsed.general.proxyPort)
        assertEquals(snapshot.customRulesJson, parsed.general.customRulesJson)
        assertEquals(snapshot.excludeDomains.sorted(), parsed.general.excludeDomains)
        assertEquals(snapshot.ruleUpdateUrls, parsed.general.ruleUpdateUrls)

        val preview = parsed.toPreview()
        assertEquals(1, preview.customRuleCount)
        assertEquals(2, preview.excludeDomainCount)
        assertEquals(ConfigRepository.MODE_PROXY, preview.runMode)
        assertEquals("0.0.0.0", preview.proxyHost)
        assertEquals(9090, preview.proxyPort)
        assertEquals(1, preview.ruleUpdateUrlCount)

        assertEquals(snapshot.filterMode, parsed.appFilters.filterMode)
        assertEquals(snapshot.whitelistPackages, parsed.appFilters.whitelistPackages)
        assertEquals(snapshot.autoBlacklistEnabled, parsed.appFilters.autoBlacklistEnabled)
        assertEquals(snapshot.autoExcludedPackages, parsed.appFilters.autoExcludedPackages)
    }

    @Test
    fun parseAndValidate_importsIosBackupAndIgnoresIosAndUnknownBlocks() {
        val iosJson = """
            {
              "schema_version": 1,
              "platform": "ios",
              "exported_at": "2026-12-22T12:00:00Z",
              "unknown_root_key": "ignored",
              "shared": {
                "nameservers": ["https://cloudflare-dns.com/dns-query", "tls://1.1.1.1"],
                "bootstrap_dns": ["1.1.1.1"],
                "log_level": "WARN",
                "ipv6": true,
                "check_hostname": "strict",
                "extra_shared_key": 42
              },
              "ios": {
                "port": 8080,
                "future_ios_flag": true
              }
            }
        """.trimIndent()

        val parsed = SettingsBackupCodec.parseAndValidate(iosJson)
        assertEquals("ios", parsed.sourcePlatform)
        assertEquals(listOf("https://cloudflare-dns.com/dns-query", "tls://1.1.1.1"), parsed.general.nameservers)
        assertEquals(listOf("1.1.1.1"), parsed.general.bootstrapDns)
        assertEquals("warn", parsed.general.logLevel)
        assertEquals(ConfigRepository.IPV6_MODE_FULL_V6, parsed.general.ipv6Mode)
        assertEquals(true, parsed.general.checkHostname)
        assertNull(parsed.general.mtu)
        assertTrue(parsed.appFilters.isEmpty)

        val preview = parsed.toPreview()
        assertTrue(preview.hasGeneralSettings)
        assertFalse(preview.hasAppFilterLists)
        assertEquals(2, preview.nameserverCount)
        assertNull(preview.runMode)
        assertNull(preview.proxyHost)
        assertNull(preview.proxyPort)
        assertEquals(0, preview.ruleUpdateUrlCount)
    }

    @Test
    fun parseAndValidate_mapsCheckHostnameBooleanAndStrings() {
        fun parseHostname(rawValue: String): Boolean? {
            val json = """
                {
                  "schema_version": 1,
                  "shared": { "check_hostname": $rawValue }
                }
            """.trimIndent()
            return SettingsBackupCodec.parseAndValidate(json).general.checkHostname
        }

        assertEquals(true, parseHostname("true"))
        assertEquals(false, parseHostname("false"))
        assertEquals(true, parseHostname("\"strict\""))
        assertEquals(true, parseHostname("\"loose\""))
        assertEquals(false, parseHostname("\"off\""))
    }

    @Test
    fun parseAndValidate_rejectsUnsupportedSchemaVersionAndMalformedJson() {
        val invalidPayloads = listOf(
            Triple("", "empty", BackupValidationError.EmptyFile),
            Triple("not json at all", "malformed", BackupValidationError.InvalidJson),
            Triple("{}", "missing schema_version", BackupValidationError.MissingSchemaVersion),
            Triple(
                """{"schema_version": 0, "shared": {"ipv6": true}}""",
                "schema_version 0",
                BackupValidationError.InvalidSchemaVersion(0)
            ),
            Triple(
                """{"schema_version": 2, "shared": {"ipv6": true}}""",
                "future schema_version",
                BackupValidationError.UnsupportedSchemaVersion(2, SettingsBackupCodec.CURRENT_SCHEMA_VERSION)
            ),
            Triple(
                """{"schema_version": 1}""",
                "no recognized settings",
                BackupValidationError.NoRecognizedSettings
            ),
            Triple(
                """{"schema_version": 1, "shared": {"nameservers": [""]}}""",
                "empty upstream DNS",
                BackupValidationError.EmptyUpstreamDnsEntry
            ),
            Triple(
                """{"schema_version": 1, "shared": {"nameservers": ["http://insecure.example"]}}""",
                "invalid upstream DNS",
                BackupValidationError.InvalidUpstreamDns
            ),
            Triple(
                """{"schema_version": 1, "shared": {"nameservers": ["tls://1.1.1.1", "TLS://1.1.1.1"]}}""",
                "duplicate upstream DNS",
                BackupValidationError.DuplicateUpstreamDns
            ),
            Triple(
                """{"schema_version": 1, "shared": {"bootstrap_dns": ["https://dns.google/dns-query"]}}""",
                "non-IP bootstrap DNS",
                BackupValidationError.InvalidBootstrapDns
            ),
            Triple(
                """{"schema_version": 1, "shared": {"log_level": "verbose"}}""",
                "invalid log_level",
                BackupValidationError.InvalidLogLevel
            ),
            Triple(
                """{"schema_version": 1, "shared": {"check_hostname": "maybe"}}""",
                "invalid check_hostname",
                BackupValidationError.InvalidCheckHostname
            ),
            Triple(
                """{"schema_version": 1, "android": {"mtu": 1000}}""",
                "MTU below min",
                BackupValidationError.InvalidMtu(1280, 9000)
            ),
            Triple(
                """{"schema_version": 1, "android": {"mtu": 9999}}""",
                "MTU above max",
                BackupValidationError.InvalidMtu(1280, 9000)
            ),
            Triple(
                """{"schema_version": 1, "android": {"ipv6_mode": 5}}""",
                "invalid ipv6_mode",
                BackupValidationError.InvalidIpv6Mode
            ),
            Triple(
                """{"schema_version": 1, "android": {"filter_mode": 9}}""",
                "invalid filter_mode",
                BackupValidationError.InvalidFilterMode
            ),
            Triple(
                """{"schema_version": 1, "android": {"language": "fr"}}""",
                "invalid language",
                BackupValidationError.InvalidLanguage
            ),
            Triple(
                """{"schema_version": 1, "android": {"update_check_interval": 4}}""",
                "invalid update interval",
                BackupValidationError.InvalidUpdateCheckInterval
            ),
            Triple(
                """{"schema_version": 1, "android": {"run_mode": "socks5"}}""",
                "invalid run_mode",
                BackupValidationError.InvalidRunMode
            ),
            Triple(
                """{"schema_version": 1, "android": {"proxy_host": "example.com"}}""",
                "invalid proxy_host",
                BackupValidationError.InvalidProxyHost
            ),
            Triple(
                """{"schema_version": 1, "android": {"proxy_port": 0}}""",
                "proxy_port below min",
                BackupValidationError.InvalidProxyPort(1, 65535)
            ),
            Triple(
                """{"schema_version": 1, "android": {"proxy_port": 70000}}""",
                "proxy_port above max",
                BackupValidationError.InvalidProxyPort(1, 65535)
            ),
            Triple(
                """{"schema_version": 1, "android": {"whitelist_packages": ["com.bad,pkg"]}}""",
                "comma in package name",
                BackupValidationError.InvalidPackageName
            ),
            Triple(
                """{"schema_version": 1, "android": {"custom_rules_json": "{malformed"}}""",
                "malformed custom_rules_json",
                BackupValidationError.InvalidCustomRules
            ),
            Triple(
                """{"schema_version": 1, "android": {"custom_rules_json": """ +
                    """"{\"alter_hostname\":{\"https://bad.com\":\"sni\"}}"}}""",
                "invalid pattern in custom_rules_json",
                BackupValidationError.InvalidCustomRules
            ),
            Triple(
                """{"schema_version": 1, "android": {"exclude_domains": ["a.*.bad.com"]}}""",
                "mid-string wildcard in exclude_domains",
                BackupValidationError.InvalidExcludeDomain
            ),
            Triple(
                """{"schema_version": 1, "android": {"rule_update_urls": ["ftp://unsupported.example/rules.json"]}}""",
                "invalid scheme in rule_update_urls",
                BackupValidationError.InvalidRuleUpdateUrl
            )
        )

        for ((payload, label, expectedError) in invalidPayloads) {
            try {
                SettingsBackupCodec.parseAndValidate(payload)
                fail("Expected BackupValidationException for $label")
            } catch (e: BackupValidationException) {
                assertEquals("Unexpected error for $label", expectedError, e.error)
            }
        }
    }

    @Test
    fun parseAndValidate_rejectsPayloadOverOneMiB() {
        val hugePadding = "a".repeat(SettingsBackupCodec.MAX_BACKUP_BYTES + 10)
        val oversized = """{"schema_version":1,"shared":{"ipv6":true},"pad":"$hugePadding"}"""
        try {
            SettingsBackupCodec.parseAndValidate(oversized)
            fail("Expected BackupValidationException for oversized payload")
        } catch (e: BackupValidationException) {
            assertEquals(BackupValidationError.FileTooLarge, e.error)
            assertTrue(e.message!!.contains("1 MiB"))
        }
    }

    @Test
    fun utf8ByteLengthBounded_matchesToByteArrayForAsciiMultiByteAndSurrogatePairs() {
        val samples = listOf(
            "",
            "ascii-only-1234567890",
            "café naïve résumé Ω λ",
            "中文测试 日本語 한국어 €",
            "🚀🎉🔒🌍",
            "mixed ASCII + café + 中文 + 🚀🎉",
            "\uD83D",
            "\uDE80",
            "\uD83Da",
            "a\uD83D\uDE80b\uD83Dc"
        )

        for (sample in samples) {
            val expected = sample.toByteArray(Charsets.UTF_8).size
            val actual = SettingsBackupCodec.utf8ByteLengthBounded(sample, Int.MAX_VALUE)
            assertEquals("UTF-8 byte length mismatch for '$sample'", expected, actual)
        }

        // Stops counting as soon as maxBytes is exceeded (at most one 4-byte code point past maxBytes).
        val repeatedEmoji = "🚀".repeat(100)
        val bounded = SettingsBackupCodec.utf8ByteLengthBounded(repeatedEmoji, 10)
        assertTrue("Expected > 10 bytes, got $bounded", bounded > 10)
        assertTrue("Expected early stop <= 14 bytes, got $bounded", bounded <= 14)

        // Multi-byte UTF-8 payload whose char count is below MAX_BACKUP_BYTES but UTF-8 byte count exceeds it.
        val cjkPadding = "中".repeat((SettingsBackupCodec.MAX_BACKUP_BYTES / 3) + 10)
        val oversizedMultiByte = """{"schema_version":1,"shared":{"ipv6":true},"pad":"$cjkPadding"}"""
        assertTrue(oversizedMultiByte.length < SettingsBackupCodec.MAX_BACKUP_BYTES)
        try {
            SettingsBackupCodec.parseAndValidate(oversizedMultiByte)
            fail("Expected BackupValidationException for multi-byte oversized payload")
        } catch (e: BackupValidationException) {
            assertEquals(BackupValidationError.FileTooLarge, e.error)
        }
    }

    @Test
    fun parseAndValidateAndToPreview_parsesCustomRulesJsonOnce() {
        val encoded = SettingsBackupCodec.encode(sampleSnapshot(), exportedAt = "2026-12-22T00:00:00Z")
        val customRulesParseCount = AtomicInteger(0)
        CustomRulesOverlayCodec.onParseForTest = { customRulesParseCount.incrementAndGet() }
        try {
            val validated = SettingsBackupCodec.parseAndValidate(encoded)
            val preview = validated.toPreview()
            assertEquals(1, preview.customRuleCount)
            assertEquals(1, customRulesParseCount.get())
        } finally {
            CustomRulesOverlayCodec.onParseForTest = null
        }
    }
}
