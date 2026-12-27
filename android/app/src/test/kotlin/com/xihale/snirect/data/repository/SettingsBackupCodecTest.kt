package com.xihale.snirect.data.repository

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SettingsBackupCodecTest {

    private fun sampleSnapshot() = AndroidSettingsSnapshot(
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
            "" to "empty",
            "not json at all" to "malformed",
            "{}" to "missing schema_version",
            """{"schema_version": 0, "shared": {"ipv6": true}}""" to "schema_version 0",
            """{"schema_version": 2, "shared": {"ipv6": true}}""" to "future schema_version",
            """{"schema_version": 1}""" to "no recognized settings",
            """{"schema_version": 1, "shared": {"nameservers": ["http://insecure.example"]}}""" to
                "invalid upstream DNS",
            """{"schema_version": 1, "shared": {"nameservers": ["tls://1.1.1.1", "TLS://1.1.1.1"]}}""" to
                "duplicate upstream DNS",
            """{"schema_version": 1, "shared": {"bootstrap_dns": ["https://dns.google/dns-query"]}}""" to
                "non-IP bootstrap DNS",
            """{"schema_version": 1, "shared": {"log_level": "verbose"}}""" to "invalid log_level",
            """{"schema_version": 1, "shared": {"check_hostname": "maybe"}}""" to "invalid check_hostname",
            """{"schema_version": 1, "android": {"mtu": 1000}}""" to "MTU below min",
            """{"schema_version": 1, "android": {"mtu": 9999}}""" to "MTU above max",
            """{"schema_version": 1, "android": {"ipv6_mode": 5}}""" to "invalid ipv6_mode",
            """{"schema_version": 1, "android": {"filter_mode": 9}}""" to "invalid filter_mode",
            """{"schema_version": 1, "android": {"language": "fr"}}""" to "invalid language",
            """{"schema_version": 1, "android": {"update_check_interval": 4}}""" to "invalid update interval",
            """{"schema_version": 1, "android": {"run_mode": "socks5"}}""" to "invalid run_mode",
            """{"schema_version": 1, "android": {"proxy_host": "example.com"}}""" to "invalid proxy_host",
            """{"schema_version": 1, "android": {"proxy_port": 0}}""" to "proxy_port below min",
            """{"schema_version": 1, "android": {"proxy_port": 70000}}""" to "proxy_port above max",
            """{"schema_version": 1, "android": {"whitelist_packages": ["com.bad,pkg"]}}""" to "comma in package name",
            """{"schema_version": 1, "android": {"custom_rules_json": "{malformed"}}""" to
                "malformed custom_rules_json",
            (
                """{"schema_version": 1, "android": {"custom_rules_json": """ +
                    """"{\"alter_hostname\":{\"https://bad.com\":\"sni\"}}"}}"""
                ) to "invalid pattern in custom_rules_json",
            """{"schema_version": 1, "android": {"exclude_domains": ["a.*.bad.com"]}}""" to
                "mid-string wildcard in exclude_domains",
            """{"schema_version": 1, "android": {"rule_update_urls": ["ftp://unsupported.example/rules.json"]}}""" to
                "invalid scheme in rule_update_urls"
        )

        for ((payload, label) in invalidPayloads) {
            try {
                SettingsBackupCodec.parseAndValidate(payload)
                fail("Expected BackupValidationException for $label")
            } catch (_: BackupValidationException) {
                // expected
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
            assertTrue(e.message!!.contains("1 MiB"))
        }
    }
}
