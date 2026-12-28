package com.xihale.snirect.ui.screens

import android.content.res.Configuration
import android.content.res.Resources
import com.xihale.snirect.data.repository.BackupPreview
import com.xihale.snirect.data.repository.BackupValidationError
import com.xihale.snirect.data.repository.ConfigRepository
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class BackupUiFormattingTest {

    private fun resourcesForLocale(locale: Locale): Resources {
        val app = RuntimeEnvironment.getApplication()
        val config = Configuration(app.resources.configuration)
        config.setLocale(locale)
        return app.createConfigurationContext(config).resources
    }

    private val allErrors: List<BackupValidationError> = listOf(
        BackupValidationError.FileTooLarge,
        BackupValidationError.EmptyFile,
        BackupValidationError.InvalidJson,
        BackupValidationError.MissingSchemaVersion,
        BackupValidationError.UnsupportedSchemaVersion(version = 2, maxSupported = 1),
        BackupValidationError.InvalidSchemaVersion(version = 0),
        BackupValidationError.NoRecognizedSettings,
        BackupValidationError.NoSectionsSelected,
        BackupValidationError.SelectedSectionsUnavailable,
        BackupValidationError.InvalidMtu(min = 1280, max = 9000),
        BackupValidationError.InvalidIpv6Mode,
        BackupValidationError.InvalidLanguage,
        BackupValidationError.InvalidUpdateCheckInterval,
        BackupValidationError.InvalidFilterMode,
        BackupValidationError.InvalidRunMode,
        BackupValidationError.InvalidProxyHost,
        BackupValidationError.InvalidProxyPort(min = 1, max = 65535),
        BackupValidationError.EmptyUpstreamDnsEntry,
        BackupValidationError.InvalidUpstreamDns,
        BackupValidationError.DuplicateUpstreamDns,
        BackupValidationError.InvalidBootstrapDns,
        BackupValidationError.InvalidLogLevel,
        BackupValidationError.InvalidCheckHostname,
        BackupValidationError.InvalidPackageName,
        BackupValidationError.InvalidCustomRules,
        BackupValidationError.InvalidExcludeDomain,
        BackupValidationError.InvalidRuleUpdateUrl
    )

    private val forbiddenRawTokens = listOf(
        "schema_version",
        "ipv6_mode",
        "update_check_interval",
        "filter_mode",
        "run_mode",
        "proxy_host",
        "proxy_port",
        "log_level",
        "check_hostname",
        "whitelist_packages",
        "auto_excluded_packages",
        "custom_rules_json",
        "exclude_domains",
        "rule_update_urls",
        "kotlinx.serialization"
    )

    @Test
    fun toLocalizedMessage_mapsAllErrorsInEnglishAndChineseWithoutRawJsonKeys() {
        val enResources = resourcesForLocale(Locale.ENGLISH)
        val zhResources = resourcesForLocale(Locale.SIMPLIFIED_CHINESE)

        for (error in allErrors) {
            val enMsg = error.toLocalizedMessage(enResources)
            val zhMsg = error.toLocalizedMessage(zhResources)

            assertTrue("English message should not be blank for $error", enMsg.isNotBlank())
            assertTrue("Chinese message should not be blank for $error", zhMsg.isNotBlank())
            assertFalse("English and Chinese messages should differ for $error", enMsg == zhMsg)

            for (token in forbiddenRawTokens) {
                assertFalse(
                    "English message for $error must not contain raw token '$token': $enMsg",
                    enMsg.contains(token)
                )
                assertFalse(
                    "Chinese message for $error must not contain raw token '$token': $zhMsg",
                    zhMsg.contains(token)
                )
            }
        }
    }

    @Test
    fun formatProxyEndpoint_handlesIpv4Ipv6AndPartialEndpoints() {
        assertEquals("127.0.0.1:7890", formatProxyEndpoint("127.0.0.1", 7890))
        assertEquals("[::1]:7890", formatProxyEndpoint("::1", 7890))
        assertEquals("[::1]:7890", formatProxyEndpoint("[::1]", 7890))
        assertEquals("127.0.0.1", formatProxyEndpoint("127.0.0.1", null))
        assertEquals(":8080", formatProxyEndpoint(null, 8080))
        assertNull(formatProxyEndpoint(null, null))
        assertNull(formatProxyEndpoint("   ", null))
    }

    @Test
    fun formatPreviewModeLine_formatsVpnAndProxyModesInEnglishAndChinese() {
        val enResources = resourcesForLocale(Locale.ENGLISH)
        val zhResources = resourcesForLocale(Locale.SIMPLIFIED_CHINESE)

        val proxyPreview = BackupPreview(
            schemaVersion = 1,
            sourcePlatform = "android",
            hasGeneralSettings = true,
            hasAppFilterLists = false,
            nameserverCount = 2,
            bootstrapDnsCount = 1,
            whitelistPackageCount = 0,
            autoExcludedPackageCount = 0,
            runMode = ConfigRepository.MODE_PROXY,
            proxyHost = "127.0.0.1",
            proxyPort = 7890
        )
        assertEquals("Mode: Proxy (127.0.0.1:7890)", formatPreviewModeLine(proxyPreview, enResources))
        assertEquals("模式：代理（127.0.0.1:7890）", formatPreviewModeLine(proxyPreview, zhResources))

        val vpnPreview = proxyPreview.copy(runMode = ConfigRepository.MODE_VPN)
        assertEquals("Mode: VPN", formatPreviewModeLine(vpnPreview, enResources))
        assertEquals("模式：VPN", formatPreviewModeLine(vpnPreview, zhResources))

        val noModeNoProxyPreview = proxyPreview.copy(runMode = null, proxyHost = null, proxyPort = null)
        assertNull(formatPreviewModeLine(noModeNoProxyPreview, enResources))
    }
}
