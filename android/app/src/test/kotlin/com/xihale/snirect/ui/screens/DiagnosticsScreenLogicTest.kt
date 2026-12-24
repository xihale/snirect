package com.xihale.snirect.ui.screens

import android.content.Context
import android.content.res.Configuration
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.DnsProbeSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.IOException
import java.util.Locale

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DiagnosticsScreenLogicTest {

    private fun localizedContext(locale: Locale): Context {
        val base = RuntimeEnvironment.getApplication()
        val config = Configuration(base.resources.configuration).apply {
            setLocale(locale)
        }
        return base.createConfigurationContext(config)
    }

    @Test
    fun buildDiagnosticsEngineConfig_propagatesMtuLogLevelAndIpv6Mode() {
        val cfg = buildDiagnosticsEngineConfig(
            nameservers = listOf("https://dns.example/dns-query"),
            bootstrapDns = listOf("tls://223.5.5.5"),
            checkHostname = false,
            ipv6Mode = ConfigRepository.IPV6_MODE_FULL_V6,
            mtu = 1400,
            logLevel = "debug",
        )

        assertEquals(listOf("https://dns.example/dns-query"), cfg.nameservers)
        assertEquals(listOf("tls://223.5.5.5"), cfg.bootstrapDns)
        assertFalse(cfg.checkHostname)
        assertTrue(cfg.enableIpv6)
        assertEquals(1400, cfg.mtu)
        assertEquals("debug", cfg.logLevel)

        val excludeV6 = buildDiagnosticsEngineConfig(
            nameservers = emptyList(),
            bootstrapDns = emptyList(),
            checkHostname = true,
            ipv6Mode = ConfigRepository.IPV6_MODE_EXCLUDE_V6,
            mtu = 1500,
            logLevel = "info",
        )
        assertFalse(excludeV6.enableIpv6)
        assertEquals(1500, excludeV6.mtu)
        assertEquals("info", excludeV6.logLevel)
    }

    @Test
    fun diagnosticStages_localizeInEnglishAndSimplifiedChinese() {
        val en = localizedContext(Locale.ENGLISH)
        val zh = localizedContext(Locale.SIMPLIFIED_CHINESE)

        val expectedStages = listOf(
            "rules" to ("Rules" to "规则匹配"),
            "dns" to ("DNS Resolution" to "DNS 解析"),
            "tls" to ("TLS Handshake" to "TLS 握手"),
            "cert" to ("Certificate" to "证书验证"),
        )

        expectedStages.forEach { (token, labels) ->
            val (enExpected, zhExpected) = labels
            assertEquals(enExpected, resolveDiagnosticStageLabel(en, token))
            assertEquals(enExpected, resolveDiagnosticStageLabel(en, token.uppercase(Locale.ROOT)))
            assertEquals(zhExpected, resolveDiagnosticStageLabel(zh, token))
        }
    }

    @Test
    fun diagnosticCategories_allEngineTokensLocalizedInEnglishAndSimplifiedChinese() {
        val en = localizedContext(Locale.ENGLISH)
        val zh = localizedContext(Locale.SIMPLIFIED_CHINESE)

        val allCategories = listOf(
            "dns_timeout",
            "dns_error",
            "sinkhole_ip",
            "tcp_timeout",
            "tcp_refused",
            "tcp_reset",
            "tcp_error",
            "tls_timeout",
            "tls_handshake_abort",
            "tls_error",
            "cert_expired",
            "cert_untrusted",
            "cert_mismatch",
            "cert_missing",
            "cert_error",
            "invalid_input",
        )

        allCategories.forEach { token ->
            val enLabel = resolveDiagnosticCategoryLabel(en, token)
            val zhLabel = resolveDiagnosticCategoryLabel(zh, token)
            assertTrue("EN label blank for $token", enLabel.isNotBlank())
            assertTrue("ZH label blank for $token", zhLabel.isNotBlank())
            assertFalse("EN label still snake_case for $token: $enLabel", enLabel.contains('_'))
            assertFalse("ZH label still snake_case for $token: $zhLabel", zhLabel.contains('_'))
            assertNotEquals("ZH label should differ from EN for $token", enLabel, zhLabel)
        }

        assertEquals("TLS Handshake Aborted", resolveDiagnosticCategoryLabel(en, "tls_handshake_abort"))
        assertEquals("TLS 握手中断", resolveDiagnosticCategoryLabel(zh, "tls_handshake_abort"))
        assertEquals("DNS Timeout", resolveDiagnosticCategoryLabel(en, "dns_timeout"))
        assertEquals("DNS 超时", resolveDiagnosticCategoryLabel(zh, "dns_timeout"))
    }

    @Test
    fun unknownTokens_fallBackGracefullyToReadableLabels() {
        val en = localizedContext(Locale.ENGLISH)
        val zh = localizedContext(Locale.SIMPLIFIED_CHINESE)

        assertEquals("", resolveDiagnosticStageLabel(en, "   "))
        assertEquals("", resolveDiagnosticCategoryLabel(zh, ""))
        assertEquals("Custom Stage", resolveDiagnosticStageLabel(en, "custom_stage"))
        assertEquals("Proxy Timeout", resolveDiagnosticCategoryLabel(zh, "proxy_timeout"))
        assertEquals("Http 502", formatFallbackDiagnosticToken("  http-502  "))
    }

    @Test
    fun formatDiagnosticErrorLine_handlesAllCombinations() {
        assertEquals(
            "DNS Timeout: context deadline exceeded",
            formatDiagnosticErrorLine("DNS Timeout", "context deadline exceeded", "Unknown error"),
        )
        assertEquals(
            "DNS Timeout",
            formatDiagnosticErrorLine("DNS Timeout", "   ", "Unknown error"),
        )
        assertEquals(
            "connection reset by peer",
            formatDiagnosticErrorLine("", "connection reset by peer", "Unknown error"),
        )
        assertEquals(
            "Unknown error",
            formatDiagnosticErrorLine("", "", "Unknown error"),
        )
    }

    @Test
    fun formatDiagnosticException_prefersMessageAndFallsBackWhenBlank() {
        assertEquals(
            "bridge unreachable",
            formatDiagnosticException(IOException("bridge unreachable"), "fallback"),
        )
        assertEquals(
            "fallback",
            formatDiagnosticException(IOException(), "fallback"),
        )
        assertEquals(
            "fallback",
            formatDiagnosticException(IllegalStateException("   "), "fallback"),
        )
    }

    @Test
    fun resolveTopLevelDnsProbeError_surfacesCaughtAndSummaryErrors() {
        assertNull(resolveTopLevelDnsProbeError(null, null))
        assertNull(resolveTopLevelDnsProbeError("  ", DnsProbeSummary(ok = true, error = "")))
        assertEquals(
            "empty response from core",
            resolveTopLevelDnsProbeError(null, DnsProbeSummary(ok = false, error = "empty response from core")),
        )
        assertEquals(
            "JNI failure",
            resolveTopLevelDnsProbeError("JNI failure", DnsProbeSummary(ok = false, error = "ignored")),
        )
    }

    @Test
    fun diagnosticChromeStrings_localizedInEnglishAndSimplifiedChinese() {
        val en = localizedContext(Locale.ENGLISH)
        val zh = localizedContext(Locale.SIMPLIFIED_CHINESE)

        assertEquals("Passed (42 ms)", en.getString(R.string.diag_result_pass, 42L))
        assertEquals("通过 (42 ms)", zh.getString(R.string.diag_result_pass, 42L))

        assertEquals("Failed (412 ms)", en.getString(R.string.diag_result_fail, 412L))
        assertEquals("失败 (412 ms)", zh.getString(R.string.diag_result_fail, 412L))

        assertEquals("Skipped", en.getString(R.string.diag_stage_skipped))
        assertEquals("已跳过", zh.getString(R.string.diag_stage_skipped))

        assertEquals("Snirect Diagnostic Report", en.getString(R.string.diag_export_subject))
        assertEquals("Snirect 诊断报告", zh.getString(R.string.diag_export_subject))

        assertEquals("Failed to export diagnostic report", en.getString(R.string.diag_export_failed))
        assertEquals("导出诊断报告失败", zh.getString(R.string.diag_export_failed))
    }
}
