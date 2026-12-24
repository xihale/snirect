package com.xihale.snirect.ui.screens

import android.content.ActivityNotFoundException
import android.os.Build
import android.provider.Settings
import com.xihale.snirect.service.VpnUiState
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class OnboardingFlowLogicTest {

    @Test
    fun shouldAutoStartVpn_blocksWhenCertStatusUnknown() {
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = null,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Disconnected
            )
        )
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = null,
                skipCertCheck = true,
                vpnUiState = VpnUiState.Disconnected
            )
        )
    }

    @Test
    fun shouldAutoStartVpn_blocksOnCleanInstallWithoutCert() {
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = false,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Disconnected
            )
        )
    }

    @Test
    fun shouldAutoStartVpn_allowsWhenCertInstalled() {
        assertTrue(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = true,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Disconnected
            )
        )
    }

    @Test
    fun shouldAutoStartVpn_allowsWhenSkipCertCheckEnabled() {
        assertTrue(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = false,
                skipCertCheck = true,
                vpnUiState = VpnUiState.Disconnected
            )
        )
    }

    @Test
    fun shouldAutoStartVpn_respectsDisabledPreferenceAndActiveStates() {
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = false,
                isCertInstalled = true,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Disconnected
            )
        )
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = true,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Running
            )
        )
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = true,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Starting
            )
        )
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = true,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Stopping
            )
        )
        assertFalse(
            shouldAutoStartVpn(
                activateOnStartup = true,
                isCertInstalled = true,
                skipCertCheck = false,
                vpnUiState = VpnUiState.Failed("startup failed")
            )
        )
    }

    @Test
    fun launchSecuritySettings_succeedsWithSecuritySettingsFirst() {
        val attempted = mutableListOf<String>()
        val result = launchSecuritySettings(
            startAction = { action -> attempted.add(action) },
            onError = { _, _ -> }
        )
        assertTrue(result)
        assertEquals(listOf(Settings.ACTION_SECURITY_SETTINGS), attempted)
    }

    @Test
    fun launchSecuritySettings_fallsBackToGeneralSettingsOnError() {
        val attempted = mutableListOf<String>()
        val result = launchSecuritySettings(
            startAction = { action ->
                attempted.add(action)
                if (action == Settings.ACTION_SECURITY_SETTINGS) {
                    throw SecurityException("Not available on custom ROM")
                }
            },
            onError = { _, _ -> }
        )
        assertTrue(result)
        assertEquals(
            listOf(Settings.ACTION_SECURITY_SETTINGS, Settings.ACTION_SETTINGS),
            attempted
        )
    }

    @Test
    fun launchSecuritySettings_returnsFalseWhenBothSettingsIntentsFail() {
        val attempted = mutableListOf<String>()
        val result = launchSecuritySettings(
            startAction = { action ->
                attempted.add(action)
                throw RuntimeException("No activity found")
            },
            onError = { _, _ -> }
        )
        assertFalse(result)
        assertEquals(
            listOf(Settings.ACTION_SECURITY_SETTINGS, Settings.ACTION_SETTINGS),
            attempted
        )
    }

    @Test
    fun shouldUseKeyChainInstall_branchesByApiLevel() {
        assertTrue(shouldUseKeyChainInstall(Build.VERSION_CODES.O)) // API 26
        assertTrue(shouldUseKeyChainInstall(Build.VERSION_CODES.Q)) // API 29
        assertFalse(shouldUseKeyChainInstall(Build.VERSION_CODES.R)) // API 30
        assertFalse(shouldUseKeyChainInstall(36)) // API 36
    }

    @Test
    fun launchCaCertificateInstall_usesKeyChainOnApi26And29() {
        for (api in listOf(26, 29)) {
            var keyChainLaunched = false
            var manualFallbackCalled = false
            val result = launchCaCertificateInstall(
                sdkInt = api,
                launchKeyChain = { keyChainLaunched = true },
                onManualFallback = { manualFallbackCalled = true },
                onError = { _, _ -> }
            )
            assertEquals("API $api should launch KeyChain", CaInstallResult.KEYCHAIN_LAUNCHED, result)
            assertTrue("API $api should invoke launchKeyChain", keyChainLaunched)
            assertFalse("API $api should not invoke manual fallback", manualFallbackCalled)
        }
    }

    @Test
    fun launchCaCertificateInstall_requiresManualFlowOnApi30And36() {
        for (api in listOf(30, 36)) {
            var keyChainLaunched = false
            var manualFallbackCalled = false
            val result = launchCaCertificateInstall(
                sdkInt = api,
                launchKeyChain = { keyChainLaunched = true },
                onManualFallback = { manualFallbackCalled = true },
                onError = { _, _ -> }
            )
            assertEquals("API $api should require manual export", CaInstallResult.MANUAL_REQUIRED, result)
            assertFalse("API $api should not invoke launchKeyChain", keyChainLaunched)
            assertTrue("API $api should invoke manual fallback", manualFallbackCalled)
        }
    }

    @Test
    fun launchCaCertificateInstall_fallsBackOnActivityNotFoundException() {
        var manualFallbackCalled = false
        var loggedError: Exception? = null
        val result = launchCaCertificateInstall(
            sdkInt = 29,
            launchKeyChain = { throw ActivityNotFoundException("No KeyChain installer") },
            onManualFallback = { manualFallbackCalled = true },
            onError = { _, e -> loggedError = e }
        )
        assertEquals(CaInstallResult.FALLBACK_TO_MANUAL, result)
        assertTrue(manualFallbackCalled)
        assertTrue(loggedError is ActivityNotFoundException)
    }

    @Test
    fun launchCaCertificateInstall_fallsBackOnSecurityException() {
        var manualFallbackCalled = false
        var loggedError: Exception? = null
        val result = launchCaCertificateInstall(
            sdkInt = 26,
            launchKeyChain = { throw SecurityException("Blocked by OEM ROM") },
            onManualFallback = { manualFallbackCalled = true },
            onError = { _, e -> loggedError = e }
        )
        assertEquals(CaInstallResult.FALLBACK_TO_MANUAL, result)
        assertTrue(manualFallbackCalled)
        assertTrue(loggedError is SecurityException)
    }

    @Test
    fun decodeCertificateToDer_decodesPemToX509DerBytes() {
        val pemBytes = TEST_CA_PEM.toByteArray(Charsets.UTF_8)
        val derBytes = decodeCertificateToDer(pemBytes)

        // DER-encoded X.509 certificate starts with ASN.1 SEQUENCE tag 0x30 (not PEM ASCII '-')
        assertTrue(derBytes.isNotEmpty())
        assertEquals(0x30.toByte(), derBytes[0])

        val parsed = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(derBytes)) as X509Certificate
        assertEquals("CN=Snirect Test CA", parsed.subjectX500Principal.name)
        assertArrayEquals(parsed.encoded, derBytes)
    }

    @Test(expected = CertificateException::class)
    fun decodeCertificateToDer_throwsOnInvalidBytes() {
        decodeCertificateToDer("not a valid certificate".toByteArray(Charsets.UTF_8))
    }

    companion object {
        private const val TEST_CA_PEM =
            "-----BEGIN CERTIFICATE-----\n" +
                "MIIBiTCCAS+gAwIBAgIUF2tRxQdKXBlfZvt3TOerCdAykXMwCgYIKoZIzj0EAwIw\n" +
                "GjEYMBYGA1UEAwwPU25pcmVjdCBUZXN0IENBMB4XDTI2MTIyNDAzNTUwN1oXDTM2\n" +
                "MTIyMTAzNTUwN1owGjEYMBYGA1UEAwwPU25pcmVjdCBUZXN0IENBMFkwEwYHKoZI\n" +
                "zj0CAQYIKoZIzj0DAQcDQgAE9dd5XkCNkLIF2szIJN5Oic8qThDTyXk61n5CbJYz\n" +
                "XjOhJfM80sJZW6jAPQRw7NAmaB1sd81+7EyCfzJ7VBF7dKNTMFEwHQYDVR0OBBYE\n" +
                "FHrjw2V7Wzt8Qxh/WDUT4K1y5887MB8GA1UdIwQYMBaAFHrjw2V7Wzt8Qxh/WDUT\n" +
                "4K1y5887MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhALp2eYMZ\n" +
                "+WumSlm2Vl62Tqdv/khOgtzmKwIExnQ+ksUGAiAK82cxXkaQDczk1OURQ2SelSDV\n" +
                "EwNAK7hzt5H+w/UtEw==\n" +
                "-----END CERTIFICATE-----\n"
    }
}
