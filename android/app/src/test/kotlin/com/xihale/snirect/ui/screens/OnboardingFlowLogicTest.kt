package com.xihale.snirect.ui.screens

import android.provider.Settings
import com.xihale.snirect.service.VpnUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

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
}
