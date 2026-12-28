package com.xihale.snirect.ui.components

import com.xihale.snirect.data.repository.ConfigRepository
import org.junit.Assert.assertEquals
import org.junit.Test

class PendingRestartBannerLogicTest {

    @Test
    fun resolveVariant_returnsVpnWhenActiveAndSavedAreVpn() {
        assertEquals(
            PendingRestartBannerVariant.VPN,
            resolvePendingRestartBannerVariant(
                activeMode = ConfigRepository.MODE_VPN,
                savedRunMode = ConfigRepository.MODE_VPN
            )
        )
    }

    @Test
    fun resolveVariant_returnsProxyWhenActiveAndSavedAreProxy() {
        assertEquals(
            PendingRestartBannerVariant.PROXY,
            resolvePendingRestartBannerVariant(
                activeMode = ConfigRepository.MODE_PROXY,
                savedRunMode = ConfigRepository.MODE_PROXY
            )
        )
    }

    @Test
    fun resolveVariant_returnsModeSwitchWhenActiveDiffersFromSaved() {
        assertEquals(
            PendingRestartBannerVariant.MODE_SWITCH,
            resolvePendingRestartBannerVariant(
                activeMode = ConfigRepository.MODE_VPN,
                savedRunMode = ConfigRepository.MODE_PROXY
            )
        )
        assertEquals(
            PendingRestartBannerVariant.MODE_SWITCH,
            resolvePendingRestartBannerVariant(
                activeMode = ConfigRepository.MODE_PROXY,
                savedRunMode = ConfigRepository.MODE_VPN
            )
        )
    }

    @Test
    fun resolveVariant_fallsBackToSavedModeWhenActiveModeIsNull() {
        assertEquals(
            PendingRestartBannerVariant.PROXY,
            resolvePendingRestartBannerVariant(
                activeMode = null,
                savedRunMode = ConfigRepository.MODE_PROXY
            )
        )
        assertEquals(
            PendingRestartBannerVariant.VPN,
            resolvePendingRestartBannerVariant(
                activeMode = null,
                savedRunMode = ConfigRepository.MODE_VPN
            )
        )
    }
}
