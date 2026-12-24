package com.xihale.snirect.service

import android.content.Context
import com.xihale.snirect.data.repository.ConfigRepository
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SnirectServiceControllerTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        VpnStatusManager.resetForTest()
    }

    @After
    fun tearDown() {
        VpnStatusManager.resetForTest()
    }

    @Test
    fun intentsRouteToVpnServiceWhenModeIsVpn() {
        val start = SnirectServiceController.startIntent(context, ConfigRepository.MODE_VPN)
        assertEquals(SnirectVpnService::class.java.name, start.component?.className)
        assertEquals(SnirectVpnService.ACTION_START, start.action)

        val stop = SnirectServiceController.stopIntent(context, ConfigRepository.MODE_VPN)
        assertEquals(SnirectVpnService::class.java.name, stop.component?.className)
        assertEquals(SnirectVpnService.ACTION_STOP, stop.action)

        val restart = SnirectServiceController.restartIntent(context, ConfigRepository.MODE_VPN)
        assertEquals(SnirectVpnService::class.java.name, restart.component?.className)
        assertEquals(SnirectVpnService.ACTION_RESTART, restart.action)
    }

    @Test
    fun intentsRouteToProxyServiceWhenModeIsProxy() {
        val start = SnirectServiceController.startIntent(context, ConfigRepository.MODE_PROXY)
        assertEquals(SnirectProxyService::class.java.name, start.component?.className)
        assertEquals(SnirectProxyService.ACTION_START, start.action)

        val stop = SnirectServiceController.stopIntent(context, ConfigRepository.MODE_PROXY)
        assertEquals(SnirectProxyService::class.java.name, stop.component?.className)
        assertEquals(SnirectProxyService.ACTION_STOP, stop.action)

        val restart = SnirectServiceController.restartIntent(context, ConfigRepository.MODE_PROXY)
        assertEquals(SnirectProxyService::class.java.name, restart.component?.className)
        assertEquals(SnirectProxyService.ACTION_RESTART, restart.action)
    }

    @Test
    fun resolveStopModePrefersActiveModeOverSavedRunMode() {
        // When idle, falls back to saved run mode.
        assertEquals(
            ConfigRepository.MODE_PROXY,
            SnirectServiceController.resolveStopMode(ConfigRepository.MODE_PROXY)
        )

        // When VPN is running even though user switched saved preference to Proxy, stop targets VPN.
        VpnStatusManager.setActiveMode(ConfigRepository.MODE_VPN)
        assertEquals(
            ConfigRepository.MODE_VPN,
            SnirectServiceController.resolveStopMode(ConfigRepository.MODE_PROXY)
        )

        // Vice versa: when Proxy is running and saved preference is VPN, stop targets Proxy.
        VpnStatusManager.setActiveMode(ConfigRepository.MODE_PROXY)
        assertEquals(
            ConfigRepository.MODE_PROXY,
            SnirectServiceController.resolveStopMode(ConfigRepository.MODE_VPN)
        )
    }
}
