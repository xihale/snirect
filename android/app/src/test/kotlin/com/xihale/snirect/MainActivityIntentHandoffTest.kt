package com.xihale.snirect

import android.app.Application
import android.content.Intent
import android.net.VpnService
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.service.VpnStartHandoff
import com.xihale.snirect.service.VpnStatusManager
import com.xihale.snirect.service.VpnUiState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MainActivityIntentHandoffTest {

    private lateinit var app: Application
    private lateinit var mockClient: SnirectClient
    private val consentIntent = Intent(ACTION_TEST_VPN_CONSENT)

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        mockClient = mock(SnirectClient::class.java)
        `when`(mockClient.engineState).thenReturn(MutableStateFlow(EngineState.Idle))
        runBlocking {
            `when`(mockClient.isCaCertificateInstalled()).thenReturn(true)
        }
        MainActivity.clientProvider = { mockClient }
        MainActivity.vpnPrepareProvider = { consentIntent }
        VpnStatusManager.resetForTest()
        VpnStartHandoff.resetForTest()
    }

    @After
    fun tearDown() {
        MainActivity.clientProvider = { SnirectClient.from(it) }
        MainActivity.vpnPrepareProvider = { VpnService.prepare(it) }
        VpnStatusManager.resetForTest()
        VpnStartHandoff.resetForTest()
    }

    @Test
    fun externalLegacyExtra_doesNotStopRunningSessionOnCreate() {
        VpnStatusManager.setActiveMode(ConfigRepository.MODE_VPN)
        VpnStatusManager.onRunning()

        val spoofed = Intent(app, MainActivity::class.java).apply {
            putExtra(LEGACY_START_FROM_TILE_EXTRA, true)
        }
        val controller = Robolectric.buildActivity(MainActivity::class.java, spoofed).create()
        Shadows.shadowOf(app.mainLooper).idle()

        assertEquals(VpnUiState.Running, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(app).nextStartedService)
        controller.destroy()
    }

    @Test
    fun externalLegacyExtra_doesNotStopRunningSessionOnNewIntent() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        VpnStatusManager.setActiveMode(ConfigRepository.MODE_PROXY)
        VpnStatusManager.onRunning()

        val spoofed = Intent(app, MainActivity::class.java).apply {
            putExtra(LEGACY_START_FROM_TILE_EXTRA, true)
        }
        controller.newIntent(spoofed)
        Shadows.shadowOf(app.mainLooper).idle()

        assertEquals(VpnUiState.Running, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(app).nextStartedService)
        controller.destroy()
    }

    @Test
    fun externalLegacyExtra_doesNotStartDisconnectedSession() {
        val spoofed = Intent(app, MainActivity::class.java).apply {
            putExtra(LEGACY_START_FROM_TILE_EXTRA, true)
        }
        val controller = Robolectric.buildActivity(MainActivity::class.java, spoofed).create()
        val activity = controller.get()
        Shadows.shadowOf(app.mainLooper).idle()

        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(activity).nextStartedActivity)
        assertNull(Shadows.shadowOf(app).nextStartedService)
        controller.destroy()
    }

    @Test
    fun forgedToken_isRejectedWithoutInvalidatingValidArmedHandoff() {
        val armed = VpnStartHandoff.arm(Intent(app, MainActivity::class.java))
        val replayCopy = Intent(armed)
        val forged = Intent(app, MainActivity::class.java).apply {
            putExtra(HANDOFF_TOKEN_EXTRA, "00000000000000000000000000000000")
        }

        assertFalse(VpnStartHandoff.consume(forged))
        assertTrue(VpnStartHandoff.consume(armed))
        assertFalse(VpnStartHandoff.consume(replayCopy))
    }

    @Test
    fun armedTileHandoff_startsVpnConsentWhenDisconnectedAndConsumesOnce() {
        val armed = VpnStartHandoff.arm(
            Intent(app, MainActivity::class.java).apply {
                action = Intent.ACTION_MAIN
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
        )
        val replay = Intent(armed)

        val controller = Robolectric.buildActivity(MainActivity::class.java, armed).create()
        val activity = controller.get()
        awaitMainLooperCondition { Shadows.shadowOf(activity).peekNextStartedActivity() != null }

        assertEquals(VpnUiState.Starting, VpnStatusManager.uiState.value)
        val launchedConsent = Shadows.shadowOf(activity).nextStartedActivity
        assertNotNull(launchedConsent)
        assertEquals(ACTION_TEST_VPN_CONSENT, launchedConsent.action)

        // Replaying the same intent after disconnection must not trigger a second start.
        VpnStatusManager.onDisconnected()
        controller.newIntent(replay)
        Shadows.shadowOf(app.mainLooper).idle()

        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(activity).nextStartedActivity)
        controller.destroy()
    }

    @Test
    fun armedSettingsReconnectHandoff_startsVpnConsentOnNewIntent() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        Shadows.shadowOf(app.mainLooper).idle()
        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)

        val armed = VpnStartHandoff.arm(
            Intent(app, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
        )
        controller.newIntent(armed)
        awaitMainLooperCondition { Shadows.shadowOf(activity).peekNextStartedActivity() != null }

        assertEquals(VpnUiState.Starting, VpnStatusManager.uiState.value)
        val launchedConsent = Shadows.shadowOf(activity).nextStartedActivity
        assertNotNull(launchedConsent)
        assertEquals(ACTION_TEST_VPN_CONSENT, launchedConsent.action)
        controller.destroy()
    }

    @Test
    fun armedHandoff_doesNotStopRunningStartingOrStoppingSession() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()

        VpnStatusManager.setActiveMode(ConfigRepository.MODE_VPN)
        VpnStatusManager.onRunning()
        controller.newIntent(VpnStartHandoff.arm(Intent(app, MainActivity::class.java)))
        Shadows.shadowOf(app.mainLooper).idle()
        assertEquals(VpnUiState.Running, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(app).nextStartedService)

        VpnStatusManager.onStarting(ConfigRepository.MODE_VPN)
        controller.newIntent(VpnStartHandoff.arm(Intent(app, MainActivity::class.java)))
        Shadows.shadowOf(app.mainLooper).idle()
        assertEquals(VpnUiState.Starting, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(app).nextStartedService)

        VpnStatusManager.onStopping()
        controller.newIntent(VpnStartHandoff.arm(Intent(app, MainActivity::class.java)))
        Shadows.shadowOf(app.mainLooper).idle()
        assertEquals(VpnUiState.Stopping, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(app).nextStartedService)

        controller.destroy()
    }

    @Test
    fun expiredHandoffToken_isRejected() {
        var now = 1_000L
        VpnStartHandoff.elapsedRealtimeProvider = { now }
        val armed = VpnStartHandoff.arm(Intent(app, MainActivity::class.java))
        now += VpnStartHandoff.HANDOFF_TTL_MS + 1L

        val controller = Robolectric.buildActivity(MainActivity::class.java, armed).create()
        val activity = controller.get()
        Shadows.shadowOf(app.mainLooper).idle()

        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)
        assertNull(Shadows.shadowOf(activity).nextStartedActivity)
        controller.destroy()
    }

    private fun awaitMainLooperCondition(timeoutMs: Long = 2_000L, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (!condition() && System.currentTimeMillis() < deadline) {
            Shadows.shadowOf(app.mainLooper).idle()
            Thread.sleep(10)
        }
        Shadows.shadowOf(app.mainLooper).idle()
    }

    companion object {
        private const val LEGACY_START_FROM_TILE_EXTRA = "com.xihale.snirect.START_FROM_TILE"
        private const val HANDOFF_TOKEN_EXTRA = "com.xihale.snirect.START_HANDOFF_TOKEN"
        private const val ACTION_TEST_VPN_CONSENT = "com.xihale.snirect.TEST_VPN_CONSENT"
    }
}
