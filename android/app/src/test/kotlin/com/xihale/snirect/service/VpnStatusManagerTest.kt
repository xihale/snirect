package com.xihale.snirect.service

import com.xihale.snirect.ktlib.EngineState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class VpnStatusManagerTest {

    @Before
    fun setUp() {
        VpnStatusManager.resetForTest()
    }

    @Test
    fun initialStateIsDisconnected() {
        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)
    }

    @Test
    fun normalLifecycleKeepsStoppingUntilTeardownPublishesDisconnected() {
        VpnStatusManager.onStarting()
        assertEquals(VpnUiState.Starting, VpnStatusManager.uiState.value)

        VpnStatusManager.onEngineState(EngineState.Running)
        assertEquals(VpnUiState.Running, VpnStatusManager.uiState.value)

        VpnStatusManager.onStopping()
        assertEquals(VpnUiState.Stopping, VpnStatusManager.uiState.value)

        // Engine Stopped during teardown must not prematurely flip Stopping -> Disconnected.
        VpnStatusManager.onEngineState(EngineState.Stopped("user stop"))
        assertEquals(VpnUiState.Stopping, VpnStatusManager.uiState.value)

        // Teardown completion transitions Stopping -> Disconnected.
        VpnStatusManager.onDisconnected()
        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)
    }

    @Test
    fun startupEngineFailurePublishesFailedImmediately() {
        VpnStatusManager.onStarting()
        VpnStatusManager.onEngineState(EngineState.Failed("startup timed out"))

        assertEquals(
            VpnUiState.Failed("startup timed out"),
            VpnStatusManager.uiState.value
        )
    }

    @Test
    fun localFailurePublishesFailedImmediately() {
        VpnStatusManager.onStarting()
        VpnStatusManager.onFailed("Failed to establish TUN interface")

        assertEquals(
            VpnUiState.Failed("Failed to establish TUN interface"),
            VpnStatusManager.uiState.value
        )
    }

    @Test
    fun runtimeEngineDeathTransitionsRunningToFailed() {
        VpnStatusManager.onStarting()
        VpnStatusManager.onEngineState(EngineState.Running)
        assertEquals(VpnUiState.Running, VpnStatusManager.uiState.value)

        VpnStatusManager.onEngineState(EngineState.Failed("proxy listener closed"))
        assertEquals(
            VpnUiState.Failed("proxy listener closed"),
            VpnStatusManager.uiState.value
        )
    }

    @Test
    fun teardownUpdatesPreserveFailedState() {
        VpnStatusManager.onStarting()
        VpnStatusManager.onEngineState(EngineState.Failed("engine crashed"))

        VpnStatusManager.onEngineState(EngineState.Stopped("teardown"))
        assertEquals(VpnUiState.Failed("engine crashed"), VpnStatusManager.uiState.value)

        VpnStatusManager.onStopping()
        assertEquals(VpnUiState.Failed("engine crashed"), VpnStatusManager.uiState.value)

        VpnStatusManager.onDisconnected()
        assertEquals(VpnUiState.Failed("engine crashed"), VpnStatusManager.uiState.value)
    }

    @Test
    fun dismissFailureTransitionsFailedToDisconnectedAndIgnoresOtherStates() {
        VpnStatusManager.onStarting()
        VpnStatusManager.onEngineState(EngineState.Running)
        VpnStatusManager.dismissFailure()
        assertEquals(VpnUiState.Running, VpnStatusManager.uiState.value)

        VpnStatusManager.onEngineState(EngineState.Failed("tun closed"))
        assertEquals(VpnUiState.Failed("tun closed"), VpnStatusManager.uiState.value)

        VpnStatusManager.dismissFailure()
        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)
    }

    @Test
    fun retryFromFailedClearsErrorAndAllowsRunningAgain() {
        VpnStatusManager.onStarting()
        VpnStatusManager.onFailed("startup timed out")
        VpnStatusManager.onDisconnected()
        assertEquals(VpnUiState.Failed("startup timed out"), VpnStatusManager.uiState.value)

        // New Starting intent clears Failed immediately.
        VpnStatusManager.onStarting()
        assertEquals(VpnUiState.Starting, VpnStatusManager.uiState.value)

        // Subsequent Running succeeds.
        VpnStatusManager.onEngineState(EngineState.Running)
        assertEquals(VpnUiState.Running, VpnStatusManager.uiState.value)
    }

    @Test
    fun engineIdlePreservesCurrentAppLevelState() {
        VpnStatusManager.onStarting()
        VpnStatusManager.onEngineState(EngineState.Idle)
        assertEquals(VpnUiState.Starting, VpnStatusManager.uiState.value)
    }

    @Test
    fun markPendingChanges_onlySetsFlagWhileVpnIsRunning() {
        VpnStatusManager.markPendingChanges()
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onRunning()
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun statusTransitions_clearPendingChangesOnStopRestartDisconnectOrFailure() {
        VpnStatusManager.onRunning()
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onStopping()
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onRunning()
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onStarting()
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onRunning()
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onDisconnected()
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onRunning()
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.onFailed("boom")
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        // Engine-side failure also clears the pending-changes flag.
        VpnStatusManager.onRunning()
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.onEngineState(EngineState.Failed("runtime error"))
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun sessionStartElapsedMs_setsOnceOnRunningAndStaysStableAcrossDuplicateRunningEvents() {
        var fakeClock = 10_000L
        VpnStatusManager.elapsedRealtimeProvider = { fakeClock }

        assertNull(VpnStatusManager.sessionStartElapsedMs.value)

        VpnStatusManager.onStarting()
        assertNull(VpnStatusManager.sessionStartElapsedMs.value)

        VpnStatusManager.onEngineState(EngineState.Running)
        assertEquals(10_000L, VpnStatusManager.sessionStartElapsedMs.value)

        // Duplicate Running signals must not overwrite the original session start time.
        fakeClock = 25_000L
        VpnStatusManager.onRunning()
        assertEquals(10_000L, VpnStatusManager.sessionStartElapsedMs.value)

        fakeClock = 40_000L
        VpnStatusManager.onEngineState(EngineState.Running)
        assertEquals(10_000L, VpnStatusManager.sessionStartElapsedMs.value)

        fakeClock = 55_000L
        VpnStatusManager.onRunning()
        assertEquals(10_000L, VpnStatusManager.sessionStartElapsedMs.value)
    }

    @Test
    fun sessionStartElapsedMs_clearsOnStartingStoppingDisconnectedFailedStoppedAndReset() {
        var fakeClock = 1_000L
        VpnStatusManager.elapsedRealtimeProvider = { fakeClock }

        // Cleared on Starting
        VpnStatusManager.onRunning()
        assertEquals(1_000L, VpnStatusManager.sessionStartElapsedMs.value)
        VpnStatusManager.onStarting()
        assertNull(VpnStatusManager.sessionStartElapsedMs.value)

        // Cleared on Stopping
        fakeClock = 2_000L
        VpnStatusManager.onRunning()
        assertEquals(2_000L, VpnStatusManager.sessionStartElapsedMs.value)
        VpnStatusManager.onStopping()
        assertNull(VpnStatusManager.sessionStartElapsedMs.value)

        // Cleared on Disconnected
        fakeClock = 3_000L
        VpnStatusManager.onRunning()
        assertEquals(3_000L, VpnStatusManager.sessionStartElapsedMs.value)
        VpnStatusManager.onDisconnected()
        assertNull(VpnStatusManager.sessionStartElapsedMs.value)

        // Cleared on Failed
        fakeClock = 4_000L
        VpnStatusManager.onRunning()
        assertEquals(4_000L, VpnStatusManager.sessionStartElapsedMs.value)
        VpnStatusManager.onFailed("proxy closed")
        assertNull(VpnStatusManager.sessionStartElapsedMs.value)

        // Cleared on EngineState.Stopped from Running
        fakeClock = 5_000L
        VpnStatusManager.onStarting()
        VpnStatusManager.onEngineState(EngineState.Running)
        assertEquals(5_000L, VpnStatusManager.sessionStartElapsedMs.value)
        VpnStatusManager.onEngineState(EngineState.Stopped("unexpected"))
        assertNull(VpnStatusManager.sessionStartElapsedMs.value)

        // Cleared on resetForTest
        fakeClock = 6_000L
        VpnStatusManager.onRunning()
        assertEquals(6_000L, VpnStatusManager.sessionStartElapsedMs.value)
        VpnStatusManager.resetForTest()
        assertNull(VpnStatusManager.sessionStartElapsedMs.value)
    }

    @Test
    fun activeMode_tracksRunningServiceModeAndClearsOnDisconnectFailureAndReset() {
        assertNull(VpnStatusManager.activeMode.value)

        VpnStatusManager.onStarting(mode = "proxy")
        assertEquals("proxy", VpnStatusManager.activeMode.value)

        VpnStatusManager.onEngineState(EngineState.Running)
        assertEquals("proxy", VpnStatusManager.activeMode.value)

        VpnStatusManager.onStopping()
        assertEquals("proxy", VpnStatusManager.activeMode.value)

        VpnStatusManager.onDisconnected()
        assertNull(VpnStatusManager.activeMode.value)

        VpnStatusManager.onStarting(mode = "vpn")
        assertEquals("vpn", VpnStatusManager.activeMode.value)
        VpnStatusManager.onFailed("start failed")
        assertNull(VpnStatusManager.activeMode.value)

        VpnStatusManager.setActiveMode("proxy")
        assertEquals("proxy", VpnStatusManager.activeMode.value)
        VpnStatusManager.resetForTest()
        assertNull(VpnStatusManager.activeMode.value)
    }

    @Test
    fun failedState_preservesProxyModeAcrossTeardownUntilDismissed() {
        VpnStatusManager.onStarting(mode = "proxy")
        VpnStatusManager.onFailed("address already in use")

        assertNull(VpnStatusManager.activeMode.value)
        assertEquals(
            VpnUiState.Failed("address already in use", mode = "proxy"),
            VpnStatusManager.uiState.value
        )

        // Teardown events must preserve both reason and failed mode.
        VpnStatusManager.onEngineState(EngineState.Stopped("teardown"))
        VpnStatusManager.onStopping()
        VpnStatusManager.onDisconnected()
        assertEquals(
            VpnUiState.Failed("address already in use", mode = "proxy"),
            VpnStatusManager.uiState.value
        )

        VpnStatusManager.dismissFailure()
        assertEquals(VpnUiState.Disconnected, VpnStatusManager.uiState.value)
    }

    @Test
    fun engineFailure_preservesActiveModeBeforeClearingActiveMode() {
        VpnStatusManager.onStarting(mode = "proxy")
        VpnStatusManager.onEngineState(EngineState.Running)
        VpnStatusManager.onEngineState(EngineState.Failed("listener closed"))

        assertNull(VpnStatusManager.activeMode.value)
        assertEquals(
            VpnUiState.Failed("listener closed", mode = "proxy"),
            VpnStatusManager.uiState.value
        )

        // Switching to VPN failure preserves VPN mode.
        VpnStatusManager.onStarting(mode = "vpn")
        VpnStatusManager.onEngineState(EngineState.Failed("tun failed"))
        assertNull(VpnStatusManager.activeMode.value)
        assertEquals(
            VpnUiState.Failed("tun failed", mode = "vpn"),
            VpnStatusManager.uiState.value
        )
    }
}
