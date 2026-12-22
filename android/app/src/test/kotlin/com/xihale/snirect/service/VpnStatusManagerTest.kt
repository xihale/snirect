package com.xihale.snirect.service

import com.xihale.snirect.ktlib.EngineState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
    fun localFailedUpdateStatusPublishesFailedImmediately() {
        VpnStatusManager.onStarting()
        VpnStatusManager.updateStatus(false, "FAILED:Failed to establish TUN interface")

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

        VpnStatusManager.updateStatus(false, "DISCONNECTED")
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

        VpnStatusManager.updateStatus(true, "ACTIVE")
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)
    }

    @Test
    fun statusTransitions_clearPendingChangesOnStopRestartDisconnectOrFailure() {
        VpnStatusManager.updateStatus(true, "ACTIVE")
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.updateStatus(false, "STOPPING")
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.updateStatus(true, "ACTIVE")
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.updateStatus(false, "STARTING")
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.updateStatus(true, "ACTIVE")
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)

        VpnStatusManager.updateStatus(false, "FAILED:boom")
        assertFalse(VpnStatusManager.hasPendingChanges.value)

        // Engine-side failure also clears the pending-changes flag.
        VpnStatusManager.updateStatus(true, "ACTIVE")
        VpnStatusManager.markPendingChanges()
        assertTrue(VpnStatusManager.hasPendingChanges.value)
        VpnStatusManager.onEngineState(EngineState.Failed("runtime error"))
        assertFalse(VpnStatusManager.hasPendingChanges.value)
    }
}
