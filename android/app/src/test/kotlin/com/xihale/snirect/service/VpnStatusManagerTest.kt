package com.xihale.snirect.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class VpnStatusManagerTest {

    @Before
    fun setUp() {
        VpnStatusManager.updateStatus(false, "STARTING")
        VpnStatusManager.updateStatus(false, "DISCONNECTED")
        VpnStatusManager.clearPendingChanges()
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
    }
}
