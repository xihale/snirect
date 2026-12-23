package com.xihale.snirect.service

import android.net.ConnectivityManager
import android.net.Network
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.Mockito.mock

class SnirectVpnServiceTest {

    @Test
    fun parseHostPort_parsesIPv4() {
        assertEquals("10.0.0.1" to 38428, SnirectVpnService.parseHostPort("10.0.0.1:38428"))
        assertEquals("192.168.1.2" to 443, SnirectVpnService.parseHostPort(" 192.168.1.2:443 "))
    }

    @Test
    fun parseHostPort_parsesBracketedIPv6() {
        assertEquals("fd00::1" to 38428, SnirectVpnService.parseHostPort("[fd00::1]:38428"))
        assertEquals("::1" to 65535, SnirectVpnService.parseHostPort("[::1]:65535"))
        assertEquals("2001:db8::1" to 1, SnirectVpnService.parseHostPort("[2001:db8::1]:1"))
    }

    @Test
    fun parseHostPort_rejectsMalformedInputs() {
        assertNull(SnirectVpnService.parseHostPort(""))
        assertNull(SnirectVpnService.parseHostPort("10.0.0.1"))
        assertNull(SnirectVpnService.parseHostPort(":443"))
        assertNull(SnirectVpnService.parseHostPort("10.0.0.1:0"))
        assertNull(SnirectVpnService.parseHostPort("10.0.0.1:65536"))
        assertNull(SnirectVpnService.parseHostPort("10.0.0.1:-1"))
        assertNull(SnirectVpnService.parseHostPort("10.0.0.1:abc"))
        assertNull(SnirectVpnService.parseHostPort("[]:443"))
        assertNull(SnirectVpnService.parseHostPort("[fd00::1]"))
        assertNull(SnirectVpnService.parseHostPort("[fd00::1]:"))
        assertNull(SnirectVpnService.parseHostPort("fd00::1"))
        assertNull(SnirectVpnService.parseHostPort("fd00::1:443"))
    }

    @Test
    fun defaultNetworkMonitor_registersHandlesChangesAndUnregisters() {
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        var registerCount = 0
        var unregisterCount = 0
        val underlyingUpdates = mutableListOf<List<Network>?>()
        var networkChangeCount = 0

        val monitor = DefaultNetworkMonitor(
            registerCallback = { cb ->
                registerCount++
                registeredCb = cb
            },
            unregisterCallback = { cb ->
                unregisterCount++
                assertEquals(registeredCb, cb)
            },
            updateUnderlyingNetworks = { networks ->
                underlyingUpdates.add(networks?.toList())
            },
            notifyNetworkChange = { networkChangeCount++ },
        )

        assertTrue(monitor.register())
        assertTrue(monitor.isRegistered)
        // Idempotent second register must not re-register.
        assertTrue(monitor.register())
        assertEquals(1, registerCount)

        val wifi = mock(Network::class.java)
        val cellular = mock(Network::class.java)

        // Initial network available updates underlying networks and notifies core.
        registeredCb!!.onAvailable(wifi)
        assertEquals(listOf(wifi), underlyingUpdates.last())
        assertEquals(1, networkChangeCount)

        // Duplicate onAvailable for same network does not re-trigger onNetworkChange.
        registeredCb!!.onAvailable(wifi)
        assertEquals(1, networkChangeCount)

        // Handover to cellular updates underlying networks and notifies core.
        registeredCb!!.onAvailable(cellular)
        assertEquals(listOf(cellular), underlyingUpdates.last())
        assertEquals(2, networkChangeCount)

        // Losing the old wifi network (no longer active) is ignored.
        registeredCb!!.onLost(wifi)
        assertEquals(2, networkChangeCount)

        // Losing the active cellular network clears underlying networks and notifies core.
        registeredCb!!.onLost(cellular)
        assertNull(underlyingUpdates.last())
        assertEquals(3, networkChangeCount)

        // Unregister cleans up once and is idempotent.
        monitor.unregister()
        assertFalse(monitor.isRegistered)
        assertEquals(1, unregisterCount)
        monitor.unregister()
        assertEquals(1, unregisterCount)

        // Late callback after unregister is ignored.
        registeredCb!!.onAvailable(wifi)
        assertEquals(3, networkChangeCount)
    }

    @Test
    fun defaultNetworkMonitor_guardsFrameworkExceptions() {
        val warnings = mutableListOf<String>()
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        var networkChangeCount = 0

        val failingRegisterMonitor = DefaultNetworkMonitor(
            registerCallback = { throw SecurityException("denied") },
            unregisterCallback = {},
            updateUnderlyingNetworks = {},
            notifyNetworkChange = { networkChangeCount++ },
            logWarning = { warnings.add(it) },
        )
        assertFalse(failingRegisterMonitor.register())
        assertFalse(failingRegisterMonitor.isRegistered)
        assertEquals(1, warnings.size)

        val monitor = DefaultNetworkMonitor(
            registerCallback = { cb -> registeredCb = cb },
            unregisterCallback = { throw IllegalArgumentException("already unregistered") },
            updateUnderlyingNetworks = { throw SecurityException("setUnderlyingNetworks failed") },
            notifyNetworkChange = { networkChangeCount++ },
            logWarning = { warnings.add(it) },
        )
        assertTrue(monitor.register())
        val net = mock(Network::class.java)
        registeredCb!!.onAvailable(net)
        // Even if setUnderlyingNetworks throws, onNetworkChange still runs and warning is logged.
        assertEquals(1, networkChangeCount)
        monitor.unregister()
        assertFalse(monitor.isRegistered)
        assertTrue(warnings.size >= 3)
    }
}
