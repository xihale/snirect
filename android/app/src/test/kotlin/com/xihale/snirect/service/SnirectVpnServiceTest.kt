package com.xihale.snirect.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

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
}
