package com.xihale.snirect.service

import android.app.Application
import android.content.ComponentName
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Looper
import android.util.Log
import androidx.datastore.preferences.core.edit
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.data.repository.dataStore
import com.xihale.snirect.ktlib.SnirectClient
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
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class BootReceiverTest {

    private lateinit var app: Application
    private lateinit var repository: ConfigRepository
    private lateinit var mockClient: SnirectClient

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        runBlocking {
            app.dataStore.edit { it.clear() }
        }
        repository = ConfigRepository(app)
        mockClient = mock(SnirectClient::class.java)
        runBlocking {
            `when`(mockClient.isCaCertificateInstalled()).thenReturn(true)
        }
        BootReceiver.clientProvider = { mockClient }
        ShadowLog.clear()
    }

    @After
    fun tearDown() {
        BootReceiver.clientProvider = { SnirectClient.from(it) }
        runBlocking {
            app.dataStore.edit { it.clear() }
        }
        ShadowLog.clear()
    }

    @Test
    fun mergedManifest_exportsBootReceiverWithoutPermissionAndWithoutQuickboot() {
        val component = ComponentName(app, BootReceiver::class.java)

        @Suppress("DEPRECATION")
        val receiverInfo = app.packageManager.getReceiverInfo(component, PackageManager.GET_META_DATA)
        assertTrue(receiverInfo.exported)
        assertNull(receiverInfo.permission)

        @Suppress("DEPRECATION")
        val bootReceivers = app.packageManager.queryBroadcastReceivers(
            Intent(Intent.ACTION_BOOT_COMPLETED).setPackage(app.packageName),
            0
        )
        assertTrue(
            "Expected BootReceiver to match ACTION_BOOT_COMPLETED",
            bootReceivers.any { it.activityInfo.name == BootReceiver::class.java.name }
        )

        @Suppress("DEPRECATION")
        val quickbootReceivers = app.packageManager.queryBroadcastReceivers(
            Intent("android.intent.action.QUICKBOOT_POWERON").setPackage(app.packageName),
            0
        )
        assertFalse(
            "Expected BootReceiver not to match QUICKBOOT_POWERON",
            quickbootReceivers.any { it.activityInfo.name == BootReceiver::class.java.name }
        )
    }

    @Test
    fun onReceive_ignoresQuickbootPoweronEvenWhenActivateOnBootEnabled() {
        runBlocking {
            repository.setActivateOnBoot(true)
            repository.setSkipCertCheck(true)
            repository.setRunMode(ConfigRepository.MODE_VPN)
        }

        val receiver = BootReceiver()
        receiver.onReceive(app, Intent("android.intent.action.QUICKBOOT_POWERON"))
        Shadows.shadowOf(Looper.getMainLooper()).idle()

        assertNull(Shadows.shadowOf(app).nextStartedService)
    }

    @Test
    fun onReceive_startsVpnServiceOnBootCompletedWhenEnabled() {
        runBlocking {
            repository.setActivateOnBoot(true)
            repository.setSkipCertCheck(true)
            repository.setRunMode(ConfigRepository.MODE_VPN)
        }

        val receiver = BootReceiver()
        receiver.onReceive(app, Intent(Intent.ACTION_BOOT_COMPLETED))

        var startedIntent: Intent? = null
        assertTrue(
            waitUntil {
                startedIntent = Shadows.shadowOf(app).nextStartedService
                startedIntent != null
            }
        )
        assertEquals(SnirectVpnService::class.java.name, startedIntent?.component?.className)
        assertEquals(SnirectVpnService.ACTION_START, startedIntent?.action)
    }

    @Test
    fun onReceive_startsProxyServiceOnBootCompletedWhenProxyModeConfigured() {
        runBlocking {
            repository.setActivateOnBoot(true)
            repository.setSkipCertCheck(true)
            repository.setRunMode(ConfigRepository.MODE_PROXY)
        }

        val receiver = BootReceiver()
        receiver.onReceive(app, Intent(Intent.ACTION_BOOT_COMPLETED))

        var startedIntent: Intent? = null
        assertTrue(
            waitUntil {
                startedIntent = Shadows.shadowOf(app).nextStartedService
                startedIntent != null
            }
        )
        assertEquals(SnirectProxyService::class.java.name, startedIntent?.component?.className)
        assertEquals(SnirectProxyService.ACTION_START, startedIntent?.action)
    }

    @Test
    fun onReceive_doesNotStartServiceWhenActivateOnBootDisabled() {
        runBlocking {
            repository.setActivateOnBoot(false)
        }

        val receiver = BootReceiver()
        receiver.onReceive(app, Intent(Intent.ACTION_BOOT_COMPLETED))

        assertTrue(
            waitUntil {
                ShadowLog.getLogsForTag("Snirect").any {
                    it.msg.contains("Auto-start on boot is disabled")
                }
            }
        )
        assertNull(Shadows.shadowOf(app).nextStartedService)
    }

    @Test
    fun onReceive_logsWarningWithoutCrashingWhenStartForegroundServiceThrowsIllegalStateException() {
        runBlocking {
            repository.setActivateOnBoot(true)
            repository.setSkipCertCheck(true)
            repository.setRunMode(ConfigRepository.MODE_VPN)
        }

        val throwingContext = object : ContextWrapper(app) {
            override fun startForegroundService(service: Intent?): ComponentName? =
                throw IllegalStateException("ForegroundServiceStartNotAllowedException simulated")
        }

        val receiver = BootReceiver()
        receiver.onReceive(throwingContext, Intent(Intent.ACTION_BOOT_COMPLETED))

        var warningLog: ShadowLog.LogItem? = null
        assertTrue(
            waitUntil {
                warningLog = ShadowLog.getLogsForTag("Snirect").firstOrNull {
                    it.type == Log.WARN && it.msg.contains("Failed to start service in mode=vpn")
                }
                warningLog != null
            }
        )
        assertNotNull(warningLog)
        assertTrue(warningLog!!.msg.contains("IllegalStateException"))
    }

    @Test
    fun onReceive_logsWarningWithoutCrashingWhenStartForegroundServiceThrowsSecurityException() {
        runBlocking {
            repository.setActivateOnBoot(true)
            repository.setSkipCertCheck(true)
            repository.setRunMode(ConfigRepository.MODE_PROXY)
        }

        val throwingContext = object : ContextWrapper(app) {
            override fun startForegroundService(service: Intent?): ComponentName? =
                throw SecurityException("Permission denied simulated")
        }

        val receiver = BootReceiver()
        receiver.onReceive(throwingContext, Intent(Intent.ACTION_BOOT_COMPLETED))

        var warningLog: ShadowLog.LogItem? = null
        assertTrue(
            waitUntil {
                warningLog = ShadowLog.getLogsForTag("Snirect").firstOrNull {
                    it.type == Log.WARN && it.msg.contains("Failed to start service in mode=proxy")
                }
                warningLog != null
            }
        )
        assertNotNull(warningLog)
        assertTrue(warningLog!!.msg.contains("SecurityException"))
    }

    private fun waitUntil(timeoutMs: Long = 2_000L, predicate: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            Shadows.shadowOf(Looper.getMainLooper()).idle()
            if (predicate()) return true
            Thread.sleep(20L)
        }
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        return predicate()
    }
}
