package com.xihale.snirect.service

import android.app.Application
import android.app.PendingIntent
import android.content.Intent
import android.service.quicksettings.TileService
import com.xihale.snirect.MainActivity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowTileService

@RunWith(RobolectricTestRunner::class)
class SnirectTileServiceTest {

    private lateinit var app: Application

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        VpnStartHandoff.resetForTest()
    }

    @After
    fun tearDown() {
        VpnStartHandoff.resetForTest()
    }

    @Test
    @Config(sdk = [33])
    fun collapseToActivity_api33_launchesMainActivityWithNewTaskAndHandoffExtra() {
        val service = Robolectric.buildService(SnirectTileService::class.java).create().get()
        val intent = VpnStartHandoff.arm(
            Intent(service, MainActivity::class.java).apply {
                action = Intent.ACTION_MAIN
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
        )

        service.collapseToActivity(intent)

        val started = requireNotNull(Shadows.shadowOf(app).nextStartedActivity) {
            "Expected MainActivity to be started on API 33"
        }
        assertEquals(MainActivity::class.java.name, started.component?.className)
        assertNotEquals(0, started.flags and Intent.FLAG_ACTIVITY_NEW_TASK)
        assertTrue("Expected VpnStartHandoff token to be preserved", VpnStartHandoff.consume(started))
    }

    @Test
    @Config(sdk = [34], shadows = [ShadowApi34TileService::class])
    fun collapseToActivity_api34_launchesMainActivityWithNewTaskAndHandoffExtra() {
        val service = Robolectric.buildService(SnirectTileService::class.java).create().get()
        val intent = VpnStartHandoff.arm(
            Intent(service, MainActivity::class.java).apply {
                action = Intent.ACTION_MAIN
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
        )

        service.collapseToActivity(intent)

        val tileShadow = Shadow.extract<ShadowApi34TileService>(service)
        val pendingIntent = requireNotNull(tileShadow.lastPendingIntent) {
            "Expected TileServiceCompat to pass a PendingIntent on API 34"
        }
        val pendingFlags = Shadows.shadowOf(pendingIntent).flags
        assertNotEquals(0, pendingFlags and PendingIntent.FLAG_UPDATE_CURRENT)
        assertNotEquals(0, pendingFlags and PendingIntent.FLAG_IMMUTABLE)

        val started = requireNotNull(Shadows.shadowOf(app).nextStartedActivity) {
            "Expected MainActivity to be started on API 34"
        }
        assertEquals(MainActivity::class.java.name, started.component?.className)
        assertNotEquals(0, started.flags and Intent.FLAG_ACTIVITY_NEW_TASK)
        assertTrue("Expected VpnStartHandoff token to be preserved", VpnStartHandoff.consume(started))
    }

    @Test
    @Config(sdk = [34], shadows = [ShadowApi34TileService::class])
    fun collapseToActivity_api34_updatesPendingIntentWithFreshHandoffToken() {
        val service = Robolectric.buildService(SnirectTileService::class.java).create().get()
        val firstIntent = VpnStartHandoff.arm(
            Intent(service, MainActivity::class.java).apply {
                action = Intent.ACTION_MAIN
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
        )
        service.collapseToActivity(firstIntent)
        val firstStarted = requireNotNull(Shadows.shadowOf(app).nextStartedActivity)
        assertEquals(MainActivity::class.java.name, firstStarted.component?.className)

        val secondIntent = VpnStartHandoff.arm(
            Intent(service, MainActivity::class.java).apply {
                action = Intent.ACTION_MAIN
                addCategory(Intent.CATEGORY_LAUNCHER)
            }
        )
        service.collapseToActivity(secondIntent)
        val secondStarted = requireNotNull(Shadows.shadowOf(app).nextStartedActivity) {
            "Expected second MainActivity launch on API 34"
        }
        assertEquals(MainActivity::class.java.name, secondStarted.component?.className)
        assertNotEquals(0, secondStarted.flags and Intent.FLAG_ACTIVITY_NEW_TASK)
        assertTrue("Expected latest VpnStartHandoff token to be delivered", VpnStartHandoff.consume(secondStarted))
    }

    @Implements(TileService::class)
    class ShadowApi34TileService : ShadowTileService() {
        var lastPendingIntent: PendingIntent? = null

        @Implementation(minSdk = 34)
        fun startActivityAndCollapse(pendingIntent: PendingIntent) {
            lastPendingIntent = pendingIntent
            pendingIntent.send()
        }
    }
}
