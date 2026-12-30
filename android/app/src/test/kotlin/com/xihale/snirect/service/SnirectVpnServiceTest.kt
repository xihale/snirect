package com.xihale.snirect.service

import android.Manifest
import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.os.PowerManager
import com.xihale.snirect.BuildConfig
import com.xihale.snirect.MainActivity
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.data.repository.CountingDataStore
import com.xihale.snirect.data.repository.dataStore
import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.ktlib.SnirectClient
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
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SnirectVpnServiceTest {

    private lateinit var app: Application
    private lateinit var mockClient: SnirectClient

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        mockClient = mock(SnirectClient::class.java)
        `when`(mockClient.engineState).thenReturn(MutableStateFlow(EngineState.Idle))
        runBlocking {
            `when`(mockClient.awaitStartup(anyLong())).thenReturn(EngineState.Running)
        }
        SnirectVpnService.clientProvider = { mockClient }
        SnirectVpnService.setupVpnOverride = {}
        VpnStatusManager.resetForTest()
    }

    @After
    fun tearDown() {
        SnirectVpnService.clientProvider = { SnirectClient.from(it) }
        SnirectVpnService.setupVpnOverride = null
        VpnNotificationHelper.cancelPausedNotification(app)
        VpnStatusManager.resetForTest()
    }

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
    fun mergedManifest_declaresAccessNetworkStatePermission() {
        @Suppress("DEPRECATION")
        val packageInfo = app.packageManager.getPackageInfo(
            app.packageName,
            PackageManager.GET_PERMISSIONS
        )
        val requestedPermissions = packageInfo.requestedPermissions?.toSet().orEmpty()
        assertTrue(
            "Expected ${Manifest.permission.ACCESS_NETWORK_STATE} in merged manifest",
            Manifest.permission.ACCESS_NETWORK_STATE in requestedPermissions
        )
    }

    private class FakeDebounceScheduler {
        data class ScheduledTask(
            val delayMs: Long,
            val block: () -> Unit,
            var cancelled: Boolean = false,
            var executed: Boolean = false
        )

        val tasks = mutableListOf<ScheduledTask>()

        val activeTasks: List<ScheduledTask>
            get() = tasks.filter { !it.cancelled && !it.executed }

        fun schedule(delayMs: Long, block: () -> Unit): () -> Unit {
            val task = ScheduledTask(delayMs, block)
            tasks.add(task)
            return { task.cancelled = true }
        }

        fun runActive() {
            val toRun = activeTasks.toList()
            for (task in toRun) {
                if (!task.cancelled && !task.executed) {
                    task.executed = true
                    task.block()
                }
            }
        }
    }

    @Test
    fun defaultNetworkMonitor_registersHandlesChangesAndUnregisters() {
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        var registerCount = 0
        var unregisterCount = 0
        val underlyingUpdates = mutableListOf<List<Network>?>()
        var networkChangeCount = 0
        val scheduler = FakeDebounceScheduler()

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
            scheduleDebounce = scheduler::schedule
        )

        assertTrue(monitor.register())
        assertTrue(monitor.isRegistered)
        // Idempotent second register must not re-register.
        assertTrue(monitor.register())
        assertEquals(1, registerCount)

        val cb = registeredCb!!
        val wifi = mock(Network::class.java)
        val cellular = mock(Network::class.java)

        // Initial network available updates underlying networks without flushing sockets.
        cb.onAvailable(wifi)
        assertEquals(listOf(wifi), underlyingUpdates.last())
        assertEquals(0, networkChangeCount)
        assertTrue(scheduler.tasks.isEmpty())

        // Duplicate onAvailable for same network does not trigger onNetworkChange.
        cb.onAvailable(wifi)
        assertEquals(0, networkChangeCount)
        assertTrue(scheduler.tasks.isEmpty())

        // Handover to cellular updates underlying networks and schedules debounced notify.
        cb.onAvailable(cellular)
        assertEquals(listOf(cellular), underlyingUpdates.last())
        assertEquals(0, networkChangeCount)
        assertEquals(1, scheduler.activeTasks.size)
        assertEquals(
            DefaultNetworkMonitor.DEFAULT_NETWORK_CHANGE_DEBOUNCE_MS,
            scheduler.activeTasks.single().delayMs
        )
        scheduler.runActive()
        assertEquals(1, networkChangeCount)

        // Losing the old wifi network (no longer active) is ignored.
        cb.onLost(wifi)
        assertEquals(1, networkChangeCount)
        assertTrue(scheduler.activeTasks.isEmpty())

        // Losing the active cellular network clears underlying networks and schedules notify.
        cb.onLost(cellular)
        assertNull(underlyingUpdates.last())
        assertEquals(1, networkChangeCount)
        assertEquals(1, scheduler.activeTasks.size)
        scheduler.runActive()
        assertEquals(2, networkChangeCount)

        // Unregister cleans up once and is idempotent.
        monitor.unregister()
        assertFalse(monitor.isRegistered)
        assertEquals(1, unregisterCount)
        monitor.unregister()
        assertEquals(1, unregisterCount)

        // Late callback after unregister is ignored.
        cb.onAvailable(wifi)
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(2, networkChangeCount)
    }

    @Test
    fun defaultNetworkMonitor_debouncesRapidHandoverEvents() {
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        val underlyingUpdates = mutableListOf<List<Network>?>()
        var networkChangeCount = 0
        val scheduler = FakeDebounceScheduler()

        val monitor = DefaultNetworkMonitor(
            registerCallback = { cb -> registeredCb = cb },
            unregisterCallback = {},
            updateUnderlyingNetworks = { networks -> underlyingUpdates.add(networks?.toList()) },
            notifyNetworkChange = { networkChangeCount++ },
            scheduleDebounce = scheduler::schedule
        )

        assertTrue(monitor.register())
        val cb = registeredCb!!
        val wifi = mock(Network::class.java)
        val cellular = mock(Network::class.java)

        // Initial callback is suppressed.
        cb.onAvailable(wifi)
        assertEquals(0, networkChangeCount)
        assertTrue(scheduler.tasks.isEmpty())

        // Rapid break-before-make handover (onLost -> onAvailable) coalesces into one flush.
        cb.onLost(wifi)
        assertNull(underlyingUpdates.last())
        assertEquals(1, scheduler.activeTasks.size)

        cb.onAvailable(cellular)
        assertEquals(listOf(cellular), underlyingUpdates.last())
        assertEquals(2, scheduler.tasks.size)
        assertTrue(scheduler.tasks[0].cancelled)
        assertEquals(1, scheduler.activeTasks.size)
        assertEquals(0, networkChangeCount)

        // Even if the superseded timer fires late, it must be ignored.
        scheduler.tasks[0].block()
        assertEquals(0, networkChangeCount)

        // Only the latest debounced timer triggers notifyNetworkChange once.
        scheduler.runActive()
        assertEquals(1, networkChangeCount)
    }

    @Test
    fun defaultNetworkMonitor_cancelsPendingFlushOnWakeAndUnregister() {
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        var networkChangeCount = 0
        val scheduler = FakeDebounceScheduler()

        val monitor = DefaultNetworkMonitor(
            registerCallback = { cb -> registeredCb = cb },
            unregisterCallback = {},
            updateUnderlyingNetworks = {},
            notifyNetworkChange = { networkChangeCount++ },
            scheduleDebounce = scheduler::schedule
        )

        assertTrue(monitor.register())
        val firstCb = registeredCb!!
        val wifi = mock(Network::class.java)
        val cellular = mock(Network::class.java)

        firstCb.onAvailable(wifi)
        firstCb.onAvailable(cellular)
        assertEquals(1, scheduler.activeTasks.size)

        // Doze wake coalescing cancels pending debounced network change.
        val wakeCancelledTask = scheduler.activeTasks.single()
        monitor.cancelPendingNetworkChange()
        assertTrue(wakeCancelledTask.cancelled)
        assertTrue(scheduler.activeTasks.isEmpty())
        // Late execution of cancelled task must not notify.
        wakeCancelledTask.block()
        assertEquals(0, networkChangeCount)

        // Subsequent network change schedules and fires normally.
        firstCb.onAvailable(wifi)
        assertEquals(1, scheduler.activeTasks.size)
        scheduler.runActive()
        assertEquals(1, networkChangeCount)

        // Pending timer is cancelled on unregister().
        firstCb.onLost(wifi)
        val unregisterCancelledTask = scheduler.activeTasks.single()
        monitor.unregister()
        assertTrue(unregisterCancelledTask.cancelled)
        assertTrue(scheduler.activeTasks.isEmpty())
        // Late execution after unregister must not notify.
        unregisterCancelledTask.block()
        assertEquals(1, networkChangeCount)

        // Re-registration resets initial-callback suppression and ignores stale callback.
        assertTrue(monitor.register())
        val secondCb = checkNotNull(registeredCb)
        firstCb.onAvailable(cellular)
        assertTrue(scheduler.activeTasks.isEmpty())
        secondCb.onAvailable(wifi)
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(1, networkChangeCount)
    }

    @Test
    fun defaultNetworkMonitor_recordSleepCancelsTimerAndSuppressesCallbacks() {
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        val underlyingUpdates = mutableListOf<List<Network>?>()
        var networkChangeCount = 0
        var now = 1_000L
        val scheduler = FakeDebounceScheduler()

        val monitor = DefaultNetworkMonitor(
            registerCallback = { cb -> registeredCb = cb },
            unregisterCallback = {},
            updateUnderlyingNetworks = { networks -> underlyingUpdates.add(networks?.toList()) },
            notifyNetworkChange = { networkChangeCount++ },
            nowMs = { now },
            scheduleDebounce = scheduler::schedule
        )

        assertTrue(monitor.register())
        val cb = checkNotNull(registeredCb)
        val wifi = mock(Network::class.java)
        val cellular = mock(Network::class.java)

        // Establish initial active network and arm a debounced handover.
        cb.onAvailable(wifi)
        cb.onAvailable(cellular)
        assertEquals(1, scheduler.activeTasks.size)
        val armedTask = scheduler.activeTasks.single()

        // Entering Doze cancels the armed debounce timer and blocks stale callback execution.
        monitor.recordSleep()
        assertTrue(armedTask.cancelled)
        assertTrue(scheduler.activeTasks.isEmpty())
        armedTask.block()
        assertEquals(0, networkChangeCount)

        // Network changes during Doze still update underlying networks and baseline without notifying.
        cb.onAvailable(wifi)
        assertEquals(listOf(wifi), underlyingUpdates.last())
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        cb.onLost(wifi)
        assertNull(underlyingUpdates.last())
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        cb.onAvailable(cellular)
        assertEquals(listOf(cellular), underlyingUpdates.last())
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        // After wake and cooldown expiry, baseline is cellular so duplicate cellular is ignored
        // while a real handover to wifi notifies once.
        monitor.recordWake()
        now += DefaultNetworkMonitor.DEFAULT_WAKE_COOLDOWN_MS
        cb.onAvailable(cellular)
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        cb.onAvailable(wifi)
        assertEquals(listOf(wifi), underlyingUpdates.last())
        assertEquals(1, scheduler.activeTasks.size)
        scheduler.runActive()
        assertEquals(1, networkChangeCount)
    }

    @Test
    fun defaultNetworkMonitor_recordWakeEnforcesCooldownWithMonotonicClock() {
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        val underlyingUpdates = mutableListOf<List<Network>?>()
        var networkChangeCount = 0
        var now = 10_000L
        val scheduler = FakeDebounceScheduler()

        val monitor = DefaultNetworkMonitor(
            registerCallback = { cb -> registeredCb = cb },
            unregisterCallback = {},
            updateUnderlyingNetworks = { networks -> underlyingUpdates.add(networks?.toList()) },
            notifyNetworkChange = { networkChangeCount++ },
            nowMs = { now },
            scheduleDebounce = scheduler::schedule
        )

        assertTrue(monitor.register())
        val cb = checkNotNull(registeredCb)
        val wifi = mock(Network::class.java)
        val cellular = mock(Network::class.java)

        cb.onAvailable(wifi)
        cb.onAvailable(cellular)
        val pendingBeforeWake = scheduler.activeTasks.single()

        // Wake cancels any pending timer and starts the 2500ms cooldown window.
        monitor.recordWake()
        assertTrue(pendingBeforeWake.cancelled)
        assertTrue(scheduler.activeTasks.isEmpty())
        pendingBeforeWake.block()
        assertEquals(0, networkChangeCount)

        // Callbacks during the cooldown window update underlying networks and activeNetwork without notifying.
        cb.onAvailable(wifi)
        assertEquals(listOf(wifi), underlyingUpdates.last())
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        now += DefaultNetworkMonitor.DEFAULT_WAKE_COOLDOWN_MS - 1L
        cb.onLost(wifi)
        assertNull(underlyingUpdates.last())
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        cb.onAvailable(cellular)
        assertEquals(listOf(cellular), underlyingUpdates.last())
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        // Once elapsed time reaches 2500ms, cooldown ends; activeNetwork is already cellular.
        now += 1L
        cb.onAvailable(cellular)
        assertTrue(scheduler.activeTasks.isEmpty())
        assertEquals(0, networkChangeCount)

        cb.onAvailable(wifi)
        assertEquals(listOf(wifi), underlyingUpdates.last())
        assertEquals(1, scheduler.activeTasks.size)
        scheduler.runActive()
        assertEquals(1, networkChangeCount)

        // A timer scheduled before a subsequent wake cannot fire if it races with recordWake().
        now += 500L
        cb.onLost(wifi)
        val racingTask = scheduler.activeTasks.single()
        now += 100L
        monitor.recordWake()
        assertTrue(racingTask.cancelled)
        racingTask.block()
        assertEquals(1, networkChangeCount)
    }

    @Test
    fun defaultNetworkMonitor_unregisterClearsIdleAndWakeCooldownState() {
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        var networkChangeCount = 0
        var now = 5_000L
        val scheduler = FakeDebounceScheduler()

        val monitor = DefaultNetworkMonitor(
            registerCallback = { cb -> registeredCb = cb },
            unregisterCallback = {},
            updateUnderlyingNetworks = {},
            notifyNetworkChange = { networkChangeCount++ },
            nowMs = { now },
            scheduleDebounce = scheduler::schedule
        )

        val wifi = mock(Network::class.java)
        val cellular = mock(Network::class.java)

        // Enter Doze, then unregister; re-registration must not inherit isDeviceIdle.
        assertTrue(monitor.register())
        checkNotNull(registeredCb).onAvailable(wifi)
        monitor.recordSleep()
        monitor.unregister()

        assertTrue(monitor.register())
        val afterSleepUnregisterCb = checkNotNull(registeredCb)
        afterSleepUnregisterCb.onAvailable(wifi)
        afterSleepUnregisterCb.onAvailable(cellular)
        assertEquals(1, scheduler.activeTasks.size)
        scheduler.runActive()
        assertEquals(1, networkChangeCount)

        // Start wake cooldown, then unregister without advancing clock; re-registration must not inherit cooldown.
        monitor.recordWake()
        monitor.unregister()

        assertTrue(monitor.register())
        val afterWakeUnregisterCb = checkNotNull(registeredCb)
        afterWakeUnregisterCb.onAvailable(wifi)
        afterWakeUnregisterCb.onAvailable(cellular)
        assertEquals(1, scheduler.activeTasks.size)
        scheduler.runActive()
        assertEquals(2, networkChangeCount)
    }

    @Test
    fun defaultNetworkMonitor_guardsFrameworkExceptions() {
        val warnings = mutableListOf<String>()
        var registeredCb: ConnectivityManager.NetworkCallback? = null
        var networkChangeCount = 0
        val scheduler = FakeDebounceScheduler()

        val failingRegisterMonitor = DefaultNetworkMonitor(
            registerCallback = { throw SecurityException("denied") },
            unregisterCallback = {},
            updateUnderlyingNetworks = {},
            notifyNetworkChange = { networkChangeCount++ },
            logWarning = { warnings.add(it) },
            scheduleDebounce = scheduler::schedule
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
            scheduleDebounce = scheduler::schedule
        )
        assertTrue(monitor.register())
        val cb = registeredCb!!
        val net1 = mock(Network::class.java)
        val net2 = mock(Network::class.java)
        // Initial onAvailable still guards setUnderlyingNetworks failure without notifying.
        cb.onAvailable(net1)
        assertEquals(0, networkChangeCount)
        assertTrue(scheduler.activeTasks.isEmpty())
        // Subsequent handover still schedules onNetworkChange even if setUnderlyingNetworks throws.
        cb.onAvailable(net2)
        scheduler.runActive()
        assertEquals(1, networkChangeCount)
        monitor.unregister()
        assertFalse(monitor.isRegistered)
        assertTrue(warnings.size >= 4)
    }

    @Test
    fun deviceIdleMonitor_registersHandlesTransitionsAndUnregisters() {
        var registeredReceiver: BroadcastReceiver? = null
        var registerCount = 0
        var unregisterCount = 0
        var deviceIdle = false
        var sleepCount = 0
        var wakeCount = 0

        val monitor = DeviceIdleMonitor(
            registerReceiver = { receiver ->
                registerCount++
                registeredReceiver = receiver
            },
            unregisterReceiver = { receiver ->
                unregisterCount++
                assertEquals(registeredReceiver, receiver)
            },
            isDeviceIdleMode = { deviceIdle },
            onSleep = { sleepCount++ },
            onWake = { wakeCount++ }
        )

        val idleIntent = mock(Intent::class.java).also {
            `when`(it.action).thenReturn(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        val otherIntent = mock(Intent::class.java).also {
            `when`(it.action).thenReturn(Intent.ACTION_SCREEN_OFF)
        }

        assertTrue(monitor.register())
        assertTrue(monitor.isRegistered)
        // Idempotent second register must not re-register.
        assertTrue(monitor.register())
        assertEquals(1, registerCount)

        // Initial false broadcast without prior sleep is ignored.
        val receiver = registeredReceiver!!
        deviceIdle = false
        receiver.onReceive(null, idleIntent)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Unrelated intent action is ignored even if idle state changed.
        deviceIdle = true
        receiver.onReceive(null, otherIntent)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Deep Doze entry invokes onSleep once.
        receiver.onReceive(null, idleIntent)
        assertEquals(1, sleepCount)
        assertEquals(0, wakeCount)

        // Duplicate true broadcast is suppressed.
        receiver.onReceive(null, idleIntent)
        assertEquals(1, sleepCount)
        assertEquals(0, wakeCount)

        // Deep Doze exit after sleep invokes onWake once.
        deviceIdle = false
        receiver.onReceive(null, idleIntent)
        assertEquals(1, sleepCount)
        assertEquals(1, wakeCount)

        // Duplicate false broadcast is suppressed.
        receiver.onReceive(null, idleIntent)
        assertEquals(1, sleepCount)
        assertEquals(1, wakeCount)

        // Subsequent Doze cycle invokes onSleep and onWake again.
        deviceIdle = true
        receiver.onReceive(null, idleIntent)
        assertEquals(2, sleepCount)
        deviceIdle = false
        receiver.onReceive(null, idleIntent)
        assertEquals(2, wakeCount)

        // Unregister cleans up once and is idempotent.
        monitor.unregister()
        assertFalse(monitor.isRegistered)
        assertEquals(1, unregisterCount)
        monitor.unregister()
        assertEquals(1, unregisterCount)

        // Late callback after unregister is ignored.
        deviceIdle = true
        receiver.onReceive(null, idleIntent)
        assertEquals(2, sleepCount)
        assertEquals(2, wakeCount)

        // Late callback on old receiver after re-registration is also ignored.
        assertTrue(monitor.register())
        assertEquals(2, registerCount)
        receiver.onReceive(null, idleIntent)
        assertEquals(2, sleepCount)
        registeredReceiver.onReceive(null, idleIntent)
        assertEquals(3, sleepCount)
    }

    @Test
    fun deviceIdleMonitor_guardsFrameworkExceptions() {
        val warnings = mutableListOf<String>()
        var registeredReceiver: BroadcastReceiver? = null
        var sleepCount = 0
        var wakeCount = 0

        val failingRegisterMonitor = DeviceIdleMonitor(
            registerReceiver = { throw SecurityException("register denied") },
            unregisterReceiver = {},
            isDeviceIdleMode = { true },
            onSleep = { sleepCount++ },
            onWake = { wakeCount++ },
            logWarning = { warnings.add(it) }
        )
        assertFalse(failingRegisterMonitor.register())
        assertFalse(failingRegisterMonitor.isRegistered)
        assertEquals(1, warnings.size)

        val monitor = DeviceIdleMonitor(
            registerReceiver = { receiver -> registeredReceiver = receiver },
            unregisterReceiver = { throw IllegalArgumentException("receiver not registered") },
            isDeviceIdleMode = { throw SecurityException("power service unavailable") },
            onSleep = { sleepCount++ },
            onWake = { wakeCount++ },
            logWarning = { warnings.add(it) }
        )
        assertTrue(monitor.register())
        registeredReceiver!!.onReceive(null, null)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)
        assertEquals(2, warnings.size)

        monitor.unregister()
        assertFalse(monitor.isRegistered)
        assertEquals(3, warnings.size)
    }

    @Test
    fun deviceIdleMonitor_handlesLightDozeMaintenanceAndDeepDozeEscalation() {
        var registeredReceiver: BroadcastReceiver? = null
        var deepIdle = false
        var lightIdle = false
        var lightSleepCount = 0
        var sleepCount = 0
        var wakeCount = 0

        val monitor = DeviceIdleMonitor(
            registerReceiver = { receiver -> registeredReceiver = receiver },
            unregisterReceiver = {},
            isDeviceIdleMode = { deepIdle },
            isDeviceLightIdleMode = { lightIdle },
            onLightSleep = { lightSleepCount++ },
            onSleep = { sleepCount++ },
            onWake = { wakeCount++ }
        )

        val deepIntent = mock(Intent::class.java).also {
            `when`(it.action).thenReturn(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        val lightIntent = mock(Intent::class.java).also {
            `when`(it.action).thenReturn(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED)
        }

        assertTrue(monitor.register())
        val receiver = registeredReceiver!!

        // Active -> Light Doze invokes onLightSleep once.
        lightIdle = true
        receiver.onReceive(null, lightIntent)
        assertEquals(1, lightSleepCount)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Duplicate Light Doze broadcast is suppressed.
        receiver.onReceive(null, lightIntent)
        assertEquals(1, lightSleepCount)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Maintenance window (Light Doze -> Active) must not invoke onWake.
        lightIdle = false
        receiver.onReceive(null, lightIntent)
        assertEquals(1, lightSleepCount)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Duplicate Active broadcast is suppressed.
        receiver.onReceive(null, lightIntent)
        assertEquals(1, lightSleepCount)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Re-entering Light Doze after maintenance window invokes onLightSleep again.
        lightIdle = true
        receiver.onReceive(null, lightIntent)
        assertEquals(2, lightSleepCount)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Escalation from Light Doze -> Deep Doze invokes onSleep once.
        deepIdle = true
        lightIdle = false
        receiver.onReceive(null, deepIntent)
        assertEquals(2, lightSleepCount)
        assertEquals(1, sleepCount)
        assertEquals(0, wakeCount)

        // Light Doze broadcasts while already in Deep Doze are ignored.
        deepIdle = false
        lightIdle = false
        receiver.onReceive(null, lightIntent)
        assertEquals(2, lightSleepCount)
        assertEquals(1, sleepCount)
        assertEquals(0, wakeCount)

        // Duplicate Deep Doze broadcast is suppressed.
        deepIdle = true
        receiver.onReceive(null, deepIntent)
        assertEquals(2, lightSleepCount)
        assertEquals(1, sleepCount)
        assertEquals(0, wakeCount)

        // Exiting Deep Doze invokes onWake once.
        deepIdle = false
        lightIdle = false
        receiver.onReceive(null, deepIntent)
        assertEquals(2, lightSleepCount)
        assertEquals(1, sleepCount)
        assertEquals(1, wakeCount)

        // Duplicate Deep Doze exit is suppressed.
        receiver.onReceive(null, deepIntent)
        assertEquals(2, lightSleepCount)
        assertEquals(1, sleepCount)
        assertEquals(1, wakeCount)
    }

    @Test
    fun deviceIdleMonitor_guardsLightIdleModeReadException() {
        val warnings = mutableListOf<String>()
        var registeredReceiver: BroadcastReceiver? = null
        var lightSleepCount = 0
        var sleepCount = 0
        var wakeCount = 0

        val monitor = DeviceIdleMonitor(
            registerReceiver = { receiver -> registeredReceiver = receiver },
            unregisterReceiver = {},
            isDeviceIdleMode = { false },
            isDeviceLightIdleMode = { throw SecurityException("light idle denied") },
            onLightSleep = { lightSleepCount++ },
            onSleep = { sleepCount++ },
            onWake = { wakeCount++ },
            logWarning = { warnings.add(it) }
        )

        val lightIntent = mock(Intent::class.java).also {
            `when`(it.action).thenReturn(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED)
        }
        assertTrue(monitor.register())
        registeredReceiver!!.onReceive(null, lightIntent)
        assertEquals(0, lightSleepCount)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)
        assertEquals(1, warnings.size)
    }

    @Test
    @Config(sdk = [30])
    fun deviceIdleMonitor_preApi33_ignoresLightDozeAndPreservesDeepDoze() {
        var registeredReceiver: BroadcastReceiver? = null
        var deepIdle = false
        var lightIdle = false
        var lightSleepCount = 0
        var sleepCount = 0
        var wakeCount = 0

        val monitor = DeviceIdleMonitor(
            registerReceiver = { receiver -> registeredReceiver = receiver },
            unregisterReceiver = {},
            isDeviceIdleMode = { deepIdle },
            isDeviceLightIdleMode = { lightIdle },
            onLightSleep = { lightSleepCount++ },
            onSleep = { sleepCount++ },
            onWake = { wakeCount++ }
        )

        val deepIntent = mock(Intent::class.java).also {
            `when`(it.action).thenReturn(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        val lightIntent = mock(Intent::class.java).also {
            `when`(it.action).thenReturn("android.os.action.DEVICE_LIGHT_IDLE_MODE_CHANGED")
        }

        assertTrue(monitor.register())
        val receiver = registeredReceiver!!

        // Pre-API 33 ignores Light Doze broadcast action.
        lightIdle = true
        receiver.onReceive(null, lightIntent)
        assertEquals(0, lightSleepCount)
        assertEquals(0, sleepCount)
        assertEquals(0, wakeCount)

        // Deep Doze transitions continue to work as before.
        lightIdle = false
        deepIdle = true
        receiver.onReceive(null, deepIntent)
        assertEquals(1, sleepCount)
        deepIdle = false
        receiver.onReceive(null, deepIntent)
        assertEquals(1, wakeCount)
        assertEquals(0, lightSleepCount)
    }

    @Test
    fun notificationChannel_isRegisteredWithLowImportance() {
        VpnNotificationHelper.ensureNotificationChannel(app)

        val nm = app.getSystemService(NotificationManager::class.java)
        val channel = nm.getNotificationChannel(VpnNotificationHelper.CHANNEL_ID)
        assertNotNull(channel)
        assertEquals(NotificationManager.IMPORTANCE_LOW, channel.importance)
        assertEquals(app.getString(R.string.notification_channel_vpn), channel.name.toString())
        assertFalse(channel.canShowBadge())
    }

    @Test
    fun activeNotification_hasOngoingFlagContentIntentAndShadeActions() {
        val notification = VpnNotificationHelper.buildActiveNotification(app)

        assertEquals(R.drawable.ic_qs_snirect, notification.smallIcon.resId)
        assertTrue((notification.flags and Notification.FLAG_ONGOING_EVENT) != 0)

        val contentIntent = Shadows.shadowOf(notification.contentIntent)
        assertEquals(MainActivity::class.java.name, contentIntent.savedIntent.component?.className)
        assertTrue((contentIntent.flags and PendingIntent.FLAG_IMMUTABLE) != 0)

        val actions = notification.actions
        assertNotNull(actions)
        assertEquals(2, actions.size)

        val pauseAction = actions[0]
        assertEquals(app.getString(R.string.action_pause), pauseAction.title.toString())
        val pausePending = Shadows.shadowOf(pauseAction.actionIntent)
        assertEquals(SnirectVpnService.ACTION_PAUSE, pausePending.savedIntent.action)
        assertEquals(SnirectVpnService::class.java.name, pausePending.savedIntent.component?.className)
        assertTrue((pausePending.flags and PendingIntent.FLAG_IMMUTABLE) != 0)

        val stopAction = actions[1]
        assertEquals(app.getString(R.string.action_disconnect), stopAction.title.toString())
        val stopPending = Shadows.shadowOf(stopAction.actionIntent)
        assertEquals(SnirectVpnService.ACTION_STOP, stopPending.savedIntent.action)
        assertEquals(SnirectVpnService::class.java.name, stopPending.savedIntent.component?.className)
        assertTrue((stopPending.flags and PendingIntent.FLAG_IMMUTABLE) != 0)
    }

    @Test
    fun pausedNotification_isDismissibleAndHasResumeAction() {
        val notification = VpnNotificationHelper.buildPausedNotification(app)

        assertEquals(R.drawable.ic_qs_snirect, notification.smallIcon.resId)
        assertTrue((notification.flags and Notification.FLAG_ONGOING_EVENT) == 0)

        val contentIntent = Shadows.shadowOf(notification.contentIntent)
        assertEquals(MainActivity::class.java.name, contentIntent.savedIntent.component?.className)
        assertTrue((contentIntent.flags and PendingIntent.FLAG_IMMUTABLE) != 0)

        val actions = notification.actions
        assertNotNull(actions)
        assertEquals(1, actions.size)

        val resumeAction = actions[0]
        assertEquals(app.getString(R.string.action_resume), resumeAction.title.toString())
        val resumePending = Shadows.shadowOf(resumeAction.actionIntent)
        assertEquals(SnirectVpnService.ACTION_START, resumePending.savedIntent.action)
        assertEquals(SnirectVpnService::class.java.name, resumePending.savedIntent.component?.className)
        assertTrue(resumePending.isForegroundService)
        assertTrue((resumePending.flags and PendingIntent.FLAG_IMMUTABLE) != 0)
    }

    @Test
    fun onStartCommand_promotesForegroundForStartRestartAndNullIntent() {
        Shadows.shadowOf(app).grantPermissions(Manifest.permission.POST_NOTIFICATIONS)

        listOf(
            Intent(app, SnirectVpnService::class.java).setAction(SnirectVpnService.ACTION_START),
            Intent(app, SnirectVpnService::class.java).setAction(SnirectVpnService.ACTION_RESTART),
            null
        ).forEach { startIntent ->
            val controller = Robolectric.buildService(SnirectVpnService::class.java).create()
            val service = controller.get()
            service.onStartCommand(startIntent, 0, 1)

            val shadowService = Shadows.shadowOf(service)
            assertEquals(
                VpnNotificationHelper.ACTIVE_NOTIFICATION_ID,
                shadowService.lastForegroundNotificationId
            )
            assertNotNull(shadowService.lastForegroundNotification)
            assertFalse(shadowService.isForegroundStopped)

            controller.destroy()
        }
    }

    @Test
    fun onStartCommand_pausePostsPausedNotificationAndStopClearsIt() {
        Shadows.shadowOf(app).grantPermissions(Manifest.permission.POST_NOTIFICATIONS)
        val shadowNm = Shadows.shadowOf(app.getSystemService(NotificationManager::class.java))

        val pauseController = Robolectric.buildService(SnirectVpnService::class.java).create()
        val pauseService = pauseController.get()
        pauseService.onStartCommand(
            Intent(app, SnirectVpnService::class.java).setAction(SnirectVpnService.ACTION_PAUSE),
            0,
            1
        )

        val shadowPauseService = Shadows.shadowOf(pauseService)
        assertTrue(waitUntil { shadowPauseService.isForegroundStopped })
        assertTrue(waitUntil { shadowNm.getNotification(VpnNotificationHelper.PAUSED_NOTIFICATION_ID) != null })
        val pausedNotification = shadowNm.getNotification(VpnNotificationHelper.PAUSED_NOTIFICATION_ID)
        assertNotNull(pausedNotification)
        assertEquals(1, pausedNotification.actions.size)
        assertEquals(app.getString(R.string.action_resume), pausedNotification.actions[0].title.toString())
        pauseController.destroy()

        val stopController = Robolectric.buildService(SnirectVpnService::class.java).create()
        val stopService = stopController.get()
        stopService.onStartCommand(
            Intent(app, SnirectVpnService::class.java).setAction(SnirectVpnService.ACTION_STOP),
            0,
            2
        )

        val shadowStopService = Shadows.shadowOf(stopService)
        assertTrue(waitUntil { shadowStopService.isForegroundStopped })
        assertTrue(waitUntil { shadowNm.getNotification(VpnNotificationHelper.PAUSED_NOTIFICATION_ID) == null })
        stopController.destroy()
    }

    @Test
    fun notificationPermissionDenied_promotesForegroundGracefullyAndSkipsPausedNotification() {
        Shadows.shadowOf(app).denyPermissions(Manifest.permission.POST_NOTIFICATIONS)
        val shadowNm = Shadows.shadowOf(app.getSystemService(NotificationManager::class.java))

        assertFalse(VpnNotificationHelper.canPostNotifications(app))
        assertFalse(VpnNotificationHelper.showPausedNotification(app))
        assertNull(shadowNm.getNotification(VpnNotificationHelper.PAUSED_NOTIFICATION_ID))

        val controller = Robolectric.buildService(SnirectVpnService::class.java).create()
        val service = controller.get()
        service.onStartCommand(
            Intent(app, SnirectVpnService::class.java).setAction(SnirectVpnService.ACTION_START),
            0,
            1
        )

        val shadowService = Shadows.shadowOf(service)
        assertEquals(
            VpnNotificationHelper.ACTIVE_NOTIFICATION_ID,
            shadowService.lastForegroundNotificationId
        )
        assertNotNull(shadowService.lastForegroundNotification)
        assertFalse(shadowService.isForegroundStopped)

        service.onStartCommand(
            Intent(app, SnirectVpnService::class.java).setAction(SnirectVpnService.ACTION_PAUSE),
            0,
            2
        )
        assertTrue(waitUntil { shadowService.isForegroundStopped })
        assertNull(shadowNm.getNotification(VpnNotificationHelper.PAUSED_NOTIFICATION_ID))
        controller.destroy()
    }

    @Test
    fun onCreate_debugBuildRegistersDebugReceiverWithoutSecurityException() {
        assertTrue(BuildConfig.DEBUG)
        val controller = Robolectric.buildService(SnirectVpnService::class.java).create()
        try {
            val debugWrapper = Shadows.shadowOf(app).registeredReceivers.firstOrNull { wrapper ->
                wrapper.intentFilter.hasAction("com.xihale.snirect.debug.AUTO_EXCLUDE")
            }
            assertNotNull("Expected debug AUTO_EXCLUDE receiver to be registered", debugWrapper)
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun setupVpn_performsSingleAtomicDataStoreRead() {
        val countingStore = CountingDataStore(app.dataStore)
        val previousProvider = SnirectVpnService.repositoryProvider
        SnirectVpnService.repositoryProvider = { ConfigRepository(countingStore) }
        val controller = Robolectric.buildService(SnirectVpnService::class.java).create()
        try {
            val service = controller.get()
            countingStore.readCount.set(0)
            runBlocking {
                // In Robolectric, VpnService.Builder.addAddress / establish may throw after config loading;
                // we only care that setupVpn() performed exactly one atomic DataStore read.
                try {
                    service.setupVpn()
                } catch (_: Throwable) {
                    // Expected under Robolectric without a real TUN fd.
                }
            }
            assertEquals(1, countingStore.readCount.get())
        } finally {
            controller.destroy()
            SnirectVpnService.repositoryProvider = previousProvider
        }
    }

    private fun waitUntil(timeoutMs: Long = 2_000L, predicate: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (predicate()) return true
            Thread.sleep(20L)
        }
        return predicate()
    }
}
