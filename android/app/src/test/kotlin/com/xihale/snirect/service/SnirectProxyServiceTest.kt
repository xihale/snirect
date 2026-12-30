package com.xihale.snirect.service

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.os.PowerManager
import androidx.datastore.preferences.core.edit
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.data.repository.CountingDataStore
import com.xihale.snirect.data.repository.dataStore
import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.ktlib.SnirectEngineConfig
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.mock
import org.mockito.Mockito.mockingDetails
import org.mockito.Mockito.`when`
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowSystemClock

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SnirectProxyServiceTest {

    private lateinit var app: Application
    private lateinit var mockClient: SnirectClient
    private lateinit var connectivityManager: ConnectivityManager
    private lateinit var powerManager: PowerManager

    private val networkChangeCount = AtomicInteger(0)
    private val lightSleepCount = AtomicInteger(0)
    private val sleepCount = AtomicInteger(0)
    private val wakeCount = AtomicInteger(0)

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        connectivityManager = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        powerManager = app.getSystemService(Context.POWER_SERVICE) as PowerManager

        networkChangeCount.set(0)
        lightSleepCount.set(0)
        sleepCount.set(0)
        wakeCount.set(0)

        mockClient = mock(SnirectClient::class.java)
        `when`(mockClient.engineState).thenReturn(MutableStateFlow(EngineState.Idle))
        runBlocking {
            `when`(mockClient.awaitStartup(anyLong())).thenReturn(EngineState.Running)
            doAnswer {
                networkChangeCount.incrementAndGet()
                Unit
            }.`when`(mockClient).onNetworkChange()
            doAnswer {
                lightSleepCount.incrementAndGet()
                Unit
            }.`when`(mockClient).onLightSleep()
            doAnswer {
                sleepCount.incrementAndGet()
                Unit
            }.`when`(mockClient).onSleep()
            doAnswer {
                wakeCount.incrementAndGet()
                Unit
            }.`when`(mockClient).onWake()
        }

        SnirectProxyService.clientProvider = { mockClient }
        SnirectProxyService.setupProxyOverride = { "127.0.0.1:7654" }
        VpnStatusManager.resetForTest()
    }

    @After
    fun tearDown() {
        SnirectProxyService.clientProvider = { SnirectClient.from(it) }
        SnirectProxyService.setupProxyOverride = null
        VpnStatusManager.resetForTest()
    }

    @Test
    fun startProxy_registersMonitorsOnlyAfterEngineRunning() {
        val startupGate = CompletableDeferred<EngineState>()
        val startupEntered = CompletableDeferred<Unit>()
        runBlocking {
            doAnswer {
                startupEntered.complete(Unit)
                runBlocking { startupGate.await() }
            }.`when`(mockClient).awaitStartup(anyLong())
        }

        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )

            assertTrue(waitUntil { startupEntered.isCompleted })
            assertFalse(service.defaultNetworkMonitor.isRegistered)
            assertFalse(service.deviceIdleMonitor.isRegistered)

            startupGate.complete(EngineState.Running)

            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )
            assertEquals(1, Shadows.shadowOf(connectivityManager).networkCallbacks.size)
            assertNotNull(findDeviceIdleReceiver())
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun runningProxy_forwardsNetworkSleepAndWakeEvents() {
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )

            val networkCallback = Shadows.shadowOf(connectivityManager).networkCallbacks.single()
            val wifi = mock(Network::class.java)
            val cellular = mock(Network::class.java)

            // Initial onAvailable establishes the active network without triggering a reset.
            networkCallback.onAvailable(wifi)
            Thread.sleep(50L)
            assertEquals(0, networkChangeCount.get())

            networkCallback.onAvailable(cellular)
            assertTrue(waitUntil { networkChangeCount.get() == 1 })

            networkCallback.onLost(cellular)
            assertTrue(waitUntil { networkChangeCount.get() == 2 })

            val idleReceiver = findDeviceIdleReceiver()
            assertNotNull(idleReceiver)

            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(true)
            idleReceiver!!.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { sleepCount.get() == 1 })
            assertEquals(0, wakeCount.get())

            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(false)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { wakeCount.get() == 1 })
            assertEquals(1, sleepCount.get())
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun runningProxy_forwardsLightDozeAndDeepDozeTransitions() {
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )

            val wrapper = findDeviceIdleReceiverWrapper()
            assertNotNull(wrapper)
            assertTrue(wrapper!!.intentFilter.hasAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(wrapper.intentFilter.hasAction(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED))
            val idleReceiver = wrapper.broadcastReceiver

            // Active -> Light Doze invokes onLightSleep without onSleep or onWake.
            Shadows.shadowOf(powerManager).setIsDeviceLightIdleMode(true)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { lightSleepCount.get() == 1 })
            assertEquals(0, sleepCount.get())
            assertEquals(0, wakeCount.get())

            // Maintenance window (Light Doze -> Active) must not invoke onWake.
            Shadows.shadowOf(powerManager).setIsDeviceLightIdleMode(false)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED))
            Thread.sleep(50L)
            assertEquals(1, lightSleepCount.get())
            assertEquals(0, sleepCount.get())
            assertEquals(0, wakeCount.get())

            // Light Doze -> Deep Doze -> Active invokes onLightSleep, onSleep, onWake once each.
            Shadows.shadowOf(powerManager).setIsDeviceLightIdleMode(true)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_LIGHT_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { lightSleepCount.get() == 2 })

            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(true)
            Shadows.shadowOf(powerManager).setIsDeviceLightIdleMode(false)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { sleepCount.get() == 1 })
            assertEquals(0, wakeCount.get())

            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(false)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { wakeCount.get() == 1 })
            assertEquals(1, sleepCount.get())
            assertEquals(2, lightSleepCount.get())
        } finally {
            controller.destroy()
        }
    }

    @Test
    @Config(sdk = [30])
    fun runningProxy_preApi33_skipsLightDozeRegistrationAndPreservesDeepDoze() {
        Shadows.shadowOf(app).grantPermissions("${app.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )

            val wrapper = findDeviceIdleReceiverWrapper()
            assertNotNull(wrapper)
            assertTrue(wrapper!!.intentFilter.hasAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertFalse(wrapper.intentFilter.hasAction("android.os.action.DEVICE_LIGHT_IDLE_MODE_CHANGED"))

            val idleReceiver = wrapper.broadcastReceiver
            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(true)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { sleepCount.get() == 1 })

            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(false)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { wakeCount.get() == 1 })
            assertEquals(0, lightSleepCount.get())
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun runningProxy_debouncesRapidNetworkHandoverEvents() {
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )

            val networkCallback = Shadows.shadowOf(connectivityManager).networkCallbacks.single()
            val wifi = mock(Network::class.java)
            val cellular = mock(Network::class.java)

            // Initial onAvailable establishes the active network without triggering a reset.
            networkCallback.onAvailable(wifi)
            assertEquals(0, networkChangeCount.get())

            // Rapid break-before-make handover (onLost -> onAvailable) coalesces into one reset.
            networkCallback.onLost(wifi)
            networkCallback.onAvailable(cellular)

            // Debounce window (300ms) prevents immediate synchronous invocation.
            Thread.sleep(50L)
            assertEquals(0, networkChangeCount.get())

            // Single coalesced reset fires once the debounce window elapses.
            assertTrue(waitUntil { networkChangeCount.get() == 1 })

            // Confirm no duplicate second reset fires after another debounce window.
            Thread.sleep(450L)
            assertEquals(1, networkChangeCount.get())
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun runningProxy_wakeCancelsPendingDebouncedNetworkChange() {
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )

            val networkCallback = Shadows.shadowOf(connectivityManager).networkCallbacks.single()
            val idleReceiver = findDeviceIdleReceiver()
            assertNotNull(idleReceiver)

            val wifi = mock(Network::class.java)
            val cellular = mock(Network::class.java)

            // Initial onAvailable establishes the active network without triggering a reset.
            networkCallback.onAvailable(wifi)

            // Queue a debounced network change and enter Doze before the 300ms timer fires.
            networkCallback.onAvailable(cellular)
            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(true)
            idleReceiver!!.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { sleepCount.get() == 1 })

            // Wait past the 300ms debounce window; sleep must have cancelled the queued reset.
            Thread.sleep(450L)
            assertEquals(0, networkChangeCount.get())

            // Network callbacks during Doze are suppressed.
            networkCallback.onAvailable(wifi)
            Thread.sleep(450L)
            assertEquals(0, networkChangeCount.get())

            // Exit Doze to start the 2500ms post-wake cooldown window.
            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(false)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            assertTrue(waitUntil { wakeCount.get() == 1 })

            // Network callbacks within the post-wake cooldown are suppressed while updating baseline.
            networkCallback.onAvailable(cellular)
            Thread.sleep(450L)
            assertEquals(0, networkChangeCount.get())

            // Advance monotonic clock past the wake cooldown; subsequent network changes fire normally.
            ShadowSystemClock.advanceBy(Duration.ofMillis(DefaultNetworkMonitor.DEFAULT_WAKE_COOLDOWN_MS))
            networkCallback.onLost(cellular)
            assertTrue(waitUntil { networkChangeCount.get() == 1 })
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun stopProxy_unregistersMonitorsAndSuppressesLateEvents() {
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )

            val networkCallback = Shadows.shadowOf(connectivityManager).networkCallbacks.single()
            val idleReceiver = findDeviceIdleReceiver()
            assertNotNull(idleReceiver)

            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_STOP),
                0,
                2
            )
            assertTrue(
                waitUntil {
                    !service.defaultNetworkMonitor.isRegistered &&
                        !service.deviceIdleMonitor.isRegistered
                }
            )
            assertTrue(waitUntil { Shadows.shadowOf(connectivityManager).networkCallbacks.isEmpty() })
            assertEquals(null, findDeviceIdleReceiver())

            // Late callbacks after teardown must not invoke client hooks.
            networkCallback.onAvailable(mock(Network::class.java))
            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(true)
            idleReceiver!!.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))
            Shadows.shadowOf(powerManager).setIsDeviceIdleMode(false)
            idleReceiver.onReceive(app, Intent(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED))

            Thread.sleep(100L)
            assertEquals(0, networkChangeCount.get())
            assertEquals(0, sleepCount.get())
            assertEquals(0, wakeCount.get())
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun onDestroy_unregistersMonitors() {
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        service.onStartCommand(
            Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
            0,
            1
        )
        assertTrue(waitUntil { service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered })

        controller.destroy()

        assertFalse(service.defaultNetworkMonitor.isRegistered)
        assertFalse(service.deviceIdleMonitor.isRegistered)
        assertTrue(Shadows.shadowOf(connectivityManager).networkCallbacks.isEmpty())
    }

    @Test
    fun startupFailure_leavesMonitorsUnregistered() {
        runBlocking {
            `when`(mockClient.awaitStartup(anyLong())).thenReturn(EngineState.Failed("bind failed"))
        }

        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )

            assertTrue(waitUntil { Shadows.shadowOf(service).isForegroundStopped })
            assertFalse(service.defaultNetworkMonitor.isRegistered)
            assertFalse(service.deviceIdleMonitor.isRegistered)
            assertTrue(Shadows.shadowOf(connectivityManager).networkCallbacks.isEmpty())
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun restartProxy_unregistersAndReregistersMonitors() {
        val restartGate = CompletableDeferred<EngineState>()
        val startupCalls = AtomicInteger(0)
        runBlocking {
            doAnswer {
                if (startupCalls.incrementAndGet() == 1) {
                    EngineState.Running
                } else {
                    runBlocking { restartGate.await() }
                }
            }.`when`(mockClient).awaitStartup(anyLong())
        }

        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )
            val initialCallback = Shadows.shadowOf(connectivityManager).networkCallbacks.single()

            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_RESTART),
                0,
                2
            )
            assertTrue(
                waitUntil {
                    !service.defaultNetworkMonitor.isRegistered &&
                        !service.deviceIdleMonitor.isRegistered
                }
            )

            restartGate.complete(EngineState.Running)
            assertTrue(
                waitUntil {
                    service.defaultNetworkMonitor.isRegistered && service.deviceIdleMonitor.isRegistered
                }
            )

            val restartedCallback = Shadows.shadowOf(connectivityManager).networkCallbacks.single()
            assertNotSame(initialCallback, restartedCallback)

            // Initial onAvailable after re-registering is suppressed; subsequent handover notifies.
            restartedCallback.onAvailable(mock(Network::class.java))
            restartedCallback.onAvailable(mock(Network::class.java))
            assertTrue(waitUntil { networkChangeCount.get() == 1 })
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun setupProxy_performsSingleAtomicDataStoreRead() {
        val countingStore = CountingDataStore(app.dataStore)
        val previousProvider = SnirectProxyService.repositoryProvider
        SnirectProxyService.repositoryProvider = { ConfigRepository(countingStore) }
        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        try {
            val service = controller.get()
            countingStore.readCount.set(0)
            val endpoint = runBlocking { service.setupProxy() }
            assertEquals(
                "${ConfigRepository.DEFAULT_PROXY_HOST}:${ConfigRepository.DEFAULT_PROXY_PORT}",
                endpoint
            )
            assertEquals(1, countingStore.readCount.get())
        } finally {
            controller.destroy()
            SnirectProxyService.repositoryProvider = previousProvider
        }
    }

    @Test
    fun deferredStartDuringTeardown_survivesEngineStoppedEventAndRestarts() {
        val engineState = MutableStateFlow<EngineState>(EngineState.Idle)
        `when`(mockClient.engineState).thenReturn(engineState)

        val stopEntered = CompletableDeferred<Unit>()
        val stopGate = CompletableDeferred<Unit>()
        val startupCalls = AtomicInteger(0)
        runBlocking {
            doAnswer {
                startupCalls.incrementAndGet()
                engineState.value = EngineState.Running
                EngineState.Running
            }.`when`(mockClient).awaitStartup(anyLong())
            doAnswer {
                stopEntered.complete(Unit)
                runBlocking { stopGate.await() }
                Unit
            }.`when`(mockClient).stopEngine()
        }

        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(waitUntil { startupCalls.get() == 1 && service.defaultNetworkMonitor.isRegistered })

            // Begin teardown via ACTION_STOP and wait until stopEngine() is in flight.
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_STOP),
                0,
                2
            )
            assertTrue(waitUntil { stopEntered.isCompleted })

            // Queue a deferred START while teardown is active.
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                3
            )

            // Engine emits Stopped while teardown is still unwinding; must NOT clear deferredStart.
            engineState.value = EngineState.Stopped("user stop")
            Thread.sleep(50L)

            // Unblock stopEngine() and confirm the deferred START executes.
            stopGate.complete(Unit)
            assertTrue(waitUntil { startupCalls.get() == 2 && service.defaultNetworkMonitor.isRegistered })
            assertFalse(Shadows.shadowOf(service).isForegroundStopped)
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun onDestroy_stopsLiveEngineWhenNoTeardownIsActive() {
        val engineState = MutableStateFlow<EngineState>(EngineState.Running)
        `when`(mockClient.engineState).thenReturn(engineState)

        val stopCalls = AtomicInteger(0)
        runBlocking {
            doAnswer {
                stopCalls.incrementAndGet()
                Unit
            }.`when`(mockClient).stopEngine()
        }

        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        controller.destroy()

        assertTrue(waitUntil { stopCalls.get() == 1 })
    }

    @Test
    fun setupProxy_forwardsCustomRulesExcludeDomainsAndRuleUpdateUrls() {
        val customRules = """{"alter_hostname":{"github.com":"fast.github.example"}}"""
        val excludedDomains = listOf("intranet.example", "local.test")
        val ruleUpdateUrls = listOf(
            "https://rules.example.com/rules.toml",
            "https://mirror.example.com/rules.toml"
        )
        val repository = ConfigRepository(app)
        runBlocking {
            app.dataStore.edit { it.clear() }
            repository.setNameservers(listOf("https://dns.example.com/dns-query"))
            repository.setBootstrapDns(listOf("tls://9.9.9.9"))
            repository.setCheckHostname(false)
            repository.setIpv6Mode(ConfigRepository.IPV6_MODE_FULL_V6)
            repository.setLogLevel("debug")
            repository.setProxyHost(" 127.0.0.1 ")
            repository.setProxyPort(9090)
            repository.setCustomRulesJson(customRules)
            repository.setExcludeDomains(excludedDomains)
            repository.setRuleUpdateUrls(ruleUpdateUrls)
        }

        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        try {
            val service = controller.get()
            val endpoint = runBlocking { service.setupProxy() }

            assertEquals("127.0.0.1:9090", endpoint)
            val config = capturedProxyConfigs().single()
            assertEquals(listOf("https://dns.example.com/dns-query"), config.nameservers)
            assertEquals(listOf("tls://9.9.9.9"), config.bootstrapDns)
            assertFalse(config.checkHostname)
            assertTrue(config.enableIpv6)
            assertEquals("debug", config.logLevel)
            assertEquals("127.0.0.1", config.proxyAddress)
            assertEquals(9090, config.proxyPort)
            assertEquals(customRules, config.customRulesJson)
            assertEquals(excludedDomains, config.excludeDomains)
            assertEquals(ruleUpdateUrls, config.ruleUpdateUrls)
        } finally {
            controller.destroy()
            runBlocking { app.dataStore.edit { it.clear() } }
        }
    }

    @Test
    fun startAndRestartProxy_withoutOverride_forwardsRulesThroughRealSetupProxy() {
        SnirectProxyService.setupProxyOverride = null
        val initialRules = """{"hosts":{"a.example":"1.2.3.4"}}"""
        val updatedRules = """{"hosts":{"b.example":"5.6.7.8"}}"""
        val initialExcluded = listOf("skip-a.example")
        val updatedExcluded = listOf("skip-b.example")
        val initialUrls = listOf("https://rules.example.com/v1.toml")
        val updatedUrls = listOf("https://rules.example.com/v2.toml")

        val repository = ConfigRepository(app)
        runBlocking {
            app.dataStore.edit { it.clear() }
            repository.setCustomRulesJson(initialRules)
            repository.setExcludeDomains(initialExcluded)
            repository.setRuleUpdateUrls(initialUrls)
        }

        val controller = Robolectric.buildService(SnirectProxyService::class.java).create()
        val service = controller.get()
        try {
            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_START),
                0,
                1
            )
            assertTrue(waitUntil { capturedProxyConfigs().size == 1 && service.defaultNetworkMonitor.isRegistered })

            val firstConfig = capturedProxyConfigs()[0]
            assertEquals(initialRules, firstConfig.customRulesJson)
            assertEquals(initialExcluded, firstConfig.excludeDomains)
            assertEquals(initialUrls, firstConfig.ruleUpdateUrls)

            runBlocking {
                repository.setCustomRulesJson(updatedRules)
                repository.setExcludeDomains(updatedExcluded)
                repository.setRuleUpdateUrls(updatedUrls)
            }

            service.onStartCommand(
                Intent(app, SnirectProxyService::class.java).setAction(SnirectProxyService.ACTION_RESTART),
                0,
                2
            )
            assertTrue(waitUntil { capturedProxyConfigs().size == 2 && service.defaultNetworkMonitor.isRegistered })

            val restartedConfig = capturedProxyConfigs()[1]
            assertEquals(updatedRules, restartedConfig.customRulesJson)
            assertEquals(updatedExcluded, restartedConfig.excludeDomains)
            assertEquals(updatedUrls, restartedConfig.ruleUpdateUrls)
        } finally {
            controller.destroy()
            runBlocking { app.dataStore.edit { it.clear() } }
        }
    }

    private fun capturedProxyConfigs(): List<SnirectEngineConfig> = mockingDetails(mockClient).invocations
        .filter { it.method.name == "startProxyEngine" }
        .map { it.getArgument(0) }

    private fun findDeviceIdleReceiver(): BroadcastReceiver? = findDeviceIdleReceiverWrapper()?.broadcastReceiver

    private fun findDeviceIdleReceiverWrapper() = Shadows.shadowOf(app).registeredReceivers
        .firstOrNull { wrapper ->
            wrapper.intentFilter?.hasAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED) == true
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
