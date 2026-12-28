package com.xihale.snirect.service

import com.xihale.snirect.ktlib.EngineState
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class EngineServiceLifecycleCoordinatorTest {

    @Test
    fun observeEngineState_ignoresInitialReplayOfIdleStoppedAndFailed() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        listOf(
            EngineState.Idle,
            EngineState.Stopped("previous stop"),
            EngineState.Failed("previous failure")
        ).forEach { initialState ->
            val flow = MutableStateFlow(initialState)
            val goingIdleCount = AtomicInteger(0)
            val stopSelfIds = mutableListOf<Int>()
            val coordinator = EngineServiceLifecycleCoordinator(
                serviceName = "Test Service",
                engineState = { flow },
                stopEngine = {},
                onStart = { markRunning -> markRunning() },
                onGoingIdle = { goingIdleCount.incrementAndGet() },
                stopSelfWithId = { stopSelfIds.add(it) },
                logInfo = {},
                logError = { _, _ -> },
                ioDispatcher = dispatcher,
                serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
            )

            coordinator.observeEngineState()
            advanceUntilIdle()

            assertEquals("Replay of $initialState must not tear down", 0, goingIdleCount.get())
            assertTrue("Replay of $initialState must not call stopSelf", stopSelfIds.isEmpty())
            coordinator.onDestroy()
            advanceUntilIdle()
        }
    }

    @Test
    fun observeEngineState_tearsDownOnSubsequentFailureAndRunningStopWithoutCallingStopEngine() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val flow = MutableStateFlow<EngineState>(EngineState.Idle)
        val stopEngineCount = AtomicInteger(0)
        val goingIdleCount = AtomicInteger(0)
        val stopSelfIds = mutableListOf<Int>()

        val coordinator = EngineServiceLifecycleCoordinator(
            serviceName = "Test Service",
            engineState = { flow },
            stopEngine = { stopEngineCount.incrementAndGet() },
            onStart = { markRunning -> markRunning() },
            onGoingIdle = { goingIdleCount.incrementAndGet() },
            stopSelfWithId = { stopSelfIds.add(it) },
            logInfo = {},
            logError = { _, _ -> },
            ioDispatcher = dispatcher,
            serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        )

        coordinator.observeEngineState()
        advanceUntilIdle()

        // Stopped while not running or starting must be ignored.
        flow.value = EngineState.Stopped("stale stop")
        advanceUntilIdle()
        assertEquals(0, goingIdleCount.get())

        // Start session and mark running.
        coordinator.recordStartId(7)
        assertEquals(EngineServiceLifecycleCoordinator.StartRequestResult.STARTED, coordinator.requestStart())
        advanceUntilIdle()
        assertTrue(coordinator.isRunning)

        // Engine stops unexpectedly -> tears down without calling stopEngine().
        flow.value = EngineState.Running
        advanceUntilIdle()
        flow.value = EngineState.Stopped("unexpected stop")
        advanceUntilIdle()

        assertFalse(coordinator.isRunning)
        assertEquals(0, stopEngineCount.get())
        assertEquals(1, goingIdleCount.get())
        assertEquals(listOf(7), stopSelfIds)

        // Subsequent runtime failure also tears down without calling stopEngine().
        coordinator.recordStartId(8)
        flow.value = EngineState.Failed("crash")
        advanceUntilIdle()

        assertEquals(0, stopEngineCount.get())
        assertEquals(2, goingIdleCount.get())
        assertEquals(listOf(7, 8), stopSelfIds)

        coordinator.onDestroy()
        advanceUntilIdle()
    }

    @Test
    fun requestRestart_setsDeferredStartAtomicallyAndRestartsWithoutGoingIdle() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val flow = MutableStateFlow<EngineState>(EngineState.Idle)
        val stopGate = CompletableDeferred<Unit>()
        val events = mutableListOf<String>()
        val startCount = AtomicInteger(0)

        val coordinator = EngineServiceLifecycleCoordinator(
            serviceName = "Test Service",
            engineState = { flow },
            stopEngine = {
                events.add("stopEngine:begin")
                stopGate.await()
                events.add("stopEngine:end")
            },
            onBeforeStopEngine = { events.add("beforeStop") },
            onAfterStopEngine = { events.add("afterStop") },
            onStart = { markRunning ->
                val count = startCount.incrementAndGet()
                events.add("start:$count")
                markRunning()
            },
            onGoingIdle = { events.add("goingIdle") },
            stopSelfWithId = { events.add("stopSelf:$it") },
            logInfo = {},
            logError = { _, _ -> },
            ioDispatcher = dispatcher,
            serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        )

        coordinator.recordStartId(1)
        assertEquals(EngineServiceLifecycleCoordinator.StartRequestResult.STARTED, coordinator.requestStart())
        advanceUntilIdle()
        assertTrue(coordinator.isRunning)

        coordinator.recordStartId(2)
        coordinator.requestRestart()
        advanceUntilIdle()

        assertFalse(coordinator.isRunning)
        assertEquals(listOf("start:1", "beforeStop", "stopEngine:begin"), events)

        stopGate.complete(Unit)
        advanceUntilIdle()

        assertTrue(coordinator.isRunning)
        assertEquals(2, startCount.get())
        assertEquals(
            listOf("start:1", "beforeStop", "stopEngine:begin", "stopEngine:end", "afterStop", "start:2"),
            events
        )

        coordinator.onDestroy()
        advanceUntilIdle()
    }

    @Test
    fun activeTeardown_ignoresDuplicateBeginTeardownWithoutClearingDeferredStart() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val flow = MutableStateFlow<EngineState>(EngineState.Idle)
        val stopGate = CompletableDeferred<Unit>()
        val stopEngineCalls = AtomicInteger(0)
        val startCalls = AtomicInteger(0)
        val goingIdleCalls = AtomicInteger(0)

        val coordinator = EngineServiceLifecycleCoordinator(
            serviceName = "Test Service",
            engineState = { flow },
            stopEngine = {
                stopEngineCalls.incrementAndGet()
                stopGate.await()
            },
            onStart = { markRunning ->
                startCalls.incrementAndGet()
                markRunning()
            },
            onGoingIdle = { goingIdleCalls.incrementAndGet() },
            stopSelfWithId = {},
            logInfo = {},
            logError = { _, _ -> },
            ioDispatcher = dispatcher,
            serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        )

        coordinator.recordStartId(1)
        coordinator.requestStart()
        advanceUntilIdle()
        assertEquals(1, startCalls.get())

        // Start teardown, then queue a deferred START while teardown is unwinding.
        coordinator.beginTeardown(callStopEngine = true)
        advanceUntilIdle()
        assertEquals(EngineServiceLifecycleCoordinator.StartRequestResult.DEFERRED, coordinator.requestStart())

        // Duplicate teardown triggers (e.g. engine Stopped/Failed during teardown) must NOT clear deferredStart.
        coordinator.beginTeardown(callStopEngine = false)
        coordinator.beginTeardown(callStopEngine = true)

        stopGate.complete(Unit)
        advanceUntilIdle()

        assertEquals(1, stopEngineCalls.get())
        assertEquals(2, startCalls.get())
        assertEquals(0, goingIdleCalls.get())
        assertTrue(coordinator.isRunning)

        coordinator.onDestroy()
        advanceUntilIdle()
    }

    @Test
    fun postStopSelfRace_restartsAndCallsPostStopSelfHook() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val flow = MutableStateFlow<EngineState>(EngineState.Idle)
        val events = mutableListOf<String>()
        val startCount = AtomicInteger(0)
        lateinit var coordinator: EngineServiceLifecycleCoordinator

        coordinator = EngineServiceLifecycleCoordinator(
            serviceName = "Test Service",
            engineState = { flow },
            stopEngine = { events.add("stopEngine") },
            onStart = { markRunning ->
                val count = startCount.incrementAndGet()
                events.add("start:$count")
                markRunning()
            },
            onGoingIdle = { events.add("goingIdle") },
            stopSelfWithId = { stopId ->
                events.add("stopSelf:$stopId")
                // Simulate a START arriving between the teardown decision and stopSelf(stopId).
                coordinator.recordStartId(stopId + 1)
                val result = coordinator.requestStart()
                events.add("raceStart:$result")
            },
            onPostStopSelfRestart = { events.add("postStopSelfRestart") },
            logInfo = {},
            logError = { _, _ -> },
            ioDispatcher = dispatcher,
            serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        )

        coordinator.recordStartId(10)
        coordinator.requestStart()
        advanceUntilIdle()
        assertTrue(coordinator.isRunning)

        coordinator.beginTeardown(callStopEngine = true)
        advanceUntilIdle()

        assertTrue(coordinator.isRunning)
        assertEquals(2, startCount.get())
        assertEquals(
            listOf(
                "start:1",
                "stopEngine",
                "goingIdle",
                "stopSelf:10",
                "raceStart:DEFERRED",
                "postStopSelfRestart",
                "start:2"
            ),
            events
        )

        coordinator.onDestroy()
        advanceUntilIdle()
    }

    @Test
    fun onDestroy_stopsLiveEngineOnlyWhenNoTeardownOrStartJobIsActive() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)

        // Case 1: Live Running engine with no active teardown/start job -> runs pre-destroy cleanup then stopEngine().
        val events = mutableListOf<String>()
        val runningFlow = MutableStateFlow<EngineState>(EngineState.Running)
        val liveCoordinator = EngineServiceLifecycleCoordinator(
            serviceName = "Test Service",
            engineState = { runningFlow },
            stopEngine = { events.add("stopEngine") },
            onStart = {},
            stopSelfWithId = {},
            onAfterDestroy = { events.add("afterDestroy") },
            logInfo = {},
            logError = { _, _ -> },
            ioDispatcher = dispatcher,
            serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        )
        liveCoordinator.onDestroy {
            events.add("preDestroy")
        }
        advanceUntilIdle()
        assertTrue(liveCoordinator.isDestroyed)
        assertEquals(listOf("preDestroy", "afterDestroy", "stopEngine"), events)

        // Case 2: Live Starting engine with active startJob -> skips onDestroy stopEngine().
        val startGate = CompletableDeferred<Unit>()
        val startStopCount = AtomicInteger(0)
        val startingCoordinator = EngineServiceLifecycleCoordinator(
            serviceName = "Test Service",
            engineState = { MutableStateFlow(EngineState.Starting) },
            stopEngine = { startStopCount.incrementAndGet() },
            onStart = { startGate.await() },
            stopSelfWithId = {},
            logInfo = {},
            logError = { _, _ -> },
            ioDispatcher = dispatcher,
            serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        )
        startingCoordinator.requestStart()
        advanceUntilIdle()
        startingCoordinator.onDestroy()
        advanceUntilIdle()
        assertEquals(0, startStopCount.get())

        // Case 3: Active teardownJob -> skips onDestroy stopEngine() (only teardown calls it).
        val teardownGate = CompletableDeferred<Unit>()
        val teardownStopCount = AtomicInteger(0)
        val tearingDownCoordinator = EngineServiceLifecycleCoordinator(
            serviceName = "Test Service",
            engineState = { MutableStateFlow(EngineState.Running) },
            stopEngine = {
                teardownStopCount.incrementAndGet()
                teardownGate.await()
            },
            onStart = {},
            stopSelfWithId = {},
            logInfo = {},
            logError = { _, _ -> },
            ioDispatcher = dispatcher,
            serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
        )
        tearingDownCoordinator.beginTeardown(callStopEngine = true)
        advanceUntilIdle()
        tearingDownCoordinator.onDestroy()
        advanceUntilIdle()
        assertEquals(1, teardownStopCount.get())

        // Case 4: Idle / Stopped / Failed engine -> skips onDestroy stopEngine().
        listOf(EngineState.Idle, EngineState.Stopped("done"), EngineState.Failed("err")).forEach { terminal ->
            val terminalStopCount = AtomicInteger(0)
            val coordinator = EngineServiceLifecycleCoordinator(
                serviceName = "Test Service",
                engineState = { MutableStateFlow(terminal) },
                stopEngine = { terminalStopCount.incrementAndGet() },
                onStart = {},
                stopSelfWithId = {},
                logInfo = {},
                logError = { _, _ -> },
                ioDispatcher = dispatcher,
                serviceScope = CoroutineScope(SupervisorJob() + dispatcher)
            )
            coordinator.onDestroy()
            advanceUntilIdle()
            assertEquals("Expected no stopEngine for $terminal", 0, terminalStopCount.get())
        }
    }
}
