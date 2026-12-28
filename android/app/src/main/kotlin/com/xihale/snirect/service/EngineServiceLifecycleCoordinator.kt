package com.xihale.snirect.service

import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.util.AppLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/**
 * Shared engine lifecycle coordinator composed by [SnirectVpnService] and
 * [SnirectProxyService]. Owns engine-state observation, idempotent teardown,
 * atomic single-lock deferred restarts, post-`stopSelf` race recovery, and the
 * `onDestroy` [NonCancellable] engine-stop guard.
 */
internal class EngineServiceLifecycleCoordinator(
    private val serviceName: String,
    private val engineState: () -> StateFlow<EngineState>,
    private val stopEngine: suspend () -> Unit,
    private val onStart: suspend (markRunning: () -> Unit) -> Unit,
    private val onBeforeStart: () -> Unit = {},
    private val onStartFailed: (Exception) -> Unit = {},
    private val onBeforeStopEngine: () -> Unit = {},
    private val onAfterStopEngine: () -> Unit = {},
    private val onTeardownDecisionLocked: (willRestart: Boolean) -> Unit = {},
    private val onGoingIdle: () -> Unit = {},
    private val stopSelfWithId: (Int) -> Unit,
    private val onPostStopSelfRestart: () -> Unit = {},
    private val onAfterDestroy: () -> Unit = {},
    private val logInfo: (String) -> Unit = { AppLogger.i(it) },
    private val logError: (String, Throwable?) -> Unit = { msg, err -> AppLogger.e(msg, err) },
    private val stopErrorMessage: String = "Stop Core Error",
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    val serviceScope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher)
) {
    enum class StartRequestResult {
        STARTED,
        DEFERRED,
        ALREADY_RUNNING,
        DESTROYED
    }

    private val lifecycleLock = Any()

    @Volatile
    var isRunning: Boolean = false
        private set

    @Volatile
    var isDestroyed: Boolean = false
        private set

    // Latest delivered startId. stopSelf(id) only stops the service when id
    // is still the most recent delivery, so a START that arrives anywhere
    // during the teardown automatically neutralizes our stopSelf — the
    // service (and its coroutine scope) survives for the restart.
    @Volatile
    private var lastStartId: Int = 0

    // A START that arrived while a teardown was still unwinding. Set under
    // lifecycleLock; cleared when a new teardown starts, and preserved if a
    // duplicate teardown trigger arrives while teardownJob is already active.
    private var deferredStart: Boolean = false
    private var teardownJob: Job? = null
    private var startJob: Job? = null

    fun recordStartId(startId: Int) {
        lastStartId = startId
    }

    fun <T> withLifecycleLock(block: () -> T): T = synchronized(lifecycleLock, block)

    /**
     * Reacts to runtime engine death via ktlib's engine state flow (the
     * single source of truth, mirrored to the UI by VpnStatusManager).
     */
    fun observeEngineState(): Job = serviceScope.launch {
        // StateFlow replays the current value to a new collector. A leftover
        // Stopped/Failed from a previous service instance must not tear
        // this one down — that raced a fresh START and closed its TUN.
        var first = true
        engineState().collect { state ->
            if (isDestroyed) return@collect
            if (first) {
                first = false
                when (state) {
                    is EngineState.Stopped, EngineState.Idle, is EngineState.Failed -> return@collect
                    else -> Unit
                }
            }
            when (state) {
                is EngineState.Failed -> {
                    // Startup failure or runtime death; VpnStatusManager
                    // already holds the terminal FAILED:<reason>.
                    // The engine is already dead — tear down without calling
                    // stopEngine again.
                    beginTeardown(callStopEngine = false)
                }

                is EngineState.Stopped -> {
                    // Only tear down a session this instance actually
                    // started. A late Stopped from the previous generation
                    // (or the StateFlow replay) must not tear down a new session.
                    val activeStart = synchronized(lifecycleLock) { startJob?.isActive == true }
                    if (isRunning || activeStart) {
                        beginTeardown(callStopEngine = false)
                    }
                }

                else -> Unit
            }
        }
    }

    fun requestStart(): StartRequestResult {
        val shouldStart = synchronized(lifecycleLock) {
            if (isDestroyed) return StartRequestResult.DESTROYED
            if (isRunning) return StartRequestResult.ALREADY_RUNNING
            if (teardownJob?.isActive == true) {
                deferredStart = true
                false
            } else {
                true
            }
        }
        return if (shouldStart) {
            launchStart()
            StartRequestResult.STARTED
        } else {
            logInfo("$serviceName: Teardown in progress, restart deferred")
            StartRequestResult.DEFERRED
        }
    }

    /**
     * Atomically launches teardown (if not already active) and marks
     * [deferredStart] in the same [lifecycleLock] critical section so the
     * teardown tail cannot observe `deferredStart == false` and drop the restart.
     */
    fun requestRestart() {
        synchronized(lifecycleLock) {
            if (isDestroyed) return
            beginTeardownLocked(callStopEngine = true)
            deferredStart = true
        }
    }

    /**
     * Idempotent teardown: only one teardown job runs at a time. Never call
     * stopEngine for an engine that already died (the [observeEngineState]
     * collector passes [callStopEngine] = false for that case). When a teardown
     * job is already active, duplicate teardown triggers are ignored without
     * clearing a pending [deferredStart].
     */
    fun beginTeardown(callStopEngine: Boolean) {
        synchronized(lifecycleLock) {
            beginTeardownLocked(callStopEngine)
        }
    }

    /**
     * Marks the coordinator destroyed, runs service-specific pre-destroy
     * cleanup, stops a live engine on a [NonCancellable] IO coroutine if no
     * teardown or start job owns it, cancels [serviceScope], and runs
     * post-destroy cleanup.
     */
    fun onDestroy(beforeEngineStopCheck: () -> Unit = {}) {
        isDestroyed = true
        beforeEngineStopCheck()
        val engineAlive = engineState().value.let {
            it is EngineState.Starting || it is EngineState.Running
        }
        // Never call the process-global stopEngine from onDestroy if a
        // teardown or start job already owns it — a late stopEngine here can
        // kill a START that just reused this process.
        val shouldStopEngine = synchronized(lifecycleLock) {
            teardownJob?.isActive != true && startJob?.isActive != true && engineAlive
        }
        if (shouldStopEngine) {
            serviceScope.launch(NonCancellable + ioDispatcher) {
                try {
                    stopEngine()
                } catch (e: Exception) {
                    logError(stopErrorMessage, e)
                }
            }
        }
        serviceScope.cancel()
        onAfterDestroy()
    }

    private fun beginTeardownLocked(callStopEngine: Boolean) {
        // A Stopped/Failed event arriving while a teardown is already
        // running must NOT wipe a START the user issued in the meantime.
        if (teardownJob?.isActive == true) return
        deferredStart = false
        teardownJob = serviceScope.launch { runTeardown(callStopEngine) }
    }

    private fun launchStart() {
        if (isDestroyed) return
        onBeforeStart()
        synchronized(lifecycleLock) {
            if (isDestroyed) return
            startJob?.cancel()
            startJob = serviceScope.launch {
                try {
                    onStart { isRunning = true }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    onStartFailed(e)
                    beginTeardown(callStopEngine = true)
                }
            }
        }
    }

    private suspend fun runTeardown(callStopEngine: Boolean) {
        isRunning = false
        onBeforeStopEngine()
        synchronized(lifecycleLock) {
            startJob?.cancel()
            startJob = null
        }
        if (callStopEngine) {
            try {
                stopEngine()
            } catch (e: Exception) {
                logError(stopErrorMessage, e)
            }
        }
        onAfterStopEngine()

        // Decide LAST, after every slow step, so a START that landed anywhere
        // during the unwind is seen. Capturing lastStartId inside the same
        // lock pairs with onStartCommand: any START delivered from here on
        // has a newer id, which neutralizes stopSelf(id) below — the service
        // and its scope survive, so the post-stopSelf restart is safe (no
        // JobCancellationException).
        val (restart, stopId) = synchronized(lifecycleLock) {
            val wants = deferredStart && !isDestroyed
            onTeardownDecisionLocked(wants)
            deferredStart = false
            wants to lastStartId
        }
        if (restart) {
            logInfo("$serviceName: Restarting (START/RESTART arrived during teardown)")
            launchStart()
            return
        }

        onGoingIdle()
        stopSelfWithId(stopId)

        // If a START interleaved between the decision above and stopSelf(),
        // its newer startId voided the stop, so this scope is alive: a direct
        // launchStart is safe here.
        if (synchronized(lifecycleLock) {
                val wants = deferredStart && !isDestroyed
                deferredStart = false
                wants
            }
        ) {
            logInfo("$serviceName: START raced teardown tail, restarting")
            onPostStopSelfRestart()
            launchStart()
        }
    }
}
