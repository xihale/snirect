package com.xihale.snirect.service

import com.xihale.snirect.ktlib.EngineState
import com.xihale.snirect.ktlib.SnirectClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.update

/**
 * Single UI-facing state machine for the Android VPN lifecycle.
 *
 * [Failed] is terminal with respect to teardown updates ([Disconnected] and
 * [EngineState.Stopped] never overwrite it); only a new [Starting] intent or
 * explicit user dismissal ([VpnStatusManager.dismissFailure]) clears it.
 */
sealed interface VpnUiState {
    data object Disconnected : VpnUiState
    data object Starting : VpnUiState
    data object Running : VpnUiState
    data object Stopping : VpnUiState
    data class Failed(val reason: String) : VpnUiState
}

/**
 * Bridges ktlib's [EngineState] (the single source of truth) into the app-wide
 * [VpnUiState] collected by MainActivity/ViewModel, HomeScreen, and the Quick
 * Settings tile.
 *
 * App-level intents ([onStarting], [onStopping], [onDisconnected], [onFailed],
 * [dismissFailure], and [updateStatus]) cover transient transitions around
 * service start/stop and local TUN/JNI errors; engine-derived states always win.
 */
object VpnStatusManager {
    private val _uiState = MutableStateFlow<VpnUiState>(VpnUiState.Disconnected)
    val uiState: StateFlow<VpnUiState> = _uiState.asStateFlow()

    private val _hasPendingChanges = MutableStateFlow(false)
    val hasPendingChanges = _hasPendingChanges.asStateFlow()

    private val scope by lazy { CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate) }
    private var attached = false

    /**
     * Starts mirroring [client]'s engine state. Idempotent; call from any
     * long-lived entry point (ViewModel init, VPN service onCreate, tile).
     */
    fun attach(client: SnirectClient) {
        synchronized(this) {
            if (attached) return
            attached = true
        }
        client.engineState
            .onEach(::onEngineState)
            .launchIn(scope)
    }

    /** Maps a ktlib engine state onto the app-wide [VpnUiState]. */
    fun onEngineState(state: EngineState) {
        when (state) {
            EngineState.Idle -> Unit // nothing running yet; keep current app-level status
            EngineState.Starting -> onStarting()
            EngineState.Running -> onRunning()
            is EngineState.Failed -> onFailed(state.reason)
            is EngineState.Stopped -> {
                // A user-initiated stop publishes Stopping first. Do not jump
                // to Disconnected here: OnEngineStopped can fire while the
                // service is still closing the TUN / stopSelf-ing, and the
                // UI would re-enable Connect on a half-torn-down session.
                // runTeardown publishes Disconnected when a new start is safe.
                // Likewise, a terminal Failed state must survive teardown.
                _uiState.update { current ->
                    when (current) {
                        VpnUiState.Stopping,
                        is VpnUiState.Failed -> current
                        else -> VpnUiState.Disconnected
                    }
                }
                if (_uiState.value == VpnUiState.Disconnected) clearPendingChanges()
            }
        }
    }

    fun markPendingChanges() {
        if (_uiState.value is VpnUiState.Running) {
            _hasPendingChanges.value = true
        }
    }

    fun clearPendingChanges() {
        _hasPendingChanges.value = false
    }

    fun onStarting() {
        clearPendingChanges()
        _uiState.value = VpnUiState.Starting
    }

    fun onRunning() {
        _uiState.value = VpnUiState.Running
    }

    fun onStopping() {
        clearPendingChanges()
        _uiState.update { current ->
            if (current is VpnUiState.Failed) current else VpnUiState.Stopping
        }
    }

    fun onDisconnected() {
        clearPendingChanges()
        _uiState.update { current ->
            if (current is VpnUiState.Failed) current else VpnUiState.Disconnected
        }
    }

    fun onFailed(reason: String) {
        clearPendingChanges()
        _uiState.value = VpnUiState.Failed(reason)
    }

    /** Clears a displayed [VpnUiState.Failed] banner back to [VpnUiState.Disconnected]. */
    fun dismissFailure() {
        _uiState.update { current ->
            if (current is VpnUiState.Failed) VpnUiState.Disconnected else current
        }
    }

    fun updateStatus(running: Boolean, text: String) {
        when {
            text.startsWith("FAILED:") -> {
                clearPendingChanges()
                onFailed(text.removePrefix("FAILED:"))
            }
            text == "STARTING" -> {
                clearPendingChanges()
                onStarting()
            }
            text == "STOPPING" -> {
                clearPendingChanges()
                onStopping()
            }
            running || text == "ACTIVE" -> onRunning()
            else -> {
                clearPendingChanges()
                onDisconnected()
            }
        }
    }

    internal fun resetForTest() {
        synchronized(this) {
            attached = false
        }
        _uiState.value = VpnUiState.Disconnected
        _hasPendingChanges.value = false
    }
}
