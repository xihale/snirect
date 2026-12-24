package com.xihale.snirect.service

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import com.xihale.snirect.MainActivity
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.util.AppLogger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch

class SnirectTileService : TileService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var statusCollectorJob: Job? = null
    private var modeCollectorJob: Job? = null
    @Volatile
    private var savedRunMode: String = ConfigRepository.MODE_VPN

    override fun onCreate() {
        super.onCreate()
        AppLogger.init(applicationContext)
    }

    override fun onStartListening() {
        super.onStartListening()
        AppLogger.d("Tile: onStartListening")

        VpnStatusManager.attach(SnirectClient.from(applicationContext))
        statusCollectorJob?.cancel()
        statusCollectorJob = VpnStatusManager.uiState
            .onEach { refreshTile() }
            .launchIn(serviceScope)
        modeCollectorJob?.cancel()
        modeCollectorJob = ConfigRepository(applicationContext).runMode
            .onEach { savedRunMode = it }
            .launchIn(serviceScope)
        refreshTile()
    }

    override fun onStopListening() {
        statusCollectorJob?.cancel()
        statusCollectorJob = null
        modeCollectorJob?.cancel()
        modeCollectorJob = null
        super.onStopListening()
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        // unlockAndRun keeps the privileged window until the runnable
        // finishes, including after the user unlocks the device.
        unlockAndRun { handleClick() }
    }

    private fun handleClick() {
        val state = VpnStatusManager.uiState.value
        AppLogger.i("Tile: onClick state=$state")

        // A toggle: connecting or connected stops; Stopping is ignored while
        // teardown closes the TUN; Disconnected and Failed start a fresh session.
        when (state) {
            VpnUiState.Starting,
            VpnUiState.Running -> stopFromTile()
            VpnUiState.Stopping -> Unit
            VpnUiState.Disconnected,
            is VpnUiState.Failed -> startFromTile()
        }
    }

    private fun stopFromTile() {
        val stopMode = SnirectServiceController.resolveStopMode(savedRunMode)
        VpnStatusManager.onStopping()
        refreshTile()
        sendServiceStop(stopMode)
    }

    private fun startFromTile() {
        val mode = savedRunMode
        if (!SnirectServiceController.isProxyMode(mode)) {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                // Consent has to run in an activity; after grant, MainActivity
                // continues the start. The tile itself cannot collect the result.
                collapseToActivity(
                    Intent(this, MainActivity::class.java).apply {
                        action = Intent.ACTION_MAIN
                        addCategory(Intent.CATEGORY_LAUNCHER)
                        putExtra(MainActivity.EXTRA_START_FROM_TILE, true)
                    }
                )
                return
            }
        }

        VpnStatusManager.onStarting(mode)
        refreshTile()
        // Must stay inside onClick/unlockAndRun. startService after a
        // suspend (cert scan, DataStore) is already in the cached state
        // and Android rejects it — the tile then "does nothing".
        if (!sendServiceStart(mode)) {
            VpnStatusManager.onDisconnected()
            refreshTile()
            return
        }

        serviceScope.launch {
            val skipCheck = ConfigRepository(applicationContext).skipCertCheck.first()
            if (skipCheck) return@launch
            val installed = runCatching {
                SnirectClient.from(applicationContext).isCaCertificateInstalled()
            }.getOrDefault(false)
            if (installed) return@launch
            AppLogger.w("Tile: start blocked — CA certificate not installed")
            Toast.makeText(
                applicationContext,
                getString(R.string.toast_cert_install_required),
                Toast.LENGTH_LONG
            ).show()
            stopFromTile()
        }
    }

    private fun sendServiceStart(mode: String): Boolean =
        try {
            SnirectServiceController.startServiceForMode(this, mode)
            true
        } catch (e: Exception) {
            AppLogger.e("Tile: startService($mode) failed", e)
            Toast.makeText(
                applicationContext,
                getString(R.string.toast_error, e.message ?: mode),
                Toast.LENGTH_SHORT
            ).show()
            false
        }

    private fun sendServiceStop(mode: String): Boolean =
        try {
            SnirectServiceController.stopServiceForMode(this, mode)
            true
        } catch (e: Exception) {
            AppLogger.e("Tile: stopService($mode) failed", e)
            Toast.makeText(
                applicationContext,
                getString(R.string.toast_error, e.message ?: mode),
                Toast.LENGTH_SHORT
            ).show()
            false
        }

    private fun collapseToActivity(intent: Intent) {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                this,
                TILE_ACTIVITY_REQUEST,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val state = VpnStatusManager.uiState.value
        tile.state = when (state) {
            VpnUiState.Starting,
            VpnUiState.Running -> Tile.STATE_ACTIVE
            VpnUiState.Disconnected,
            VpnUiState.Stopping,
            is VpnUiState.Failed -> Tile.STATE_INACTIVE
        }
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (state) {
                VpnUiState.Starting -> getString(R.string.vpn_status_starting)
                VpnUiState.Stopping -> getString(R.string.vpn_status_stopping)
                VpnUiState.Running -> getString(R.string.vpn_status_running)
                VpnUiState.Disconnected,
                is VpnUiState.Failed -> ""
            }
        }
        tile.icon = Icon.createWithResource(this, R.drawable.ic_qs_snirect)
        tile.updateTile()
    }

    companion object {
        private const val TILE_ACTIVITY_REQUEST = 1
    }
}
