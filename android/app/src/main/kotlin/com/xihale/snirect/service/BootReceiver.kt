package com.xihale.snirect.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast
import com.xihale.snirect.R
import com.xihale.snirect.data.repository.ConfigRepository
import com.xihale.snirect.ktlib.SnirectClient
import com.xihale.snirect.util.AppLogger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {

    companion object {
        internal var clientProvider: (Context) -> SnirectClient = { SnirectClient.from(it) }
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) {
            return
        }
        AppLogger.i("BootReceiver: Received ${intent.action}")
        AppLogger.init(context.applicationContext)
        val snirectClient = clientProvider(context)
        val repository = ConfigRepository(context)

        // goAsync() keeps the receiver alive while the cert check (suspend IO:
        // possible RSA keygen on first run) runs off the critical path.
        val pendingResult = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.Main).launch {
            try {
                val shouldActivate = repository.activateOnBoot.first()
                if (shouldActivate) {
                    val skipCheck = repository.skipCertCheck.first()
                    if (!skipCheck && !snirectClient.isCaCertificateInstalled()) {
                        AppLogger.w("BootReceiver: Auto-start blocked - CA certificate not installed")
                        Toast.makeText(
                            context,
                            context.getString(R.string.toast_boot_auto_start_blocked),
                            Toast.LENGTH_LONG
                        ).show()
                        return@launch
                    }

                    val runMode = repository.runMode.first()
                    AppLogger.i("BootReceiver: Auto-starting service in mode=$runMode")
                    try {
                        SnirectServiceController.startServiceForMode(context, runMode)
                    } catch (e: IllegalStateException) {
                        AppLogger.w(
                            "BootReceiver: Failed to start service in mode=$runMode " +
                                "(${e::class.java.simpleName}: ${e.message})"
                        )
                    } catch (e: SecurityException) {
                        AppLogger.w(
                            "BootReceiver: Failed to start service in mode=$runMode " +
                                "(${e::class.java.simpleName}: ${e.message})"
                        )
                    }
                } else {
                    AppLogger.i("BootReceiver: Auto-start on boot is disabled")
                }
            } finally {
                pendingResult?.finish()
            }
        }
    }
}
