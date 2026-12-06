package io.github.x0x0segfault.farero

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.util.Log
import io.github.x0x0segfault.farero.collect.Logging
import io.github.x0x0segfault.farero.collect.LogIntake
import io.github.x0x0segfault.farero.work.Work

/**
 * The Device Owner receiver. Being Device Owner is what lets the app read security logs;
 * there is no runtime permission for it. Set once on a device with no accounts:
 *
 *   adb shell dpm set-device-owner io.github.x0x0segfault.farero/.FareroAdminReceiver
 */
class FareroAdminReceiver : DeviceAdminReceiver() {

    override fun onEnabled(context: Context, intent: Intent) {
        val dpm = dpm(context)
        if (dpm.isDeviceOwnerApp(context.packageName)) {
            val state = Logging.apply(context)
            Log.i(TAG, "Logging: security=${state.securityLog} network=${state.networkLog}")
            Work.schedulePeriodicScan(context)
            Work.scanNow(context)
        } else {
            Log.w(TAG, "Not device owner; security logging unavailable. " +
                "Run: adb shell dpm set-device-owner $PKG/.FareroAdminReceiver")
        }
    }

    override fun onSecurityLogsAvailable(context: Context, intent: Intent) =
        LogIntake.securityLogsAvailable(context)

    override fun onNetworkLogsAvailable(context: Context, intent: Intent, batchToken: Long, networkLogsCount: Int) =
        LogIntake.networkLogsAvailable(context, batchToken)

    private fun dpm(c: Context) =
        c.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager

    companion object {
        private const val TAG = "FareroAdmin"
        const val PKG = "io.github.x0x0segfault.farero"
        /** Pins the farero-detect rule/model version this build was generated against. */
        const val COLLECTOR_VERSION = "0.1.0"
    }
}
