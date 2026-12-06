package io.github.x0x0segfault.farero

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.util.Log
import io.github.x0x0segfault.farero.collect.Logging
import io.github.x0x0segfault.farero.collect.NetworkLogMapper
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

    override fun onSecurityLogsAvailable(context: Context, intent: Intent) {
        val events = runCatching { dpm(context).retrieveSecurityLogs(admin(context)) }
            .getOrElse { Log.w(TAG, "retrieveSecurityLogs denied", it); return } ?: return

        val deviceId = DeviceId.get(context)
        val mapped = events.mapNotNull { SecurityLogMapper.map(it, deviceId, COLLECTOR_VERSION) }
        Log.i(TAG, "Security logs available: ${events.size} raw, ${mapped.size} normalized")

        // The callback must return quickly: hand the mapped events to a WorkManager job
        // that persists them to the encrypted store, runs the on-device matcher and
        // enqueues forwarding. No work is done inline here.
        Work.enqueueCollect(context, mapped)
        // After a restart, read the log from just before it (the scan does this once per boot).
        if (mapped.any { it.tag == "OS_STARTUP" }) Work.scanNow(context)
    }

    override fun onNetworkLogsAvailable(context: Context, intent: Intent, batchToken: Long, networkLogsCount: Int) {
        // Null when the batch expired or logging was turned off: wait for the next batch.
        val events = runCatching { dpm(context).retrieveNetworkLogs(admin(context), batchToken) }
            .getOrElse { Log.w(TAG, "retrieveNetworkLogs denied", it); return } ?: return
        val deviceId = DeviceId.get(context)
        val mapped = events.mapNotNull { NetworkLogMapper.map(it, deviceId, COLLECTOR_VERSION) }
        Log.i(TAG, "Network logs available: ${events.size} raw, ${mapped.size} normalized")
        Work.enqueueCollect(context, mapped)
    }

    private fun dpm(c: Context) =
        c.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager

    private fun admin(c: Context) = ComponentName(c, FareroAdminReceiver::class.java)

    companion object {
        private const val TAG = "FareroAdmin"
        const val PKG = "io.github.x0x0segfault.farero"
        /** Pins the farero-detect rule/model version this build was generated against. */
        const val COLLECTOR_VERSION = "0.1.0"
    }
}
