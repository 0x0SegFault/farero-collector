// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.app.admin.DevicePolicyManager
import android.app.admin.NetworkEvent
import android.app.admin.SecurityLog
import android.content.Context
import android.util.Log
import io.github.x0x0segfault.farero.DeviceId
import io.github.x0x0segfault.farero.FareroAdminReceiver
import io.github.x0x0segfault.farero.SecurityLogMapper
import io.github.x0x0segfault.farero.work.Work

/**
 * Takes a batch of security or network log events, as device owner or as a delegate. The
 * receivers must return quickly, so the mapped events go to a WorkManager job that stores
 * them, runs the rules and forwards them.
 */
object LogIntake {
    private const val TAG = "FareroIntake"

    /** Reads the security log batch that Android says is ready, and queues it. */
    fun securityLogsAvailable(context: Context) {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val events = runCatching { dpm.retrieveSecurityLogs(Access.admin(context)) }
            .getOrElse { Log.w(TAG, "retrieveSecurityLogs denied", it); return } ?: return
        security(context, events)
    }

    fun security(context: Context, events: List<SecurityLog.SecurityEvent>) {
        val deviceId = DeviceId.get(context)
        val mapped = events.mapNotNull { SecurityLogMapper.map(it, deviceId, FareroAdminReceiver.COLLECTOR_VERSION) }
        Log.i(TAG, "Security logs: ${events.size} raw, ${mapped.size} normalized")
        Work.enqueueCollect(context, mapped)
        // After a restart, read the log from just before it (the scan does this once per boot).
        if (mapped.any { it.tag == "OS_STARTUP" }) Work.scanNow(context)
    }

    /** Reads a network log batch. Null when the batch expired or logging was turned off. */
    fun networkLogsAvailable(context: Context, batchToken: Long) {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val events: List<NetworkEvent> = runCatching { dpm.retrieveNetworkLogs(Access.admin(context), batchToken) }
            .getOrElse { Log.w(TAG, "retrieveNetworkLogs denied", it); return } ?: return
        val deviceId = DeviceId.get(context)
        val mapped = events.mapNotNull { NetworkLogMapper.map(it, deviceId, FareroAdminReceiver.COLLECTOR_VERSION) }
        Log.i(TAG, "Network logs: ${events.size} raw, ${mapped.size} normalized")
        Work.enqueueCollect(context, mapped)
    }
}
