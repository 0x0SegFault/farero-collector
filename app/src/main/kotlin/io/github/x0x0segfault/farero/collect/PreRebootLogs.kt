// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.SystemClock
import android.util.Log
import io.github.x0x0segfault.farero.DeviceId
import io.github.x0x0segfault.farero.FareroAdminReceiver
import io.github.x0x0segfault.farero.SecurityLogMapper
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.store.PreRebootState
import kotlin.math.abs

/**
 * The security log from just before the last restart. Android keeps it, but it does not come
 * with the normal batches: events that were not read before the phone went down (for example
 * the commands just before a forced restart, and the shutdown itself) are only here. Read once
 * per boot; events already stored are dropped.
 */
object PreRebootLogs {

    fun readOnce(context: Context, store: EventStore): List<FareroEvent> {
        val bootMinute = (System.currentTimeMillis() - SystemClock.elapsedRealtime()) / 60_000
        if (PreRebootState.bootsRead(store).any { abs(it - bootMinute) <= 1 }) return emptyList()
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        if (!dpm.isDeviceOwnerApp(context.packageName)) return emptyList()
        val raw = runCatching { dpm.retrievePreRebootSecurityLogs(ComponentName(context, FareroAdminReceiver::class.java)) }
            .onFailure { Log.w(TAG, "retrievePreRebootSecurityLogs failed", it) }
            .getOrNull()
        if (raw == null) {
            // Not supported on this phone. Leave the boot unmarked: the restart rule then stays
            // quiet, because a missing shutdown cannot be told apart from a missing log.
            Log.i(TAG, "No logs from before the restart on this phone")
            return emptyList()
        }
        PreRebootState.markRead(store, bootMinute)
        val deviceId = DeviceId.get(context)
        val mapped = raw.mapNotNull { SecurityLogMapper.map(it, deviceId, FareroAdminReceiver.COLLECTOR_VERSION) }
        val times = mapped.mapNotNull { EventStore.epochOf(it.timestamp) }
        if (times.isEmpty()) return emptyList()
        val known = store.securityKeys(times.min(), times.max())
        return mapped.filter { "${it.eventId}|${it.tag}|${it.timestamp}" !in known }
            .also { Log.i(TAG, "Logs from before the restart: ${raw.size} raw, ${it.size} new") }
    }

    private const val TAG = "FareroPreReboot"
}
