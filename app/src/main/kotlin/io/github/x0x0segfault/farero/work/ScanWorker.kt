// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.work

import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.x0x0segfault.farero.DeviceId
import io.github.x0x0segfault.farero.audit.Audit
import io.github.x0x0segfault.farero.collect.AppScanner
import io.github.x0x0segfault.farero.collect.CrashLogReader
import io.github.x0x0segfault.farero.collect.DataUsageReader
import io.github.x0x0segfault.farero.collect.Logging
import io.github.x0x0segfault.farero.collect.PreRebootLogs
import io.github.x0x0segfault.farero.inventory.AppInfo
import io.github.x0x0segfault.farero.managed.ManagedConfig
import io.github.x0x0segfault.farero.inventory.Inventory
import io.github.x0x0segfault.farero.inventory.Posture
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.store.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import java.time.Instant

/**
 * The periodic scan: installed apps, device settings and data use per app. Only changes
 * become events. They go through the same path as log events ([Work.enqueueCollect]):
 * stored, matched by the rules, alerted and forwarded. Also keeps the Device Owner logs on
 * and applies local retention.
 */
class ScanWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val ctx = applicationContext
        val settings = Settings(ctx)
        val store = EventStore.get(ctx)
        // Settings from the MDM first (server, switches), then the logs to match.
        runCatching { ManagedConfig.apply(ctx) }.onFailure { Log.w(TAG, "managed config failed", it) }
        Logging.apply(ctx)

        // The security log from just before the last restart, once per boot.
        runCatching { PreRebootLogs.readOnce(ctx, store) }
            .onSuccess { Work.enqueueCollect(ctx, it) }
            .onFailure { Log.w(TAG, "pre-reboot logs failed", it) }

        io.github.x0x0segfault.farero.selfcheck.SelfCheck.recordAccess(ctx)
        if (settings.appScan) {
            // One scan at a time: the periodic scan and "scan now" can start together, and
            // both would see no saved app list and record every app twice.
            val events = SCAN_LOCK.withLock { runCatching { scan(ctx, store) } }
                .onFailure { Log.w(TAG, "scan failed", it) }
                .getOrDefault(emptyList())
            Audit.add(ctx, Audit.Kind.SCAN, events.size)
            Work.enqueueCollect(ctx, events)
        }

        // Crash records (DropBox), when READ_LOGS was granted with adb.
        if (CrashLogReader.granted(ctx)) {
            runCatching {
                val now = Instant.now().toEpochMilli() * 1000 + 500_000
                CrashLogReader.read(ctx, store, DeviceId.get(ctx), now)
            }.onSuccess { Audit.add(ctx, Audit.Kind.CRASH_RECORDS, it.size); Work.enqueueCollect(ctx, it) }
                .onFailure { Audit.add(ctx, Audit.Kind.CRASH_RECORDS, ok = false); Log.w(TAG, "crash records failed", it) }
        }

        val keepPending =store.loadSinkConfigJson()?.let { j ->
            runCatching { EventStore.json.decodeFromString(SinkConfig.serializer(), j).isValid() }.getOrDefault(false)
        } ?: false
        runCatching {
            store.trimLocal(settings.retainDays, settings.networkRetainDays, keepPending, HARD_CAP_ROWS)
        }.onFailure { Log.w(TAG, "retention failed", it) }
        // After an app update, the new rules look at the stored events once.
        runCatching { HistoryCheck.newRulesIfAny(ctx, store) }.onFailure { Log.w(TAG, "new rules check failed", it) }
        Result.success()
    }

    private fun scan(ctx: Context, store: EventStore): List<FareroEvent> {
        val deviceId = DeviceId.get(ctx)
        val now = Instant.now()
        val ts = now.toString()
        var nextId = now.toEpochMilli() * 1000
        val out = ArrayList<FareroEvent>()

        // Installed apps: compare with the last scan.
        val apps = AppScanner.scan(ctx)
        val before = store.getState(KEY_APPS)?.let { runCatching { EventStore.json.decodeFromString(APPS, it) }.getOrNull() }
        out += Inventory.diff(before, apps, deviceId, ts, nextId).also { nextId += it.size }
        store.putState(KEY_APPS, EventStore.json.encodeToString(APPS, apps.associateBy { it.packageName }))

        // Device settings.
        val posture = AppScanner.posture(ctx)
        val oldPosture = store.getState(KEY_POSTURE)?.let { runCatching { EventStore.json.decodeFromString(Posture.serializer(), it) }.getOrNull() }
        Inventory.postureEvent(oldPosture, posture, deviceId, ts, nextId++)?.let(out::add)
        store.putState(KEY_POSTURE, EventStore.json.encodeToString(Posture.serializer(), posture))

        // Data use per app, whole UTC days since the last read (at most 7 days back).
        val today = now.epochSecond / DAY * DAY
        val from = store.getState(KEY_USAGE_END)?.toLongOrNull()?.coerceAtLeast(today - 7 * DAY) ?: (today - 7 * DAY)
        if (from < today) {
            out += DataUsageReader.read(ctx, deviceId, from, today, nextId)
            store.putState(KEY_USAGE_END, today.toString())
        }
        return out
    }

    private companion object {
        const val TAG = "FareroScan"
        const val KEY_APPS = "inventory_v1"
        const val KEY_POSTURE = "posture_v1"
        const val KEY_USAGE_END = "data_usage_end"
        const val DAY = 86_400L
        const val HARD_CAP_ROWS = 400_000
        val APPS = MapSerializer(String.serializer(), AppInfo.serializer())
        val SCAN_LOCK = Mutex()
    }
}
