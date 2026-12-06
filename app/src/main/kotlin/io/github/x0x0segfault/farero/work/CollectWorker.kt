// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.work

import android.app.KeyguardManager
import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.x0x0segfault.farero.detect.ExploitTraces
import io.github.x0x0segfault.farero.inventory.Inventory
import io.github.x0x0segfault.farero.match.Rules
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.alert.Alerts
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.store.Settings
import io.github.x0x0segfault.farero.store.StoreHistory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.time.Instant

/**
 * Persists the handed-off events, runs the on-device [SigmaMatcher] for the local "looks
 * weird" flag (storing hits), then enqueues forwarding when a sink is configured. The DB
 * is written first so a crash never loses events.
 */
class CollectWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val path = inputData.getString(Work.HANDOFF_FILE) ?: return@withContext Result.success()
        val file = File(path)
        val events: List<FareroEvent> = if (file.exists()) {
            file.useLines { lines ->
                lines.filter { it.isNotBlank() }
                    .map { EventStore.json.decodeFromString(FareroEvent.serializer(), it) }
                    .toList()
            }
        } else {
            emptyList()
        }

        if (events.isNotEmpty()) {
            val store = EventStore.get(applicationContext)
            val rowIds = store.insertPending(events)
            val hits = evaluate(store, events, firstNewRowId = rowIds.minOrNull() ?: Long.MAX_VALUE)
            // People without a SIEM still learn about a flag: one notice per batch.
            Alerts.post(applicationContext, hits, Settings(applicationContext).alertMode)
            // An install or removal in the security log: read the app list now, not in 6 hours.
            if (events.any { it.tag.startsWith("PACKAGE_") }) Work.scanNow(applicationContext)
        }
        runCatching { file.delete() }

        // Forward if a valid sink exists; the forward worker itself re-checks and trims.
        val cfgJson = EventStore.get(applicationContext).loadSinkConfigJson()
        val valid = cfgJson != null && runCatching {
            EventStore.json.decodeFromString(SinkConfig.serializer(), cfgJson).isValid()
        }.getOrDefault(false)
        if (valid) Work.enqueueForward(applicationContext)

        Result.success()
    }

    private fun evaluate(store: EventStore, events: List<FareroEvent>, firstNewRowId: Long): List<SigmaMatcher.Hit> {
        val matcher = Rules.matcher(applicationContext)
        val timed = events.map { it to epoch(it) }.sortedBy { it.second }

        // Warm up the correlation windows with the end of the previous batch, so a burst
        // that the log split across two batches still alerts. These events were evaluated
        // before, so warmUp never raises an alert for them.
        val window = matcher.longestWindowSeconds
        val firstNew = timed.firstOrNull()?.second
        if (window > 0 && firstNew != null) {
            store.recentByTags(matcher.correlationTags, firstNewRowId, WARM_UP_LIMIT)
                .map { it to epoch(it) }
                .filter { (_, t) -> t in (firstNew - window) until firstNew }
                .sortedBy { it.second }
                .forEach { (e, t) -> matcher.warmUp(e, t) }
        }

        val hits = ArrayList<SigmaMatcher.Hit>()
        val own = applicationContext.packageName
        for ((e, t) in timed) {
            val found = matcher.onEvent(e, t)
            if (Inventory.isOwnApp(e, own)) continue
            for (hit in found) {
                store.insertAlert(hit, e)
                hits.add(hit)
            }
        }

        // Rules on sequences and on missing events (exploit traces). Restarts of the last two
        // days are judged again: the shutdown before a restart can arrive late.
        val lockSecure = runCatching { applicationContext.getSystemService(KeyguardManager::class.java).isDeviceSecure }.getOrNull()
        val since = (timed.firstOrNull()?.second ?: (System.currentTimeMillis() / 1000)) - RESTART_RECHECK_S
        val traces = runCatching {
            ExploitTraces.scan(timed, store.startupsSince(since), StoreHistory(store, lockSecure))
        }.onFailure { Log.w(TAG, "exploit traces failed", it) }.getOrDefault(emptyList())
        for (t in traces) {
            val hit = SigmaMatcher.Hit(t.ruleId, t.level, t.detail)
            store.insertAlert(hit, t.anchor)
            hits.add(hit)
        }
        return hits
    }

    /** Event time (not run time): the windows follow when things happened on the phone. */
    private fun epoch(e: FareroEvent): Long =
        runCatching { Instant.parse(e.timestamp).epochSecond }.getOrDefault(System.currentTimeMillis() / 1000)

    private companion object {
        const val WARM_UP_LIMIT = 500
        const val RESTART_RECHECK_S = 48 * 3600L
        const val TAG = "FareroCollect"
    }
}
