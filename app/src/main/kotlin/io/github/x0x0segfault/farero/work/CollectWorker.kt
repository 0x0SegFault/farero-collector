// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.work

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.x0x0segfault.farero.match.Rules
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.store.EventStore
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
            evaluate(store, events, firstNewRowId = rowIds.minOrNull() ?: Long.MAX_VALUE)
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

    private fun evaluate(store: EventStore, events: List<FareroEvent>, firstNewRowId: Long) {
        val matcher = SigmaMatcher(Rules.load(applicationContext))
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

        for ((e, t) in timed) {
            for (hit in matcher.onEvent(e, t)) store.insertAlert(hit, e)
        }
    }

    /** Event time (not run time): the windows follow when things happened on the phone. */
    private fun epoch(e: FareroEvent): Long =
        runCatching { Instant.parse(e.timestamp).epochSecond }.getOrDefault(System.currentTimeMillis() / 1000)

    private companion object {
        const val WARM_UP_LIMIT = 500
    }
}
