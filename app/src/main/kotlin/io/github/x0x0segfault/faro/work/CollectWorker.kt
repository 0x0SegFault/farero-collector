// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.work

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.x0x0segfault.faro.match.Rules
import io.github.x0x0segfault.faro.match.SigmaMatcher
import io.github.x0x0segfault.faro.model.FaroEvent
import io.github.x0x0segfault.faro.net.SinkConfig
import io.github.x0x0segfault.faro.store.EventStore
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
        val events: List<FaroEvent> = if (file.exists()) {
            file.useLines { lines ->
                lines.filter { it.isNotBlank() }
                    .map { EventStore.json.decodeFromString(FaroEvent.serializer(), it) }
                    .toList()
            }
        } else {
            emptyList()
        }

        if (events.isNotEmpty()) {
            val store = EventStore.get(applicationContext)
            store.insertPending(events)
            evaluate(store, events)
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

    private fun evaluate(store: EventStore, events: List<FaroEvent>) {
        val matcher = SigmaMatcher(Rules.load(applicationContext))
        for (e in events) {
            val now = runCatching { Instant.parse(e.timestamp).epochSecond }
                .getOrDefault(System.currentTimeMillis() / 1000)
            for (hit in matcher.onEvent(e, now)) store.insertAlert(hit, e)
        }
    }
}
