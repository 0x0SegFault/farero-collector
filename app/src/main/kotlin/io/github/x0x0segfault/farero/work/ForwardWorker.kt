// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.work

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.x0x0segfault.farero.audit.Audit
import io.github.x0x0segfault.farero.net.SendResult
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.net.Sinks
import io.github.x0x0segfault.farero.store.EventStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Drains the pending queue to the configured sink. At-least-once: a batch is marked SENT
 * only on an ack; a retryable failure returns [Result.retry] (WorkManager applies the
 * exponential backoff) and leaves the rows PENDING. A refusal of one batch marks that batch
 * FAILED so it stops blocking the queue (the rows are kept for export). A configuration
 * error (bad token, untrusted certificate, ...) marks nothing: the queue waits, PENDING,
 * until the user fixes the server settings.
 */
class ForwardWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val store = EventStore.get(applicationContext)
        val cfgJson = store.loadSinkConfigJson() ?: return@withContext Result.success()
        val config = runCatching {
            EventStore.json.decodeFromString(SinkConfig.serializer(), cfgJson)
        }.getOrNull() ?: return@withContext Result.success()
        val sink = Sinks.create(config) ?: return@withContext Result.success()

        val batchSize = config.effectiveBatchSize()
        var retryNeeded = false
        var sent = 0
        val to = config.url?.let { Audit.hostOf(it) } ?: config.host

        while (true) {
            val batch = store.selectPending(batchSize)
            if (batch.isEmpty()) break
            val ids = batch.map { it.rowId }
            when (val r = sink.send(batch.map { it.toEvent() })) {
                is SendResult.Ack -> {
                    store.markSent(ids)
                    sent += ids.size
                    store.clearForwardBlocked()
                }
                is SendResult.Retry -> { retryNeeded = true; break }
                // Only this batch was refused: set it aside (kept), move on.
                is SendResult.Fatal -> store.markFailed(ids)
                // The settings are wrong: every batch would fail. Mark NOTHING, keep the whole
                // queue pending, tell the user, and stop until the settings change.
                is SendResult.Blocked -> {
                    store.setForwardBlocked(r.reason)
                    break
                }
            }
        }

        if (sent > 0 || retryNeeded) Audit.add(applicationContext, Audit.Kind.FORWARD, sent, to, ok = !retryNeeded)
        // Trim only forwarded rows past the cap; unacked rows stay.
        runCatching { store.trimForwarded(config.maxBufferAgeDays, MAX_FORWARDED_ROWS) }

        if (retryNeeded) Result.retry() else Result.success()
    }

    private companion object {
        const val MAX_FORWARDED_ROWS = 50_000
    }
}
