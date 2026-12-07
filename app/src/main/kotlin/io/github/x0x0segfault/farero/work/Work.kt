// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.work

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.store.EventStore
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Enqueues the collect and forward workers. The DeviceAdminReceiver callback must return
 * quickly, so it only hands off the mapped events to a file and enqueues [CollectWorker];
 * all persistence, evaluation and network happen on a worker thread.
 */
object Work {
    const val HANDOFF_FILE = "handoff_file"
    const val FORWARD_WORK = "farero_forward"
    private const val COLLECT_WORK = "farero_collect"
    private const val HANDOFF_DIR = "handoff"
    private const val SCAN_PERIODIC = "farero_scan_periodic"
    private const val FEEDS_PERIODIC = "farero_feeds_periodic"
    private const val FEEDS_NOW = "farero_feeds_now_"
    const val FEED_ID = "feed_id"
    const val RECHECK = "recheck"
    private const val SCAN_NOW = "farero_scan_now"

    /** Write the mapped events to a private file and enqueue [CollectWorker]. */
    fun enqueueCollect(context: Context, events: List<FareroEvent>) {
        if (events.isEmpty()) return
        val dir = File(context.filesDir, HANDOFF_DIR).apply { mkdirs() }
        val file = File(dir, "events-${System.currentTimeMillis()}-${events.hashCode()}.ndjson")
        file.bufferedWriter().use { w ->
            for (e in events) {
                w.write(EventStore.json.encodeToString(FareroEvent.serializer(), e))
                w.write("\n")
            }
        }
        val request = OneTimeWorkRequestBuilder<CollectWorker>()
            .setInputData(Data.Builder().putString(HANDOFF_FILE, file.absolutePath).build())
            .build()
        WorkManager.getInstance(context)
            .enqueueUniqueWork(COLLECT_WORK + file.name, ExistingWorkPolicy.APPEND_OR_REPLACE, request)
    }

    /** The scan every 6 hours (apps, settings, data use, retention). Kept if already planned. */
    fun schedulePeriodicScan(context: Context) {
        val request = PeriodicWorkRequestBuilder<ScanWorker>(6, TimeUnit.HOURS).build()
        WorkManager.getInstance(context)
            .enqueueUniquePeriodicWork(SCAN_PERIODIC, ExistingPeriodicWorkPolicy.KEEP, request)
    }

    /** One scan now, for example after an app was installed or when the user asks. */
    fun scanNow(context: Context) {
        WorkManager.getInstance(context)
            .enqueueUniqueWork(SCAN_NOW, ExistingWorkPolicy.KEEP, OneTimeWorkRequestBuilder<ScanWorker>().build())
    }

    /** Feeds once a day when a network is up. Kept if already planned. */
    fun scheduleFeeds(context: Context) {
        val request = PeriodicWorkRequestBuilder<FeedWorker>(1, TimeUnit.DAYS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .build()
        WorkManager.getInstance(context)
            .enqueueUniquePeriodicWork(FEEDS_PERIODIC, ExistingPeriodicWorkPolicy.KEEP, request)
    }

    /** Update one feed ([feedId]) or all (null) now, then re-check the history. Returns the work id. */
    fun updateFeedsNow(context: Context, feedId: String? = null, recheck: Boolean = true): java.util.UUID {
        val data = Data.Builder().putBoolean(RECHECK, recheck).apply { feedId?.let { putString(FEED_ID, it) } }.build()
        val request = OneTimeWorkRequestBuilder<FeedWorker>()
            .setInputData(data)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .build()
        WorkManager.getInstance(context)
            .enqueueUniqueWork(FEEDS_NOW + (feedId ?: "all"), ExistingWorkPolicy.REPLACE, request)
        return request.id
    }

    /** Enqueue a single forward pass. No-op schedule if no sink is configured. */
    fun enqueueForward(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = OneTimeWorkRequestBuilder<ForwardWorker>()
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(context)
            .enqueueUniqueWork(FORWARD_WORK, ExistingWorkPolicy.APPEND_OR_REPLACE, request)
    }
}
