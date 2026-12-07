// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.work

import io.github.x0x0segfault.farero.audit.Audit
import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.x0x0segfault.farero.alert.Alerts
import io.github.x0x0segfault.farero.intel.FeedFetcher
import io.github.x0x0segfault.farero.intel.FeedStatus
import io.github.x0x0segfault.farero.intel.FeedStore
import io.github.x0x0segfault.farero.match.RuleSet
import io.github.x0x0segfault.farero.match.Rules
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.store.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Updates the threat-intel feeds (all, or one by id), then re-checks the stored history
 * with the IOC rules: IOCs are often published weeks after an infection, so a domain the
 * phone contacted last month is flagged as soon as a feed lists it.
 */
class FeedWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val ctx = applicationContext
        val store = EventStore.get(ctx)
        val feeds = FeedStore(store)
        val only = inputData.getString(Work.FEED_ID)
        val proxy = store.loadSinkConfigJson()?.let {
            runCatching { EventStore.json.decodeFromString(SinkConfig.serializer(), it).proxy }.getOrNull()
        }
        var changed = false
        for (feed in feeds.all().filter { it.enabled && (only == null || it.id == only) }) {
            val now = System.currentTimeMillis() / 1000
            runCatching { FeedFetcher(feed, proxy).fetch() }
                .onSuccess { parsed ->
                    feeds.setPack(feed.id, parsed.toPack(feed.name))
                    feeds.setStatus(feed.id, FeedStatus(now, parsed.size, parsed.skipped, null))
                    Audit.add(ctx, Audit.Kind.FEED, parsed.size, Audit.hostOf(feed.url))
                    changed = true
                }
                .onFailure { e ->
                    Log.w(TAG, "feed ${feed.id} failed: ${e.javaClass.simpleName}")
                    Audit.add(ctx, Audit.Kind.FEED, to = Audit.hostOf(feed.url), ok = false)
                    // Keep the last good IOCs; show why the update failed.
                    feeds.setStatus(feed.id, feeds.status(feed.id).copy(lastRunEpoch = now, error = e.message?.take(200) ?: e.javaClass.simpleName))
                }
        }
        if (changed || inputData.getBoolean(Work.RECHECK, false)) {
            Rules.invalidateIocs()
            recheckHistory(ctx, store)
        }
        Result.success()
    }

    private fun recheckHistory(ctx: Context, store: EventStore) {
        val all = Rules.load(ctx)
        val iocRules = all.rules.filter { it.ioc.isNotEmpty() && it.correlation == null }
        if (iocRules.isEmpty()) return
        val matcher = SigmaMatcher(RuleSet(all.version, all.sourceRef, iocRules), Rules.iocs(ctx))
        val tags = iocRules.mapNotNull { it.tag }.toSet()
        val hits = ArrayList<SigmaMatcher.Hit>()
        var after = 0L
        while (true) {
            val page = store.eventsPage(after, tags, PAGE)
            if (page.isEmpty()) break
            for ((rowId, e) in page) {
                after = rowId
                for (hit in matcher.onEvent(e, 0)) {
                    if (store.alertExists(hit.ruleId, e.eventId, e.timestamp)) continue
                    store.insertAlert(hit, e)
                    hits += hit
                }
            }
        }
        if (hits.isNotEmpty()) {
            Alerts.post(ctx, hits, Settings(ctx).alertMode)
            // Ship the new alert events; the forward worker checks the server config itself.
            if (store.loadSinkConfigJson() != null) Work.enqueueForward(ctx)
        }
    }

    private companion object {
        const val TAG = "FareroFeeds"
        const val PAGE = 2000
    }
}
