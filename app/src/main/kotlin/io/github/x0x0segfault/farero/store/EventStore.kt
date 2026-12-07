// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.store

import android.content.ContentValues
import android.content.Context
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import io.github.x0x0segfault.farero.crypto.DbKey
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.wire.AlertEvent
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.json.Json
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory

/** Delivery state of a stored event row. */
enum class DeliveryState { PENDING, SENT, FAILED }

/** One stored event: the canonical JSON plus the indexed columns the queue needs. */
data class FareroEventRow(
    val rowId: Long,
    val eventId: Long,
    val tag: String,
    val timestamp: String,
    val json: String,
    val deliveryState: DeliveryState,
    val attempts: Int,
    val createdAt: Long,
) {
    fun toEvent(): FareroEvent = EventStore.json.decodeFromString(FareroEvent.serializer(), json)
    fun toEventOrNull(): FareroEvent? = runCatching { toEvent() }.getOrNull()
}

/** One local rule hit, surfaced in the UI as a "this looks weird" flag. */
data class AlertRow(
    val rowId: Long,
    val ruleId: String,
    val level: String,
    val eventId: Long,
    val tag: String,
    val timestamp: String,
    val createdAt: Long,
    /** What matched, for example the stalkerware family of an IOC hit. */
    val detail: String? = null,
)

/**
 * The encrypted event log and forward queue. SQLCipher (AES-256); the passphrase is
 * wrapped by a Keystore key ([DbKey]). The DB is the single source of truth: events are
 * persisted before any forward, and a row is removed only after the sink acks it. The
 * trim step drops only oldest FORWARDED rows past the cap, never unacked rows.
 *
 * Raw SupportSQLite is used instead of Room, to keep the build free of an annotation
 * processor (KSP) and keep the APK deterministic for reproducible builds.
 */
class EventStore private constructor(private val db: SupportSQLiteDatabase) {

    // --- events / queue -----------------------------------------------------------

    /** Persist a batch as PENDING. Returns the inserted row ids. */
    fun insertPending(events: List<FareroEvent>): List<Long> {
        val now = System.currentTimeMillis()
        val ids = ArrayList<Long>(events.size)
        db.beginTransaction()
        try {
            for (e in events) {
                val cv = ContentValues().apply {
                    put("event_id", e.eventId)
                    put("tag", e.tag)
                    put("timestamp", e.timestamp)
                    put("event_time", epochOf(e.timestamp))
                    put("source", e.source)
                    put("json", json.encodeToString(FareroEvent.serializer(), e))
                    put("delivery_state", DeliveryState.PENDING.name)
                    put("attempts", 0)
                    put("matched", 0)
                    put("created_at", now)
                }
                ids.add(db.insert("events", 0, cv))
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return ids
    }

    /** Oldest PENDING rows, up to [limit], oldest first (FIFO delivery). */
    fun selectPending(limit: Int): List<FareroEventRow> {
        val rows = ArrayList<FareroEventRow>()
        db.query(
            "SELECT id, event_id, tag, timestamp, json, delivery_state, attempts, created_at " +
                "FROM events WHERE delivery_state = ? ORDER BY id ASC LIMIT ?",
            arrayOf<Any?>(DeliveryState.PENDING.name, limit),
        ).use { c ->
            while (c.moveToNext()) rows.add(readRow(c))
        }
        return rows
    }

    /** Rows not yet evaluated by the on-device matcher, oldest first. */
    fun selectUnmatched(limit: Int): List<FareroEventRow> {
        val rows = ArrayList<FareroEventRow>()
        db.query(
            "SELECT id, event_id, tag, timestamp, json, delivery_state, attempts, created_at " +
                "FROM events WHERE matched = 0 ORDER BY id ASC LIMIT ?",
            arrayOf(limit),
        ).use { c ->
            while (c.moveToNext()) rows.add(readRow(c))
        }
        return rows
    }

    fun markMatched(rowIds: List<Long>) = updateState(rowIds) { ids, args ->
        db.execSQL("UPDATE events SET matched = 1 WHERE id IN ($ids)", args)
    }

    fun markSent(rowIds: List<Long>) = updateState(rowIds) { ids, args ->
        db.execSQL("UPDATE events SET delivery_state = '${DeliveryState.SENT.name}' WHERE id IN ($ids)", args)
    }

    /** Mark rows FAILED and bump the attempt counter (non-retryable sink refusal). */
    fun markFailed(rowIds: List<Long>) = updateState(rowIds) { ids, args ->
        db.execSQL(
            "UPDATE events SET delivery_state = '${DeliveryState.FAILED.name}', attempts = attempts + 1 " +
                "WHERE id IN ($ids)",
            args,
        )
    }

    fun pendingCount(): Long = countWhere("delivery_state = ?", arrayOf(DeliveryState.PENDING.name))

    fun totalCount(): Long = countWhere("1=1", emptyArray())

    /**
     * Trim the oldest FORWARDED (SENT) rows past the age/size cap. Unacked rows
     * (PENDING / FAILED) are never dropped, so nothing is lost before it is delivered.
     */
    fun trimForwarded(maxAgeDays: Int, maxRows: Int) {
        val cutoff = System.currentTimeMillis() - maxAgeDays.toLong() * 24 * 60 * 60 * 1000
        db.execSQL(
            "DELETE FROM events WHERE delivery_state = ? AND created_at < ?",
            arrayOf<Any?>(DeliveryState.SENT.name, cutoff),
        )
        // Size cap: keep only the newest maxRows SENT rows.
        db.execSQL(
            "DELETE FROM events WHERE delivery_state = ? AND id NOT IN (" +
                "SELECT id FROM events WHERE delivery_state = ? ORDER BY id DESC LIMIT ?)",
            arrayOf<Any?>(DeliveryState.SENT.name, DeliveryState.SENT.name, maxRows),
        )
    }

    // --- alerts -------------------------------------------------------------------

    fun insertAlert(hit: SigmaMatcher.Hit, event: FareroEvent) {
        val cv = ContentValues().apply {
            put("rule_id", hit.ruleId)
            put("level", hit.level)
            put("event_id", event.eventId)
            put("tag", event.tag)
            put("timestamp", event.timestamp)
            put("created_at", System.currentTimeMillis())
            put("detail", hit.detail)
        }
        db.insert("alerts", 0, cv)
        // The hit also goes out to the SIEM, next to the raw log, as its own event.
        insertPending(listOf(AlertEvent.from(hit, event)))
    }

    fun recentAlerts(limit: Int): List<AlertRow> {
        val rows = ArrayList<AlertRow>()
        db.query(
            "SELECT id, rule_id, level, event_id, tag, timestamp, created_at, detail " +
                "FROM alerts ORDER BY id DESC LIMIT ?",
            arrayOf(limit),
        ).use { c ->
            while (c.moveToNext()) {
                rows.add(
                    AlertRow(
                        rowId = c.getLong(0), ruleId = c.getString(1), level = c.getString(2),
                        eventId = c.getLong(3), tag = c.getString(4), timestamp = c.getString(5),
                        createdAt = c.getLong(6), detail = if (c.isNull(7)) null else c.getString(7),
                    ),
                )
            }
        }
        return rows
    }

    fun alertCount(): Long = db.query("SELECT COUNT(*) FROM alerts").use { c ->
        if (c.moveToNext()) c.getLong(0) else 0L
    }

    // --- recent events (for the UI list) ------------------------------------------

    fun recentEvents(limit: Int): List<FareroEventRow> {
        val rows = ArrayList<FareroEventRow>()
        db.query(
            "SELECT id, event_id, tag, timestamp, json, delivery_state, attempts, created_at " +
                "FROM events ORDER BY id DESC LIMIT ?",
            arrayOf(limit),
        ).use { c ->
            while (c.moveToNext()) rows.add(readRow(c))
        }
        return rows
    }

    /**
     * Events for the Data tab, newest first: older than row [beforeRowId] (0 = from the
     * newest), with one of [sources] (null = all), with [text] anywhere in the event (any
     * field, case ignored for ASCII). The database is encrypted; the search runs on the phone.
     */
    fun search(text: String?, sources: Set<String>?, tags: Set<String>?, beforeRowId: Long, limit: Int): List<FareroEventRow> {
        val where = ArrayList<String>()
        val args = ArrayList<Any>()
        if (beforeRowId > 0) { where += "id < ?"; args += beforeRowId }
        if (!sources.isNullOrEmpty()) { where += "source IN (" + sources.joinToString(",") { "?" } + ")"; args.addAll(sources) }
        if (!tags.isNullOrEmpty()) { where += "tag IN (" + tags.joinToString(",") { "?" } + ")"; args.addAll(tags) }
        text?.trim()?.takeIf { it.isNotEmpty() }?.let { q ->
            where += "json LIKE ? ESCAPE '\\'"
            args += "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        }
        args += limit
        val rows = ArrayList<FareroEventRow>()
        db.query(
            "SELECT id, event_id, tag, timestamp, json, delivery_state, attempts, created_at FROM events" +
                (if (where.isEmpty()) "" else " WHERE " + where.joinToString(" AND ")) + " ORDER BY id DESC LIMIT ?",
            args.toTypedArray(),
        ).use { c -> while (c.moveToNext()) rows.add(readRow(c)) }
        return rows
    }

    /** Number of stored events per source, most first. */
    fun sourceCounts(): List<Pair<String, Long>> =
        db.query("SELECT COALESCE(source, ''), COUNT(*) FROM events GROUP BY source ORDER BY 2 DESC").use { c ->
            buildList { while (c.moveToNext()) add(c.getString(0) to c.getLong(1)) }
        }

    /** The local rule hits on one event. */
    fun alertsFor(eventId: Long, timestamp: String): List<AlertRow> =
        db.query(
            "SELECT id, rule_id, level, event_id, tag, timestamp, created_at, detail FROM alerts " +
                "WHERE event_id = ? AND timestamp = ? ORDER BY id",
            arrayOf<Any>(eventId, timestamp),
        ).use { c ->
            buildList {
                while (c.moveToNext()) add(AlertRow(c.getLong(0), c.getString(1), c.getString(2), c.getLong(3), c.getString(4),
                    c.getString(5), c.getLong(6), if (c.isNull(7)) null else c.getString(7)))
            }
        }

    /** The stored event a local rule hit points to, or null if it was trimmed. */
    fun eventFor(eventId: Long, timestamp: String): FareroEventRow? =
        db.query(
            "SELECT id, event_id, tag, timestamp, json, delivery_state, attempts, created_at FROM events " +
                "WHERE event_id = ? AND timestamp = ? LIMIT 1",
            arrayOf<Any>(eventId, timestamp),
        ).use { c -> if (c.moveToNext()) readRow(c) else null }

    /** All stored events as NDJSON (one event per line), oldest first. For export. */
    fun exportNdjson(): String {
        val sb = StringBuilder()
        db.query("SELECT json FROM events ORDER BY id ASC").use { c ->
            while (c.moveToNext()) sb.append(c.getString(0)).append('\n')
        }
        return sb.toString()
    }

    /**
     * The newest stored events with one of [tags], older than row [beforeRowId], newest
     * first. Used to warm up the on-device correlation windows with the previous batch.
     */
    fun recentByTags(tags: Set<String>, beforeRowId: Long, limit: Int): List<FareroEvent> {
        if (tags.isEmpty()) return emptyList()
        val marks = tags.joinToString(",") { "?" }
        val args = ArrayList<Any>(tags).apply { add(beforeRowId); add(limit) }
        val out = ArrayList<FareroEvent>()
        db.query(
            "SELECT json FROM events WHERE tag IN ($marks) AND id < ? ORDER BY id DESC LIMIT ?",
            args.toTypedArray(),
        ).use { c ->
            while (c.moveToNext()) {
                runCatching { json.decodeFromString(FareroEvent.serializer(), c.getString(0)) }
                    .getOrNull()?.let(out::add)
            }
        }
        return out
    }

    /**
     * Events whose event time is inside [fromEpoch]..[toEpoch] (seconds, inclusive, null =
     * open), oldest first, at most [limit]. For reports and hunting: it reads only the
     * period, not the whole log.
     */
    fun eventsBetween(fromEpoch: Long?, toEpoch: Long?, limit: Int = Int.MAX_VALUE, tags: Set<String>? = null): List<FareroEvent> {
        val where = StringBuilder("event_time IS NOT NULL")
        val args = ArrayList<Any>()
        if (fromEpoch != null) { where.append(" AND event_time >= ?"); args.add(fromEpoch) }
        if (toEpoch != null) { where.append(" AND event_time <= ?"); args.add(toEpoch) }
        if (!tags.isNullOrEmpty()) { where.append(" AND tag IN (${tags.joinToString(",") { "?" }})"); args.addAll(tags) }
        args.add(limit)
        val out = ArrayList<FareroEvent>()
        db.query("SELECT json FROM events WHERE $where ORDER BY event_time ASC, id ASC LIMIT ?", args.toTypedArray()).use { c ->
            while (c.moveToNext()) {
                runCatching { json.decodeFromString(FareroEvent.serializer(), c.getString(0)) }.getOrNull()?.let(out::add)
            }
        }
        return out
    }

    /** How many events are inside the period (all sources). */
    fun countBetween(fromEpoch: Long?, toEpoch: Long?): Long {
        val where = StringBuilder("event_time IS NOT NULL")
        val args = ArrayList<Any>()
        if (fromEpoch != null) { where.append(" AND event_time >= ?"); args.add(fromEpoch) }
        if (toEpoch != null) { where.append(" AND event_time <= ?"); args.add(toEpoch) }
        return db.query("SELECT COUNT(*) FROM events WHERE $where", args.toTypedArray()).use { c ->
            if (c.moveToNext()) c.getLong(0) else 0L
        }
    }

    /** Events of the period except the high-volume network sources, oldest first. */
    fun eventsBetweenExceptNetwork(fromEpoch: Long?, toEpoch: Long?): List<FareroEvent> {
        val where = StringBuilder("event_time IS NOT NULL AND (source IS NULL OR source NOT IN ('network_log','dns_vpn','net_stats'))")
        val args = ArrayList<Any>()
        if (fromEpoch != null) { where.append(" AND event_time >= ?"); args.add(fromEpoch) }
        if (toEpoch != null) { where.append(" AND event_time <= ?"); args.add(toEpoch) }
        val out = ArrayList<FareroEvent>()
        db.query("SELECT json FROM events WHERE $where ORDER BY event_time ASC, id ASC", args.toTypedArray()).use { c ->
            while (c.moveToNext()) {
                runCatching { json.decodeFromString(FareroEvent.serializer(), c.getString(0)) }.getOrNull()?.let(out::add)
            }
        }
        return out
    }

    /** Streams the period as NDJSON (one stored JSON event per line) without loading it all. */
    fun writeNdjsonBetween(fromEpoch: Long?, toEpoch: Long?, out: java.io.Writer) {
        val where = StringBuilder("event_time IS NOT NULL")
        val args = ArrayList<Any>()
        if (fromEpoch != null) { where.append(" AND event_time >= ?"); args.add(fromEpoch) }
        if (toEpoch != null) { where.append(" AND event_time <= ?"); args.add(toEpoch) }
        db.query("SELECT json FROM events WHERE $where ORDER BY event_time ASC, id ASC", args.toTypedArray()).use { c ->
            while (c.moveToNext()) { out.write(c.getString(0)); out.write("\n") }
        }
    }

    /**
     * DNS lookups grouped by app and domain over the stored network log: count, first and
     * last time. Grouped in SQL; falls back to reading the rows if JSON functions are missing.
     */
    fun domainStats(limit: Int = 3000): List<io.github.x0x0segfault.farero.hunt.Hunt.DomainStat> = runCatching {
        val out = ArrayList<io.github.x0x0segfault.farero.hunt.Hunt.DomainStat>()
        db.query(
            "SELECT json_extract(json,'$.package_name'), json_extract(json,'$.dns_query'), COUNT(*), " +
                "MIN(event_time), MAX(event_time) FROM events WHERE tag = 'DNS_QUERY' " +
                "GROUP BY 1, 2 ORDER BY 4 DESC LIMIT ?",
            arrayOf<Any>(limit),
        ).use { c ->
            while (c.moveToNext()) {
                val domain = if (c.isNull(1)) continue else c.getString(1)
                out += io.github.x0x0segfault.farero.hunt.Hunt.DomainStat(
                    if (c.isNull(0)) null else c.getString(0), domain, c.getInt(2), c.getLong(3), c.getLong(4),
                )
            }
        }
        out
    }.getOrElse {
        eventsBetween(null, null, limit = 50_000, tags = setOf("DNS_QUERY"))
            .filter { it.dnsQuery != null }
            .groupBy { it.packageName to it.dnsQuery!! }
            .map { (k, v) ->
                val times = v.mapNotNull { e -> epochOf(e.timestamp) }
                io.github.x0x0segfault.farero.hunt.Hunt.DomainStat(k.first, k.second, v.size, times.minOrNull() ?: 0, times.maxOrNull() ?: 0)
            }
            .sortedByDescending { it.firstSeen }.take(limit)
    }

    /** Bytes sent and received per app since [fromEpoch], from the data-use events. */
    fun uploadsSince(fromEpoch: Long): List<io.github.x0x0segfault.farero.hunt.Hunt.Upload> = runCatching {
        val out = ArrayList<io.github.x0x0segfault.farero.hunt.Hunt.Upload>()
        db.query(
            "SELECT json_extract(json,'$.package_name'), SUM(json_extract(json,'$.tx_bytes')), " +
                "SUM(json_extract(json,'$.rx_bytes')) FROM events WHERE tag = 'APP_DATA_USAGE' AND event_time >= ? " +
                "GROUP BY 1",
            arrayOf<Any>(fromEpoch),
        ).use { c ->
            while (c.moveToNext()) {
                out += io.github.x0x0segfault.farero.hunt.Hunt.Upload(if (c.isNull(0)) null else c.getString(0), c.getLong(1), c.getLong(2))
            }
        }
        out
    }.getOrElse {
        eventsBetween(fromEpoch, null, tags = setOf("APP_DATA_USAGE")).groupBy { it.packageName }.map { (p, v) ->
            io.github.x0x0segfault.farero.hunt.Hunt.Upload(p, v.sumOf { it.txBytes ?: 0 }, v.sumOf { it.rxBytes ?: 0 })
        }
    }

    /** Up to [limit] stored events with one of [tags] after row [afterRowId], with their row id. */
    fun eventsPage(afterRowId: Long, tags: Set<String>, limit: Int): List<Pair<Long, FareroEvent>> {
        if (tags.isEmpty()) return emptyList()
        val args = ArrayList<Any>().apply { add(afterRowId); addAll(tags); add(limit) }
        val out = ArrayList<Pair<Long, FareroEvent>>()
        db.query(
            "SELECT id, json FROM events WHERE id > ? AND tag IN (${tags.joinToString(",") { "?" }}) ORDER BY id ASC LIMIT ?",
            args.toTypedArray(),
        ).use { c ->
            while (c.moveToNext()) {
                runCatching { json.decodeFromString(FareroEvent.serializer(), c.getString(1)) }.getOrNull()
                    ?.let { out += c.getLong(0) to it }
            }
        }
        return out
    }

    /** True when this rule already flagged this event (so a re-check does not flag twice). */
    fun alertExists(ruleId: String, eventId: Long, timestamp: String): Boolean =
        db.query(
            "SELECT 1 FROM alerts WHERE rule_id = ? AND event_id = ? AND timestamp = ? LIMIT 1",
            arrayOf<Any>(ruleId, eventId, timestamp),
        ).use { it.moveToNext() }

    /** Alerts whose event time is inside the period, oldest first. */
    fun alertsBetween(fromEpoch: Long?, toEpoch: Long?): List<AlertRow> =
        allAlerts().filter { a ->
            val t = epochOf(a.timestamp) ?: return@filter fromEpoch == null && toEpoch == null
            (fromEpoch == null || t >= fromEpoch) && (toEpoch == null || t <= toEpoch)
        }

    /**
     * Local retention, so the store never fills the phone. Drops events older than the
     * limit for their source. With a working SIEM, PENDING rows wait for delivery and are
     * kept, up to [hardCapRows]; past it the oldest network rows go first, then any row.
     */
    fun trimLocal(retainDays: Int, networkRetainDays: Int, keepPending: Boolean, hardCapRows: Int) {
        val now = System.currentTimeMillis() / 1000
        val pendingGuard = if (keepPending) " AND delivery_state != '${DeliveryState.PENDING.name}'" else ""
        db.execSQL(
            "DELETE FROM events WHERE source IN ('network_log','dns_vpn','net_stats') AND event_time < ?$pendingGuard",
            arrayOf<Any?>(now - networkRetainDays * 86_400L),
        )
        db.execSQL(
            "DELETE FROM events WHERE (source IS NULL OR source NOT IN ('network_log','dns_vpn','net_stats')) AND event_time < ?$pendingGuard",
            arrayOf<Any?>(now - retainDays * 86_400L),
        )
        val total = totalCount()
        if (total > hardCapRows) {
            val excess = total - hardCapRows
            db.execSQL(
                "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY " +
                    "CASE WHEN source IN ('network_log','dns_vpn','net_stats') THEN 0 ELSE 1 END, id ASC LIMIT ?)",
                arrayOf<Any?>(excess),
            )
        }
    }

    // --- backup / restore ---------------------------------------------------------

    /** Every stored event, oldest first, for an encrypted backup. */
    fun allEvents(): List<FareroEvent> {
        val out = ArrayList<FareroEvent>()
        db.query("SELECT json FROM events ORDER BY id ASC").use { c ->
            while (c.moveToNext()) {
                runCatching { json.decodeFromString(FareroEvent.serializer(), c.getString(0)) }
                    .getOrNull()?.let(out::add)
            }
        }
        return out
    }

    /** Every alert, oldest first, for an encrypted backup. */
    fun allAlerts(): List<AlertRow> = recentAlerts(Int.MAX_VALUE).reversed()

    /**
     * Adds events from a backup as already SENT and already matched, so they are never
     * forwarded again and never flagged twice. An event that is already stored (same
     * event_id, timestamp and tag) is skipped. Returns how many events were added.
     */
    fun importArchived(events: List<FareroEvent>): Int {
        var added = 0
        val now = System.currentTimeMillis()
        db.beginTransaction()
        try {
            for (e in events) {
                val exists = db.query(
                    "SELECT 1 FROM events WHERE event_id = ? AND timestamp = ? AND tag = ? LIMIT 1",
                    arrayOf<Any>(e.eventId, e.timestamp, e.tag),
                ).use { it.moveToNext() }
                if (exists) continue
                val cv = ContentValues().apply {
                    put("event_id", e.eventId)
                    put("tag", e.tag)
                    put("timestamp", e.timestamp)
                    put("event_time", epochOf(e.timestamp))
                    put("source", e.source)
                    put("json", json.encodeToString(FareroEvent.serializer(), e))
                    put("delivery_state", DeliveryState.SENT.name)
                    put("attempts", 0)
                    put("matched", 1)
                    put("created_at", now)
                }
                db.insert("events", 0, cv)
                added++
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return added
    }

    /** Adds alerts from a backup, skipping ones already stored. Returns how many were added. */
    fun importAlerts(alerts: List<BackupAlert>): Int {
        var added = 0
        val now = System.currentTimeMillis()
        db.beginTransaction()
        try {
            for (a in alerts) {
                val exists = db.query(
                    "SELECT 1 FROM alerts WHERE rule_id = ? AND event_id = ? AND timestamp = ? LIMIT 1",
                    arrayOf<Any>(a.ruleId, a.eventId, a.timestamp),
                ).use { it.moveToNext() }
                if (exists) continue
                val cv = ContentValues().apply {
                    put("rule_id", a.ruleId)
                    put("level", a.level)
                    put("event_id", a.eventId)
                    put("tag", a.tag)
                    put("timestamp", a.timestamp)
                    put("created_at", now)
                }
                db.insert("alerts", 0, cv)
                added++
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return added
    }

    // --- config (sink; tokens live only here, in the encrypted DB) ----------------

    fun saveSinkConfig(configJson: String) {
        val cv = ContentValues().apply {
            put("key", SINK_KEY)
            put("value", configJson)
        }
        db.insert("config", 5 /* CONFLICT_REPLACE */, cv)
    }

    fun loadSinkConfigJson(): String? =
        db.query("SELECT value FROM config WHERE key = ?", arrayOf(SINK_KEY)).use { c ->
            if (c.moveToNext()) c.getString(0) else null
        }

    /** Why forwarding is stopped (a configuration error), or null when it runs. */
    fun forwardBlockedReason(): String? =
        db.query("SELECT value FROM config WHERE key = ?", arrayOf(BLOCKED_KEY)).use { c ->
            if (c.moveToNext()) c.getString(0) else null
        }

    fun setForwardBlocked(reason: String) {
        val cv = ContentValues().apply {
            put("key", BLOCKED_KEY)
            put("value", reason.take(300))
        }
        db.insert("config", 5 /* CONFLICT_REPLACE */, cv)
    }

    fun clearForwardBlocked() {
        db.execSQL("DELETE FROM config WHERE key = ?", arrayOf(BLOCKED_KEY))
    }

    fun clearSinkConfig() {
        db.execSQL("DELETE FROM config WHERE key = ?", arrayOf(SINK_KEY))
    }

    /** A small private state value (scanner fingerprints, last data-use period). */
    fun getState(key: String): String? =
        db.query("SELECT value FROM config WHERE key = ?", arrayOf("state:$key")).use { c ->
            if (c.moveToNext()) c.getString(0) else null
        }

    fun putState(key: String, value: String) {
        val cv = ContentValues().apply {
            put("key", "state:$key")
            put("value", value)
        }
        db.insert("config", 5 /* CONFLICT_REPLACE */, cv)
    }

    // --- exploit traces (shared ExploitTraces.History) --------------------------------

    /** Latest OS_STARTUP time at or before (or, with [strict], before) [epoch]. */
    fun startupTime(epoch: Long, strict: Boolean): Long? =
        db.query(
            "SELECT MAX(event_time) FROM events WHERE tag = 'OS_STARTUP' AND event_time ${if (strict) "<" else "<="} ?",
            arrayOf(epoch),
        ).use { c -> if (c.moveToNext() && !c.isNull(0)) c.getLong(0) else null }

    /** OS_STARTUP events since [fromEpoch], with their event time. */
    fun startupsSince(fromEpoch: Long): List<Pair<FareroEvent, Long>> =
        eventsBetween(fromEpoch, null, tags = setOf("OS_STARTUP")).mapNotNull { e -> epochOf(e.timestamp)?.let { e to it } }

    /** Events with [tag] in [from]..[to] (epoch seconds, inclusive). */
    fun eventsOfTag(tag: String, from: Long, to: Long, limit: Int = 5_000): List<FareroEvent> =
        eventsBetween(from, to, limit = limit, tags = setOf(tag))

    /** True when an app looked up [domain] before [epoch]. Matches the stored JSON exactly. */
    fun domainSeenBefore(domain: String, epoch: Long): Boolean {
        val needle = "\"dns_query\":" + kotlinx.serialization.json.JsonPrimitive(domain).toString()
        return db.query(
            "SELECT 1 FROM events WHERE tag = 'DNS_QUERY' AND event_time < ? AND instr(json, ?) > 0 LIMIT 1",
            arrayOf<Any>(epoch, needle),
        ).use { it.moveToNext() }
    }

    /** True when [ruleId] already fired on this event, or (with [sinceEpoch]) on any event since then. */
    fun alertExists(ruleId: String, eventId: Long, timestamp: String, sinceEpoch: Long?): Boolean {
        db.query(
            "SELECT event_id, timestamp FROM alerts WHERE rule_id = ? ORDER BY id DESC LIMIT 500",
            arrayOf(ruleId),
        ).use { c ->
            while (c.moveToNext()) {
                if (c.getLong(0) == eventId && c.getString(1) == timestamp) return true
                if (sinceEpoch != null && (epochOf(c.getString(1)) ?: Long.MIN_VALUE) >= sinceEpoch) return true
            }
        }
        return false
    }

    /** Keys (event id, tag, time) of the stored security-log events in [from]..[to], to drop repeats. */
    fun securityKeys(from: Long, to: Long): Set<String> {
        val out = HashSet<String>()
        db.query(
            "SELECT event_id, tag, timestamp FROM events WHERE source = 'security_log' AND event_time BETWEEN ? AND ?",
            arrayOf(from, to),
        ).use { c -> while (c.moveToNext()) out.add("${c.getLong(0)}|${c.getString(1)}|${c.getString(2)}") }
        return out
    }

    // --- helpers ------------------------------------------------------------------

    private fun readRow(c: android.database.Cursor) = FareroEventRow(
        rowId = c.getLong(0), eventId = c.getLong(1), tag = c.getString(2),
        timestamp = c.getString(3), json = c.getString(4),
        deliveryState = DeliveryState.valueOf(c.getString(5)), attempts = c.getInt(6),
        createdAt = c.getLong(7),
    )

    private inline fun updateState(rowIds: List<Long>, body: (String, Array<Any?>) -> Unit) {
        if (rowIds.isEmpty()) return
        val placeholders = rowIds.joinToString(",") { "?" }
        body(placeholders, rowIds.toTypedArray())
    }

    private fun countWhere(where: String, args: Array<Any?>): Long =
        db.query("SELECT COUNT(*) FROM events WHERE $where", args).use { c ->
            if (c.moveToNext()) c.getLong(0) else 0L
        }

    companion object {
        private const val SINK_KEY = "sink"
        private const val BLOCKED_KEY = "forward_blocked"

        val json = Json { encodeDefaults = false; explicitNulls = false; ignoreUnknownKeys = true }

        @Volatile private var instance: EventStore? = null

        /** Open (once) the encrypted DB. Safe to call from any worker/thread. */
        fun get(context: Context): EventStore {
            instance?.let { return it }
            synchronized(this) {
                instance?.let { return it }
                val passphrase = DbKey.passphrase(context.applicationContext)
                System.loadLibrary("sqlcipher") // sqlcipher-android does not load itself
                val factory = SupportOpenHelperFactory(passphrase)
                val cfg = SupportSQLiteOpenHelper.Configuration.builder(context.applicationContext)
                    .name("farero.db")
                    .callback(Callback())
                    .build()
                val helper = factory.create(cfg)
                val store = EventStore(helper.writableDatabase)
                instance = store
                return store
            }
        }

        private class Callback : SupportSQLiteOpenHelper.Callback(DB_VERSION) {
            override fun onCreate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE events (" +
                        "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                        "event_id INTEGER NOT NULL, " +
                        "tag TEXT NOT NULL, " +
                        "timestamp TEXT NOT NULL, " +
                        "json TEXT NOT NULL, " +
                        "delivery_state TEXT NOT NULL, " +
                        "attempts INTEGER NOT NULL DEFAULT 0, " +
                        "matched INTEGER NOT NULL DEFAULT 0, " +
                        "created_at INTEGER NOT NULL, " +
                        "event_time INTEGER, " +
                        "source TEXT)",
                )
                db.execSQL("CREATE INDEX idx_events_time ON events(event_time)")
                db.execSQL("CREATE INDEX idx_events_state ON events(delivery_state)")
                db.execSQL("CREATE INDEX idx_events_created ON events(created_at)")
                db.execSQL("CREATE INDEX idx_events_tag ON events(tag)")
                db.execSQL("CREATE INDEX idx_events_matched ON events(matched)")
                db.execSQL(
                    "CREATE TABLE alerts (" +
                        "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                        "rule_id TEXT NOT NULL, " +
                        "level TEXT NOT NULL, " +
                        "event_id INTEGER NOT NULL, " +
                        "tag TEXT NOT NULL, " +
                        "timestamp TEXT NOT NULL, " +
                        "created_at INTEGER NOT NULL, " +
                        "detail TEXT)",
                )
                db.execSQL("CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            }

            override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {
                if (oldVersion < 2) {
                    // v2: event time and source columns (reports by period, retention per
                    // source) and the detail of an alert (for example the stalkerware family).
                    db.execSQL("ALTER TABLE events ADD COLUMN event_time INTEGER")
                    db.execSQL("ALTER TABLE events ADD COLUMN source TEXT")
                    db.execSQL("ALTER TABLE alerts ADD COLUMN detail TEXT")
                    db.execSQL("CREATE INDEX idx_events_time ON events(event_time)")
                    db.query("SELECT id, timestamp, json FROM events").use { c ->
                        while (c.moveToNext()) {
                            val src = runCatching { json.decodeFromString(FareroEvent.serializer(), c.getString(2)).source }
                                .getOrDefault("security_log")
                            db.execSQL(
                                "UPDATE events SET event_time = ?, source = ? WHERE id = ?",
                                arrayOf<Any?>(epochOf(c.getString(1)), src, c.getLong(0)),
                            )
                        }
                    }
                }
            }
        }

        private const val DB_VERSION = 2

        /** RFC 3339 time to epoch seconds, or null when it does not parse. */
        fun epochOf(timestamp: String): Long? =
            runCatching { java.time.Instant.parse(timestamp).epochSecond }.getOrNull()
    }
}
