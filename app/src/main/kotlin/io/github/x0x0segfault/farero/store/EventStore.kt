// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.store

import android.content.ContentValues
import android.content.Context
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import io.github.x0x0segfault.farero.crypto.DbKey
import io.github.x0x0segfault.farero.match.SigmaMatcher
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
        }
        db.insert("alerts", 0, cv)
    }

    fun recentAlerts(limit: Int): List<AlertRow> {
        val rows = ArrayList<AlertRow>()
        db.query(
            "SELECT id, rule_id, level, event_id, tag, timestamp, created_at " +
                "FROM alerts ORDER BY id DESC LIMIT ?",
            arrayOf(limit),
        ).use { c ->
            while (c.moveToNext()) {
                rows.add(
                    AlertRow(
                        rowId = c.getLong(0), ruleId = c.getString(1), level = c.getString(2),
                        eventId = c.getLong(3), tag = c.getString(4), timestamp = c.getString(5),
                        createdAt = c.getLong(6),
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
                        "created_at INTEGER NOT NULL)",
                )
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
                        "created_at INTEGER NOT NULL)",
                )
                db.execSQL("CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            }

            override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {
                // v1 only so far; future migrations go here.
            }
        }

        private const val DB_VERSION = 1
    }
}
