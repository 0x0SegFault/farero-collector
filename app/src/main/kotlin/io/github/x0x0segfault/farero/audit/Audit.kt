// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.audit

import android.content.Context
import io.github.x0x0segfault.farero.store.EventStore
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import java.time.Instant

/**
 * What Farero did: each read of the phone, each send to a server, each download. Kept on the
 * phone in the encrypted store (the last [MAX] entries) and shown on the Status screen, so the
 * person can check that Farero sends only what they set up. Never sent anywhere.
 */
object Audit {
    enum class Kind { SCAN, CRASH_RECORDS, FORWARD, FEED, HUNT, BACKUP, REPORT, BOOT_CHECK, ACCESS_CHANGE, DNS_MONITOR }

    @Serializable
    data class Entry(val time: String, val kind: Kind, val count: Int? = null, val to: String? = null, val ok: Boolean = true)

    private const val KEY = "audit_v1"
    private const val MAX = 300
    private val lock = Any()
    private val serializer = ListSerializer(Entry.serializer())

    fun add(context: Context, kind: Kind, count: Int? = null, to: String? = null, ok: Boolean = true) {
        runCatching {
            val store = EventStore.get(context)
            synchronized(lock) {
                val list = read(store) + Entry(Instant.now().toString(), kind, count, to, ok)
                store.putState(KEY, EventStore.json.encodeToString(serializer, list.takeLast(MAX)))
            }
        }
    }

    /** Newest first. */
    fun recent(context: Context, limit: Int = MAX): List<Entry> =
        runCatching { read(EventStore.get(context)).asReversed().take(limit) }.getOrDefault(emptyList())

    private fun read(store: EventStore): List<Entry> =
        store.getState(KEY)?.let { runCatching { EventStore.json.decodeFromString(serializer, it) }.getOrNull() }.orEmpty()

    /** Only the host of a URL: no path, no token. */
    fun hostOf(url: String?): String? = url?.let { runCatching { java.net.URI(it).host }.getOrNull() }
}
