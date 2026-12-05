// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.intel

import io.github.x0x0segfault.farero.match.IocPack
import io.github.x0x0segfault.farero.store.EventStore
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer

/** Where a feed comes from and how to read it. */
enum class FeedKind {
    /** A STIX 2.1 bundle at a URL (OpenCTI export, MVT indicator file). */
    STIX_URL,
    /** A TAXII 2.1 collection (OpenCTI, other CTI platforms): the collection's objects URL. */
    TAXII,
    /** A MISP instance: base URL and an API key; attributes from restSearch. */
    MISP_API,
    /** A MISP feed folder (manifest.json and one file per event), e.g. a public MISP feed. */
    MISP_FEED,
    /** A plain list, one IOC per line, of one type. */
    PLAIN_URL,
}

/**
 * One threat-intel feed the user added. Stored in the encrypted database, because [token]
 * is a secret (MISP API key, TAXII bearer token).
 */
@Serializable
data class FeedConfig(
    val id: String,
    val name: String,
    val kind: FeedKind,
    val url: String,
    val token: String? = null,
    /** For [FeedKind.PLAIN_URL]: what each line is. */
    val plainType: IocType? = null,
    /** PEM of a CA to trust for this server only (self-hosted MISP or OpenCTI). */
    val pinnedCaPem: String? = null,
    /** Use the SIEM proxy (for example Tor through Orbot) for this feed too. */
    val useSinkProxy: Boolean = true,
    /** MISP: attributes of the last N days. */
    val mispDays: Int = 365,
    /** MISP: only attributes marked for detection (to_ids). */
    val onlyToIds: Boolean = true,
    val enabled: Boolean = true,
) {
    fun isValid(): Boolean =
        name.isNotBlank() && url.startsWith("https://") && '\n' !in url && '\r' !in url &&
            (token?.none { it == '\n' || it == '\r' } ?: true) &&
            (kind != FeedKind.PLAIN_URL || plainType != null)
}

@Serializable
data class FeedStatus(
    val lastRunEpoch: Long? = null,
    val count: Int = 0,
    val skipped: Int = 0,
    val error: String? = null,
)

/** Feed configs, their last status and their parsed IOCs, in the encrypted store. */
class FeedStore(private val store: EventStore) {

    fun all(): List<FeedConfig> = store.getState(KEY)?.let {
        runCatching { EventStore.json.decodeFromString(LIST, it) }.getOrNull()
    }.orEmpty()

    fun save(feed: FeedConfig) {
        val list = all().filter { it.id != feed.id } + feed
        store.putState(KEY, EventStore.json.encodeToString(LIST, list))
    }

    fun remove(id: String) {
        store.putState(KEY, EventStore.json.encodeToString(LIST, all().filter { it.id != id }))
        store.putState(PACK + id, "")
        store.putState(STATUS + id, "")
    }

    fun status(id: String): FeedStatus = store.getState(STATUS + id)?.takeIf { it.isNotBlank() }?.let {
        runCatching { EventStore.json.decodeFromString(FeedStatus.serializer(), it) }.getOrNull()
    } ?: FeedStatus()

    fun setStatus(id: String, s: FeedStatus) = store.putState(STATUS + id, EventStore.json.encodeToString(FeedStatus.serializer(), s))

    fun pack(id: String): IocPack? = store.getState(PACK + id)?.takeIf { it.isNotBlank() }?.let {
        runCatching { EventStore.json.decodeFromString(IocPack.serializer(), it) }.getOrNull()
    }

    fun setPack(id: String, pack: IocPack) = store.putState(PACK + id, EventStore.json.encodeToString(IocPack.serializer(), pack))

    /** All enabled feeds' IOCs as one pack. */
    fun mergedPack(): IocPack = all().filter { it.enabled }.mapNotNull { pack(it.id) }
        .fold(IocPack.EMPTY) { acc, p -> acc.merge(p) }

    private companion object {
        const val KEY = "feeds_v1"
        const val PACK = "feed_pack:"
        const val STATUS = "feed_status:"
        val LIST = ListSerializer(FeedConfig.serializer())
    }
}
