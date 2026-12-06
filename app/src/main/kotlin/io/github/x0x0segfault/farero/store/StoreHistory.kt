// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.store

import io.github.x0x0segfault.farero.detect.ExploitTraces
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlin.math.abs

/** The event store, as the history the exploit-trace rules ask about. */
class StoreHistory(private val store: EventStore, override val lockSecure: Boolean?) : ExploitTraces.History {

    override fun lastStartupAtOrBefore(epoch: Long) = store.startupTime(epoch, strict = false)

    override fun startupBefore(epoch: Long) = store.startupTime(epoch, strict = true)

    override fun exists(tag: String, from: Long, to: Long, outcome: String?): Boolean =
        store.eventsOfTag(tag, from, to).any { outcome == null || it.outcome == outcome }

    override fun plainHttpConnect(pkg: String, from: Long, to: Long): Boolean =
        store.eventsOfTag("NETWORK_CONNECT", from, to).any { it.packageName == pkg && it.dstPort == 80 }

    override fun domainSeenBefore(domain: String, epoch: Long) = store.domainSeenBefore(domain, epoch)

    override fun preRebootLogsRead(startupEpoch: Long): Boolean =
        PreRebootState.bootsRead(store).any { abs(it - startupEpoch / 60) <= BOOT_MATCH_MINUTES }

    override fun alreadyFlagged(ruleId: String, anchor: FareroEvent, sinceEpoch: Long?) =
        store.alertExists(ruleId, anchor.eventId, anchor.timestamp, sinceEpoch)

    private companion object {
        /** The OS_STARTUP event comes some seconds after the kernel start; allow a few minutes. */
        const val BOOT_MATCH_MINUTES = 5
    }
}

/** Which boots (start minute, epoch minutes) had their logs from before the restart read. */
object PreRebootState {
    private const val KEY = "preboot_read"
    private const val KEEP = 20

    fun bootsRead(store: EventStore): List<Long> =
        store.getState(KEY)?.split(',')?.mapNotNull { it.toLongOrNull() }.orEmpty()

    fun markRead(store: EventStore, bootMinute: Long) {
        val list = (bootsRead(store) + bootMinute).distinct().takeLast(KEEP)
        store.putState(KEY, list.joinToString(","))
    }
}
