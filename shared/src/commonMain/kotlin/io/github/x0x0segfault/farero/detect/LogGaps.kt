// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.detect

import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * Lost security-log events. Android numbers the events of the security log one by one, from
 * the last restart (or from when logging was turned on). It keeps the events for Farero
 * only for a time: when Farero does not take them (Farero stopped, killed, or the phone made
 * too many events), Android drops the oldest. A jump in the numbers shows that loss.
 *
 * A number lower than the last one means a new count (restart, logging on again): not a loss.
 */
object LogGaps {

    /** The missing ids between [lastId] (the last id of the batch before) and the [ids] of a batch. */
    fun missing(lastId: Long?, ids: List<Long>): Long {
        var prev = lastId
        var lost = 0L
        for (id in ids) {
            if (prev != null && id > prev + 1) lost += id - prev - 1
            prev = id
        }
        return lost
    }

    /** A SECURITY_LOG_GAP event when [missing] events were lost, else null. */
    fun event(missing: Long, firstIdAfter: Long, timestamp: String, deviceId: String, eventId: Long): FareroEvent? =
        if (missing <= 0) null else FareroEvent(
            timestamp = timestamp, eventId = eventId, tag = "SECURITY_LOG_GAP", category = "system",
            source = "security_log", deviceId = deviceId, logMissingEvents = missing, logFirstIdAfter = firstIdAfter,
        )
}
