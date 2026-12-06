// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.wire

import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * A hit of an on-phone rule (low-signal rule or IOC match) as an event of its own, so it
 * goes to the SIEM with the raw log. It keeps the fields of the event that matched
 * (package, domain, address, hashes) so the SIEM needs no join, and points back to that
 * event by its event_id and tag.
 */
object AlertEvent {
    const val TAG = "FARERO_ALERT"
    const val SOURCE = "farero_alert"

    fun from(hit: SigmaMatcher.Hit, matched: FareroEvent): FareroEvent = matched.copy(
        tag = TAG,
        category = "detection",
        source = SOURCE,
        logLevel = when (hit.level) {
            "critical", "high" -> "error"
            "medium" -> "warn"
            else -> "info"
        },
        ruleId = hit.ruleId,
        ruleLevel = hit.level,
        ruleDetail = hit.detail,
        matchedEventId = matched.eventId,
        matchedTag = matched.tag,
        matchedSource = matched.source,
    )
}
