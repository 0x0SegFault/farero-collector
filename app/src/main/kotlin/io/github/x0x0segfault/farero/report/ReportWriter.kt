// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.report

import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.store.AlertRow
import java.time.Instant

/** A period in epoch seconds; null ends are open (from the first or to the last event). */
data class ReportPeriod(val fromEpoch: Long?, val toEpoch: Long?)

/**
 * Builds a plain-text report a person can read and send (for example by Signal to a
 * helpline): what the rules flagged, what in the log may need a look, and a timeline.
 * Plain UTF-8 text on purpose: it opens everywhere, runs no code, and prints. Times are UTC
 * so two people in different time zones read the same thing.
 */
object ReportWriter {

    fun write(
        texts: ReportTexts,
        deviceId: String,
        madeAt: Instant,
        period: ReportPeriod,
        events: List<FareroEvent>,
        alerts: List<AlertRow>,
        /** All events of the period when [events] leaves out the network log; null = events.size. */
        totalEvents: Long? = null,
    ): String {
        val summary = Findings.summarize(events, period.fromEpoch, period.toEpoch)
        val flags = alerts
            .mapNotNull { a -> runCatching { Instant.parse(a.timestamp).epochSecond }.getOrNull()?.let { a to it } }
            .filter { (_, t) -> (period.fromEpoch == null || t >= period.fromEpoch) && (period.toEpoch == null || t <= period.toEpoch) }
            .sortedBy { it.second }
            .map { it.first }

        fun utc(epoch: Long?) = epoch?.let { Instant.ofEpochSecond(it).toString() } ?: texts.allTime
        val out = StringBuilder()
        fun line(s: String = "") = out.append(s).append('\n')
        fun heading(s: String) { line(); line(s.uppercase()); line("-".repeat(s.length)) }

        line(texts.title.uppercase())
        line(texts.appLine)
        line(texts.deviceLine.format(deviceId))
        line(texts.periodLine.format(utc(period.fromEpoch ?: summary.firstEpoch), utc(period.toEpoch ?: summary.lastEpoch)))
        line(texts.madeLine.format(madeAt.epochSecond.let { Instant.ofEpochSecond(it).toString() }))

        heading(texts.summaryHeading)
        line(texts.summaryLine.format(totalEvents ?: summary.eventCount.toLong(), flags.size, summary.timeline.size))

        heading(texts.lookHeading)
        if (summary.counts.isEmpty()) {
            line(texts.nothingNotable)
        } else {
            // Most serious first: the order of the Signal enum, which starts with boot and access.
            for ((signal, count) in summary.counts.entries.sortedBy { it.key.ordinal }) {
                line("• ${texts.signalLabel(signal)} × $count")
                line("  ${texts.signalMeaning(signal)}")
            }
        }

        heading(texts.flagsHeading)
        if (flags.isEmpty()) {
            line(texts.noFlags)
        } else {
            for (a in flags) {
                line("${a.timestamp}  ${a.level.uppercase()}  ${texts.ruleTitle(a.ruleId)}" + (a.detail?.let { " ($it)" } ?: ""))
                texts.ruleAdvice(a.ruleId).takeIf { it.isNotBlank() }?.let { line("  $it") }
            }
        }

        if (summary.timeline.isNotEmpty()) {
            heading(texts.timelineHeading)
            for (n in summary.timeline) {
                line(listOfNotNull(n.timestamp, texts.signalLabel(n.signal), n.detail).joinToString("  "))
            }
        }

        heading(texts.notesHeading)
        texts.notes.forEach { line("• $it") }
        return out.toString()
    }

    /** The raw events of the period as NDJSON (one JSON event per line), for an analyst. */
    fun rawNdjson(events: List<FareroEvent>, period: ReportPeriod, encode: (FareroEvent) -> String): String {
        val sb = StringBuilder()
        for (e in events) {
            val t = runCatching { Instant.parse(e.timestamp).epochSecond }.getOrNull() ?: continue
            if ((period.fromEpoch != null && t < period.fromEpoch) || (period.toEpoch != null && t > period.toEpoch)) continue
            sb.append(encode(e)).append('\n')
        }
        return sb.toString()
    }
}
