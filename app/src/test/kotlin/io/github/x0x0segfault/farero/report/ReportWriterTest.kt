// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.report

import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.store.AlertRow
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportWriterTest {

    private val texts = ReportTexts(
        title = "Report", appLine = "App 1.0", deviceLine = "Device: %1\$s",
        periodLine = "Period: %1\$s to %2\$s", allTime = "none", madeLine = "Made: %1\$s",
        summaryHeading = "Summary", summaryLine = "%1\$d events, %2\$d flags, %3\$d notable",
        lookHeading = "Look", nothingNotable = "Nothing", flagsHeading = "Flags", noFlags = "No flags",
        timelineHeading = "Timeline", notesHeading = "Notes", notes = listOf("note one"),
        signalLabel = { it.name }, signalMeaning = { "means ${it.name}" },
        ruleTitle = { "title:$it" }, ruleAdvice = { if (it == "r1") "do this" else "" },
    )

    private fun ev(tag: String, ts: String, edit: FareroEvent.() -> FareroEvent = { this }) =
        FareroEvent(timestamp = ts, eventId = 1, tag = tag, category = "system", deviceId = "d").edit()

    private val events = listOf(
        ev("OS_STARTUP", "2026-11-20T10:00:00.000Z") { copy(verifiedBootState = "green") },
        ev("ADB_SHELL_CMD", "2026-11-20T10:04:00.000Z") { copy(command = "pm list packages") },
        ev("APP_PROCESS_START", "2026-11-20T11:00:00.000Z"),
        ev("ADB_SHELL_CMD", "2026-12-01T10:00:00.000Z") { copy(command = "later") },
    )
    private val alerts = listOf(
        AlertRow(1, "r1", "high", 2, "ADB_SHELL_CMD", "2026-11-20T10:04:00Z", 0),
        AlertRow(2, "r2", "low", 4, "ADB_SHELL_CMD", "2026-12-01T10:00:00Z", 0),
    )
    private val nov20 = ReportPeriod(1_795_132_800, 1_795_219_199)
    private val made = Instant.parse("2026-12-05T12:00:00Z")

    @Test fun reportHoldsOnlyThePeriod() {
        val r = ReportWriter.write(texts, "dev-1", made, nov20, events, alerts)
        assertTrue(r, r.contains("Device: dev-1"))
        assertTrue(r, r.contains("3 events, 1 flags, 2 notable"))
        assertTrue(r, r.contains("title:r1"))
        assertTrue(r, r.contains("  do this"))
        assertFalse("the December flag is outside the period", r.contains("title:r2"))
        assertTrue(r, r.contains("ADB  pm list packages"))
        assertFalse(r.contains("later"))
        assertTrue(r, r.contains("• ADB × 1"))
        assertTrue(r, r.contains("• note one"))
    }

    @Test fun mostSeriousSignalFirst() {
        val r = ReportWriter.write(texts, "d", made, nov20, events, alerts)
        assertTrue(r.indexOf("• REBOOT") < r.indexOf("• ADB"))
    }

    @Test fun emptyPeriodSaysSo() {
        val r = ReportWriter.write(texts, "d", made, ReportPeriod(null, null), emptyList(), emptyList())
        assertTrue(r, r.contains("Period: none to none"))
        assertTrue(r, r.contains("Nothing"))
        assertTrue(r, r.contains("No flags"))
        assertFalse("no timeline heading without notable events", r.contains("TIMELINE"))
    }

    @Test fun flagNamesTheFamilyAndCountsTheNetworkLog() {
        val dnsFlag = AlertRow(3, "r3", "high", 9, "DNS_QUERY", "2026-11-20T10:30:00Z", 0, detail = "TheTruthSpy")
        val r = ReportWriter.write(texts, "d", made, nov20, events, alerts + dnsFlag, totalEvents = 5000)
        assertTrue(r, r.contains("title:r3 (TheTruthSpy)"))
        assertTrue(r, r.contains("5000 events, 2 flags"))
    }

    @Test fun rawLogKeepsThePeriodOneLinePerEvent() {
        val raw = ReportWriter.rawNdjson(events, nov20) { "{\"tag\":\"${it.tag}\"}" }
        assertEquals(listOf("OS_STARTUP", "ADB_SHELL_CMD", "APP_PROCESS_START").map { "{\"tag\":\"$it\"}" }, raw.trimEnd().lines())
    }
}
