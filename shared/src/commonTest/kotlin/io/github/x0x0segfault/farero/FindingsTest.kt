// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.report.Findings
import io.github.x0x0segfault.farero.report.Signal
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FindingsTest {

    private fun ev(tag: String, ts: String, edit: FareroEvent.() -> FareroEvent = { this }) =
        FareroEvent(timestamp = ts, eventId = 1, tag = tag, category = "system", deviceId = "d").edit()

    // A typical border check: phone taken, restarted, PIN tried, USB plugged in, adb used.
    private val trip = listOf(
        ev("APP_PROCESS_START", "2026-11-20T08:00:00.000Z"),                                   // routine
        ev("OS_SHUTDOWN", "2026-11-20T09:58:00.000Z"),                                         // routine
        ev("OS_STARTUP", "2026-11-20T10:00:00.000Z") { copy(verifiedBootState = "green") },
        ev("KEYGUARD_DISMISS_AUTH_ATTEMPT", "2026-11-20T10:01:00.000Z") { copy(outcome = "failure") },
        ev("KEYGUARD_DISMISS_AUTH_ATTEMPT", "2026-11-20T10:02:00.000Z") { copy(outcome = "failure") },
        ev("KEYGUARD_DISMISS_AUTH_ATTEMPT", "2026-11-20T10:09:00.000Z") { copy(outcome = "success") }, // owner
        ev("MEDIA_MOUNT", "2026-11-20T10:03:00.000Z") { copy(mountPoint = "/mnt/media_rw/ABCD", volumeLabel = "") },
        ev("ADB_SHELL_CMD", "2026-11-20T10:04:00.000Z") { copy(command = "pm list packages") },
        ev("CERT_AUTHORITY_INSTALLED", "2026-11-20T10:05:00.000Z") { copy(outcome = "failure", certSubject = "CN=x") }, // failed: not notable
        ev("OS_STARTUP", "2026-12-01T07:00:00.000Z") { copy(verifiedBootState = "orange") },   // after the trip
    )

    @Test fun classifiesTheBorderCheckTraces() {
        val s = Findings.summarize(trip)
        assertEquals(10, s.eventCount)
        assertEquals(
            mapOf(
                Signal.REBOOT to 1, Signal.BOOT_NOT_GREEN to 1, Signal.UNLOCK_FAILED to 2,
                Signal.USB_STORAGE to 1, Signal.ADB to 1,
            ),
            s.counts,
        )
    }

    @Test fun timelineIsOldestFirstWithDetails() {
        val t = Findings.summarize(trip).timeline
        assertEquals(t.sortedBy { it.epochSeconds }, t)
        assertEquals("pm list packages", t.single { it.signal == Signal.ADB }.detail)
        assertEquals("/mnt/media_rw/ABCD", t.single { it.signal == Signal.USB_STORAGE }.detail)
        assertEquals("verified boot: orange", t.single { it.signal == Signal.BOOT_NOT_GREEN }.detail)
    }

    @Test fun windowKeepsOnlyTheTrip() {
        // 2026-11-20 00:00Z .. 2026-11-20 23:59:59Z
        val s = Findings.summarize(trip, fromEpoch = 1_795_132_800, toEpoch = 1_795_219_199)
        assertEquals(9, s.eventCount)
        assertTrue(Signal.BOOT_NOT_GREEN !in s.counts, "the December boot is outside the trip")
        assertEquals(1_795_132_800 + 8 * 3600L, s.firstEpoch)
    }

    @Test fun successfulOrRoutineEventsAreNotNotable() {
        assertNull(Findings.signalOf(ev("KEYGUARD_DISMISS_AUTH_ATTEMPT", "2026-11-20T10:00:00.000Z") { copy(outcome = "success") }))
        assertNull(Findings.signalOf(ev("APP_PROCESS_START", "2026-11-20T10:00:00.000Z")))
        assertNull(Findings.signalOf(ev("CERT_AUTHORITY_INSTALLED", "2026-11-20T10:00:00.000Z") { copy(outcome = "failure") }))
    }

    @Test fun emptyPeriodHasNoTimes() {
        val s = Findings.summarize(emptyList())
        assertEquals(0, s.eventCount)
        assertNull(s.firstEpoch)
        assertTrue(s.timeline.isEmpty())
    }
}
