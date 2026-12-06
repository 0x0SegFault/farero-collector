// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.match.IocPack
import io.github.x0x0segfault.farero.match.RuleSet
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.report.CaptureReport
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CaptureReportTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun summary(self: String? = null): CaptureFindings.Summary {
        val parser = CaptureParser(File("src/main/assets/farero-parsers.json").readText())
        val text = File("src/test/resources/hunt/bugreport-example.txt").readLines().asSequence()
        val files = mapOf(CaptureParser.MAIN to parser.collect(text, parser.needs("bugreport").getValue(CaptureParser.MAIN)))
        val events = parser.parse("bugreport", files, "bugreport", null)
        val matcher = SigmaMatcher(
            json.decodeFromString(RuleSet.serializer(), File("src/main/assets/farero-rules.json").readText()),
            json.decodeFromString(IocPack.serializer(), File("src/main/assets/farero-iocs.json").readText()),
        )
        val flags = events.flatMap { e -> matcher.onEvent(e, 0).map { CaptureFindings.Flag(it.ruleId, it.level, it.detail, e.packageName, e.timestamp, e.tag) } }
        return CaptureFindings.summarize("bugreport", events, flags, self)
    }

    @Test fun summaryOrdersWhatToReadFirst() {
        val s = summary()
        assertEquals(3, s.apps)
        // The kernel crash (KASAN, memory error in a system process) and the USB keyboard add a medium and a low.
        assertEquals(listOf("high", "medium", "medium", "medium", "medium", "low", "low", "low", "low", "low", "low"), s.flags.map { it.level })
        // Installed with adb (com.android.shell) and reads the screen.
        assertEquals("farero_app_adb_installed_accessibility", s.flags.first().ruleId)
        assertEquals("com.example.helper", s.powers.first().packageName)
        assertTrue(s.powers.first().flagged)
        // Not from a store: the SMS, call and install powers are listed.
        assertTrue(s.powers.first().smsReceiver && s.powers.first().callReceiver && s.powers.first().installApps)
        // Not from a store and in the background first.
        assertEquals(CaptureFindings.PrivateOp.MICROPHONE, s.opUses.first().op)
        assertTrue(s.opUses.first().background)
        assertEquals(listOf("system_server_native_crash", "SYSTEM_TOMBSTONE", "last_kmsg"), s.crashes.map { it.crashTag })
        assertEquals(listOf("com.example.oldspy"), s.removed)
        assertEquals(listOf("com.example.helper", "com.example.notes"), s.battery.map { it.packageName })
        assertEquals("12.5", CaptureFindings.mah(s.battery.first().powerMah))
    }

    @Test fun ownAppIsLeftOut() {
        val s = summary(self = "com.example.helper")
        assertFalse(s.flags.any { it.packageName == "com.example.helper" })
        assertFalse(s.powers.any { it.packageName == "com.example.helper" })
        assertEquals(2, s.apps)
    }

    @Test fun reportHoldsFindingsOnly() {
        val text = CaptureReport.write(
            summary(), "Farero Collector test", "2026-01-03 10:00",
            s = { id, args -> "S$id" + args.joinToString(prefix = "(", postfix = ")") },
            ruleTitle = { "T:$it" }, ruleAdvice = { "A:$it" },
        )
        assertTrue("T:farero_appop_sideloaded_mic_camera" in text)
        assertTrue("A:farero_app_sideloaded_admin" in text)
        assertTrue("com.example.helper" in text)
        // The system app is in the bug report but is not a finding.
        assertFalse("com.example.system" in text)
    }
}
