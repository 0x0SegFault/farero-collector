// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.match.IocPack
import io.github.x0x0segfault.farero.match.RuleSet
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The Kotlin engine must give the same events and alerts as the reference engine
 * (farero-detect/scripts/hunt.py). The expected files were made by hunt.py from the same
 * made-up bug report. To refresh them, see farero-detect/parsers/README.md.
 */
class CaptureParserParityTest {

    private val json = Json { ignoreUnknownKeys = true }
    private val parser = CaptureParser(File("src/main/assets/farero-parsers.json").readText())
    private val fixture = File("src/test/resources/hunt/bugreport-example.txt")

    private val tombstones = listOf("tombstone_00", "tombstone_01").associateBy { "FS/data/tombstones/$it" }

    private fun events(): List<FareroEvent> {
        val needs = parser.needs("bugreport")
        val files = HashMap<String, CaptureParser.FileData>()
        files[CaptureParser.MAIN] = parser.collect(fixture.readLines().asSequence(), needs.getValue(CaptureParser.MAIN))
        for ((entry, name) in tombstones) {
            val need = parser.needFor(needs, entry)!!
            files[entry] = parser.collect(File("src/test/resources/hunt/$name").readLines().asSequence(), need)
        }
        return parser.parse("bugreport", files, deviceId = "bugreport", fallbackZone = null)
    }

    @Test fun eventsMatchTheReferenceEngine() {
        val expected = File("src/test/resources/hunt/bugreport-example.events.ndjson").readLines()
            .map { json.parseToJsonElement(it).jsonObject }
        val got = events().map { json.encodeToJsonElement(FareroEvent.serializer(), it).jsonObject.withoutNulls() }
        assertEquals(expected.size, got.size)
        for ((e, g) in expected.zip(got)) assertEquals(e.withoutNulls(), g)
    }

    @Test fun alertsMatchTheReferenceEngine() {
        val rules = json.decodeFromString(RuleSet.serializer(), File("src/main/assets/farero-rules.json").readText())
        val iocs = json.decodeFromString(IocPack.serializer(), File("src/main/assets/farero-iocs.json").readText())
        val matcher = SigmaMatcher(rules, iocs)
        val got = events().flatMap { e -> matcher.onEvent(e, 0).map { it.ruleId to e.eventId } }.toSet()
        val expected = json.parseToJsonElement(File("src/test/resources/hunt/bugreport-example.alerts.json").readText())
            .jsonArray.map { it.jsonObject["rule_id"]!!.jsonPrimitive.content to it.jsonObject["matched_event_id"]!!.jsonPrimitive.content.toLong() }
            .toSet()
        assertEquals(expected, got)
        assertTrue(got.any { it.first == "farero_appop_sideloaded_mic_camera" })
    }

    @Test fun intrusionLogMatchesTheReferenceEngine() {
        val lines = File("src/test/resources/hunt/intrusion-example.txt").readLines()
        assertTrue(CaptureParser.isIntrusionLog(lines.take(5)))
        val need = parser.needFor(parser.needs("intrusion_log"), "logs/2026-01-02.txt")!!
        val files = mapOf("logs/2026-01-02.txt" to parser.collect(lines.asSequence(), need))
        val got = parser.parse("intrusion_log", files, deviceId = "intrusion_log", fallbackZone = null)
            .map { json.encodeToJsonElement(FareroEvent.serializer(), it).jsonObject.withoutNulls() }
        val expected = File("src/test/resources/hunt/intrusion-example.events.ndjson").readLines()
            .map { json.parseToJsonElement(it).jsonObject.withoutNulls() }
        assertEquals(expected, got)
    }

    @Test fun androidQfIntrusionFolderIsRead() {
        // AndroidQF keeps the intrusion log in intrusion_logs/ (as MVT reads it).
        assertTrue(CaptureReader.isIntrusionEntry("intrusion_logs/2026-01-02.txt"))
        assertTrue(CaptureReader.isIntrusionEntry("phone/intrusion_logs/a.txt"))
        assertTrue(!CaptureReader.isIntrusionEntry("getprop.txt"))
        assertTrue(!CaptureReader.isIntrusionEntry("intrusion_logs/"))
        val lines = File("src/test/resources/hunt/intrusion-example.txt").readLines()
        val need = parser.needFor(parser.needs("intrusion_log"), "intrusion_logs/2026-01-02.txt")!!
        val files = mapOf("intrusion_logs/2026-01-02.txt" to parser.collect(lines.asSequence(), need))
        val got = parser.parse("intrusion_log", files, deviceId = "androidqf", fallbackZone = null)
        assertEquals(File("src/test/resources/hunt/intrusion-example.events.ndjson").readLines().size, got.size)
    }

    @Test fun keepsOnlyTheSectionsTheParsersRead() {
        val need = parser.needs("bugreport").getValue(CaptureParser.MAIN)
        val data = parser.collect(fixture.readLines().asSequence(), need)
        assertTrue("DUMP OF SERVICE package:" in data.sections)
        assertEquals(null, data.whole)
    }

    @Test fun crashFilesGiveTheProcessAndTheCause() {
        val crashes = events().filter { it.crashTag == "tombstone" }
        assertEquals(2, crashes.size)
        val daemon = crashes.first()
        assertEquals("/vendor/bin/example_daemon", daemon.processName)
        assertEquals(true, daemon.systemProcess)
        assertEquals("SIGABRT", daemon.crashSignal)
        assertEquals("example: buffer length check failed", daemon.crashAbort)
        assertEquals(false, crashes.last().systemProcess)
        assertEquals("null pointer dereference", crashes.last().crashCause)
    }

    @Test fun postureHasUpdateAndBackupDates() {
        val p = events().single { it.tag == "DEVICE_POSTURE" }
        assertEquals(false, p.securityPatchOutdated)
        assertEquals("2025-12-01T00:00:00Z", p.buildDate)
        assertEquals("2026-01-01T02:00:00Z", p.lastBackup)
    }

    @Test fun globPatternsMatchLikeFnmatch() {
        val pattern = "FS/data/tombstones/tombstone_[0-9][0-9]"
        assertTrue(CaptureParser.globMatches(pattern, "FS/data/tombstones/tombstone_07"))
        assertEquals(false, CaptureParser.globMatches(pattern, "FS/data/tombstones/tombstone_07.pb"))
        assertEquals(false, CaptureParser.globMatches(pattern, "FS/data/tombstones/tombstone_x1"))
        assertTrue(CaptureParser.globMatches("a/*.txt", "a/b.txt"))
        assertEquals(false, CaptureParser.globMatches("a.txt", "abtxt"))
        assertEquals(null, parser.needFor(parser.needs("bugreport"), "FS/data/tombstones/tombstone_07.pb"))
    }

    @Test fun formatFromZipEntries() {
        assertEquals("bugreport", CaptureParser.formatOf(listOf("bugreport-x-2026.txt", "FS/proc/x")))
        assertEquals("androidqf", CaptureParser.formatOf(listOf("a/packages.json", "a/getprop.txt", "a/dumpsys.txt")))
        assertEquals(null, CaptureParser.formatOf(listOf("photo.jpg")))
    }

    private fun JsonObject.withoutNulls() = JsonObject(filterValues { it.toString() != "null" })
}
