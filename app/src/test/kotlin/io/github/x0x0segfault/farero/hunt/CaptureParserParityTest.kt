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

    private fun events(): List<FareroEvent> {
        val needs = parser.needs("bugreport")
        val files = mapOf(CaptureParser.MAIN to parser.collect(fixture.readLines().asSequence(), needs.getValue(CaptureParser.MAIN)))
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

    @Test fun keepsOnlyTheSectionsTheParsersRead() {
        val need = parser.needs("bugreport").getValue(CaptureParser.MAIN)
        val data = parser.collect(fixture.readLines().asSequence(), need)
        assertTrue("DUMP OF SERVICE package:" in data.sections)
        assertEquals(null, data.whole)
    }

    @Test fun formatFromZipEntries() {
        assertEquals("bugreport", CaptureParser.formatOf(listOf("bugreport-x-2026.txt", "FS/proc/x")))
        assertEquals("androidqf", CaptureParser.formatOf(listOf("a/packages.json", "a/getprop.txt", "a/dumpsys.txt")))
        assertEquals(null, CaptureParser.formatOf(listOf("photo.jpg")))
    }

    private fun JsonObject.withoutNulls() = JsonObject(filterValues { it.toString() != "null" })
}
