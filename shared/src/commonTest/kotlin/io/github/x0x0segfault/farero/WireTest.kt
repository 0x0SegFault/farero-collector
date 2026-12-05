package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.wire.EventCodec
import io.github.x0x0segfault.farero.wire.SinkFormat
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertTrue

class WireTest {

    private val event = FareroEvent(
        timestamp = "2026-12-04T10:00:00.000Z",
        eventId = 42,
        tag = "CERT_AUTHORITY_INSTALLED",
        category = "admin",
        deviceId = "dev-abc",
        collectorVersion = "0.1.0",
        outcome = "success",
        certSubject = "CN=rogue",
    )

    @Test fun ndjsonIsOneJsonLineWithFields() {
        val s = EventCodec.encode(event, SinkFormat.NDJSON)
        assertTrue(s.startsWith("{") && s.endsWith("}"))
        assertContains(s, "\"tag\":\"CERT_AUTHORITY_INSTALLED\"")
        assertContains(s, "\"event_id\":42")
        assertTrue('\n' !in s, "NDJSON event must be a single line")
    }

    @Test fun splunkHecWrapsEventObject() {
        val s = EventCodec.encode(event, SinkFormat.SPLUNK_HEC)
        assertContains(s, "\"sourcetype\":\"farero:android\"")
        assertContains(s, "\"host\":\"dev-abc\"")
        assertContains(s, "\"event\":{")
        assertContains(s, "\"time\":")
    }

    @Test fun syslog5424HasPriVersionAndStructuredData() {
        val s = EventCodec.encode(event, SinkFormat.SYSLOG_RFC5424)
        // facility 13 (104) + severity 6 (info) = 110
        assertTrue(s.startsWith("<110>1 "), "bad header: ${s.take(20)}")
        assertContains(s, "2026-12-04T10:00:00.000Z")
        assertContains(s, "farero-collector")
        assertContains(s, "CERT_AUTHORITY_INSTALLED")
        assertContains(s, "[farero@32473 ")
        assertContains(s, "outcome=\"success\"")
        assertContains(s, "﻿{") // BOM then JSON MSG
    }

    @Test fun cefHasHeaderAndExtension() {
        val s = EventCodec.encode(event, SinkFormat.CEF)
        assertTrue(s.startsWith("CEF:0|CabaneLab|FareroCollector|0.1.0|CERT_AUTHORITY_INSTALLED|"))
        assertContains(s, "deviceExternalId=dev-abc")
        assertContains(s, "cat=admin")
    }

    @Test fun cefEscapesPipeAndEquals() {
        val e = event.copy(tag = "A|B", certSubject = "CN=x")
        val s = EventCodec.cef(e)
        assertContains(s, "A\\|B")       // header pipe escaped
        assertContains(s, "msg=CN\\=x")  // extension '=' escaped
    }
}
