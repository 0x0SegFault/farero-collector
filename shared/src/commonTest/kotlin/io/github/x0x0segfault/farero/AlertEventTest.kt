// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.wire.AlertEvent
import io.github.x0x0segfault.farero.wire.EventCodec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AlertEventTest {
    private val dns = FareroEvent(
        timestamp = "2026-12-06T06:21:00Z", eventId = 42, tag = "DNS_QUERY", category = "network",
        source = "network_log", deviceId = "d1", packageName = "com.example.spy", dnsQuery = "c2.example.com",
    )
    private val hit = SigmaMatcher.Hit("farero_dns_stalkerware_domain", "high", "ExampleSpy")

    @Test fun alertKeepsContextAndPointsBack() {
        val a = AlertEvent.from(hit, dns)
        assertEquals(AlertEvent.TAG, a.tag)
        assertEquals(AlertEvent.SOURCE, a.source)
        assertEquals("farero_dns_stalkerware_domain", a.ruleId)
        assertEquals("high", a.ruleLevel)
        assertEquals("ExampleSpy", a.ruleDetail)
        assertEquals(42L, a.matchedEventId)
        assertEquals("DNS_QUERY", a.matchedTag)
        assertEquals("network_log", a.matchedSource)
        assertEquals("c2.example.com", a.dnsQuery)
        assertEquals("com.example.spy", a.packageName)
        assertEquals("error", a.logLevel)
        assertTrue(EventCodec.toJson(a).contains("\"rule_id\":\"farero_dns_stalkerware_domain\""))
    }

    @Test fun cefSignsAlertsByRule() {
        val cef = EventCodec.cef(AlertEvent.from(hit, dns))
        val header = cef.substringBefore("|deviceExternalId").split("|")
        assertEquals("farero_dns_stalkerware_domain", header[4])
        assertEquals("8", header[6])
        assertTrue("cs1=ExampleSpy" in cef)
        assertTrue("dhost=c2.example.com" in cef)
        assertTrue("cn1=42" in cef)
    }
}
