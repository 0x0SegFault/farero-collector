// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.data.DataQuery
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DataQueryTest {
    private val dns = FareroEvent(
        timestamp = "2026-01-01T00:00:00Z", eventId = 1, tag = "DNS_QUERY", category = "network", source = "dns_vpn",
        deviceId = "d", packageName = "com.example.app", dnsQuery = "tracker.example.com", resolvedIps = listOf("192.0.2.7"),
        dnsBlocked = true,
    )

    @Test fun words_fields_and_not() {
        assertTrue(DataQuery.parse("").matches(dns))
        assertTrue(DataQuery.parse("TRACKER").matches(dns))
        assertTrue(DataQuery.parse("package_name:example").matches(dns))
        assertFalse(DataQuery.parse("package_name=example").matches(dns))
        assertTrue(DataQuery.parse("tag=dns_query dns_blocked=true").matches(dns))
        assertTrue(DataQuery.parse("resolved_ips=192.0.2.7").matches(dns))
        assertFalse(DataQuery.parse("tracker -package_name:example").matches(dns))
        assertFalse(DataQuery.parse("x").matches(null))
    }

    @Test fun the_database_filters_on_a_word_that_must_be_in_the_json() {
        assertEquals("tracker", DataQuery.parse("-foo dns_query:tracker").text)
        assertEquals(null, DataQuery.parse("-foo").text)
    }
}
