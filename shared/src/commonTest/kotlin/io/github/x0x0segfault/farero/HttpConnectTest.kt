// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.wire.HttpConnect
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HttpConnectTest {

    @Test fun requestWithoutAuth() {
        assertEquals(
            "CONNECT siem.example:6514 HTTP/1.1\r\nHost: siem.example:6514\r\n\r\n",
            HttpConnect.request("siem.example", 6514),
        )
    }

    @Test fun requestWithBasicAuth() {
        val r = HttpConnect.request("siem.example", 6514, "alice", "s3cret")
        // base64("alice:s3cret") = YWxpY2U6czNjcmV0
        assertTrue("Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n" in r)
        assertTrue(r.endsWith("\r\n\r\n"))
    }

    @Test fun ipv6HostIsBracketed() {
        assertTrue(HttpConnect.request("2001:db8::1", 443).startsWith("CONNECT [2001:db8::1]:443 "))
    }

    @Test fun headerInjectionIsRejected() {
        assertFailsWith<IllegalArgumentException> {
            HttpConnect.request("evil\r\nX-Injected: 1", 443)
        }
        assertFailsWith<IllegalArgumentException> {
            HttpConnect.request("siem.example", 443, "bob\nX: y", "pw")
        }
    }

    @Test fun badPortIsRejected() {
        assertFailsWith<IllegalArgumentException> { HttpConnect.request("siem.example", 0) }
    }

    @Test fun statusCodeParsing() {
        assertEquals(200, HttpConnect.statusCode("HTTP/1.1 200 Connection established"))
        assertEquals(407, HttpConnect.statusCode("HTTP/1.0 407 Proxy Authentication Required"))
        assertNull(HttpConnect.statusCode("garbage"))
        assertNull(HttpConnect.statusCode("HTTP/1.1 abc"))
        assertFalse(HttpConnect.statusCode("HTTP/1.1 999 x") != null)
    }
}
