// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.managed

import io.github.x0x0segfault.farero.net.ProxyType
import io.github.x0x0segfault.farero.net.SinkType
import io.github.x0x0segfault.farero.store.AlertMode
import io.github.x0x0segfault.farero.wire.SinkFormat
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ManagedConfigTest {

    @Test
    fun nothingSetChangesNothing() {
        val p = ManagedConfig.parse(emptyMap())
        assertTrue(p.empty)
        assertFalse(p.locked)
    }

    @Test
    fun syslogServerFromTheMdm() {
        val p = ManagedConfig.parse(mapOf(
            "siem_type" to "syslog_tls", "siem_host" to "siem.example.com", "siem_port" to 6514,
            "network_logging" to false, "alert_mode" to "detailed", "lock_settings" to true,
        ))
        val sink = assertNotNull(p.sink).let { p.sink!! }
        assertEquals(SinkType.SYSLOG_TLS, sink.type)
        assertEquals(SinkFormat.SYSLOG_RFC5424, sink.format)
        assertEquals("siem.example.com", sink.host)
        assertEquals(false, p.networkLogging)
        assertEquals(AlertMode.DETAILED, p.alertMode)
        assertTrue(p.locked)
    }

    @Test
    fun httpsHecWithProxyAndPortAsText() {
        val p = ManagedConfig.parse(mapOf(
            "siem_type" to "HTTPS", "siem_format" to "splunk_hec", "siem_url" to "https://siem.example.com:8088",
            "siem_token" to "t0ken", "proxy_type" to "socks5", "proxy_host" to "127.0.0.1", "proxy_port" to "9050",
        ))
        val sink = p.sink!!
        assertEquals(SinkFormat.SPLUNK_HEC, sink.format)
        assertEquals(ProxyType.SOCKS5, sink.proxy?.type)
        assertEquals(9050, sink.proxy?.port)
        assertEquals("t0ken", sink.token)
    }

    @Test
    fun incompleteOrPlainServerIsRefused() {
        assertNull(ManagedConfig.parse(mapOf("siem_type" to "syslog_tls")).sink)
        val plain = ManagedConfig.parse(mapOf("siem_type" to "https", "siem_url" to "http://siem.example.com"))
        assertNull(plain.sink)
        assertNotNull(plain.sinkError)
        assertNotNull(ManagedConfig.parse(mapOf("siem_type" to "ftp")).sinkError)
    }

    @Test
    fun blankValuesAreNotSet() {
        val p = ManagedConfig.parse(mapOf("siem_type" to "  ", "alert_mode" to "", "proxy_type" to "none"))
        assertTrue(p.empty)
    }
}
