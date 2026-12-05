// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import io.github.x0x0segfault.farero.wire.SinkFormat
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SinkConfigTest {

    private fun https(url: String?, proxy: ProxyConfig? = null) =
        SinkConfig(type = SinkType.HTTPS, format = SinkFormat.SPLUNK_HEC, url = url, proxy = proxy)

    private fun syslog(host: String?, port: Int?, proxy: ProxyConfig? = null) =
        SinkConfig(type = SinkType.SYSLOG_TLS, format = SinkFormat.SYSLOG_RFC5424, host = host, port = port, proxy = proxy)

    @Test
    fun httpsUrlIsValid() {
        assertTrue(https("https://siem.example:8088").isValid())
    }

    @Test
    fun cleartextAndMissingUrlsAreRejected() {
        assertFalse(https("http://siem.example:8088").isValid())
        assertFalse(https("ftp://siem.example").isValid())
        assertFalse(https("HTTPS://siem.example").isValid()) // the scheme check is exact
        assertFalse(https("").isValid())
        assertFalse(https("   ").isValid())
        assertFalse(https(null).isValid())
    }

    @Test
    fun lineBreaksInUrlAreRejected() {
        assertFalse(https("https://siem.example\r\nX-Evil: 1").isValid())
        assertFalse(https("https://siem.example\n").isValid())
    }

    @Test
    fun syslogNeedsHostAndPortInRange() {
        assertTrue(syslog("siem.example", 6514).isValid())
        assertTrue(syslog("siem.example", 1).isValid())
        assertTrue(syslog("siem.example", 65535).isValid())
        assertFalse(syslog("siem.example", 0).isValid())
        assertFalse(syslog("siem.example", 65536).isValid())
        assertFalse(syslog("siem.example", -1).isValid())
        assertFalse(syslog("siem.example", null).isValid())
        assertFalse(syslog(null, 6514).isValid())
        assertFalse(syslog(" ", 6514).isValid())
        assertFalse(syslog("siem.example\r\n", 6514).isValid())
    }

    @Test
    fun proxyValidity() {
        assertTrue(ProxyConfig(ProxyType.HTTP, "proxy.lan", 3128).isValid())
        assertTrue(ProxyConfig(ProxyType.SOCKS5, "127.0.0.1", 9050, "user", "pass").isValid())
        assertFalse(ProxyConfig(ProxyType.HTTP, "", 3128).isValid())
        assertFalse(ProxyConfig(ProxyType.HTTP, "proxy.lan", 0).isValid())
        assertFalse(ProxyConfig(ProxyType.HTTP, "proxy.lan", 70000).isValid())
        assertFalse(ProxyConfig(ProxyType.HTTP, "proxy\r\n.lan", 3128).isValid())
        assertFalse(ProxyConfig(ProxyType.HTTP, "proxy.lan", 3128, "us\ner", "pass").isValid())
        assertFalse(ProxyConfig(ProxyType.HTTP, "proxy.lan", 3128, "user", "pa\rss").isValid())
    }

    @Test
    fun invalidProxyMakesTheSinkInvalid() {
        val bad = ProxyConfig(ProxyType.HTTP, "proxy.lan", 0)
        val good = ProxyConfig(ProxyType.SOCKS5, "127.0.0.1", 9050)
        assertFalse(https("https://siem.example", bad).isValid())
        assertFalse(syslog("siem.example", 6514, bad).isValid())
        assertTrue(https("https://siem.example", good).isValid())
        assertTrue(syslog("siem.example", 6514, good).isValid())
    }

    @Test
    fun batchSizeIsClamped() {
        assertEquals(1, https("https://x").copy(batchSize = 0).effectiveBatchSize())
        assertEquals(1000, https("https://x").copy(batchSize = 50_000).effectiveBatchSize())
        assertEquals(200, https("https://x").effectiveBatchSize())
    }

    @Test
    fun sinksFactoryPicksTheTransportAndRefusesInvalidConfig() {
        assertTrue(Sinks.create(https("https://siem.example")) is HttpSink)
        assertTrue(Sinks.create(syslog("siem.example", 6514)) is SyslogTlsSink)
        assertNull(Sinks.create(https("http://siem.example")))
        assertNull(Sinks.create(syslog("siem.example", 0)))
    }
}
