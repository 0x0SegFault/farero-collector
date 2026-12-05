// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import io.github.x0x0segfault.farero.wire.SinkFormat
import kotlinx.coroutines.runBlocking
import okhttp3.internal.tls.OkHostnameVerifier
import org.junit.After
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLServerSocket

/**
 * SyslogTlsSink against a local TLS server. Checks RFC 6587 octet-counting framing and
 * that a certificate for another host name is refused.
 */
class SyslogTlsSinkTest {

    private var server: SSLServerSocket? = null

    @After
    fun tearDown() {
        runCatching { server?.close() }
    }

    /** Starts a TLS server with a certificate for [names]; the future holds all bytes it got. */
    private fun startServer(vararg names: String): CompletableFuture<ByteArray> {
        val factory = TestPki.serverHandshake(*names).sslContext().serverSocketFactory
        val s = factory.createServerSocket(0, 1, InetAddress.getLoopbackAddress()) as SSLServerSocket
        server = s
        return CompletableFuture.supplyAsync {
            s.accept().use { c ->
                c.soTimeout = 5_000
                runCatching { c.getInputStream().readBytes() }.getOrDefault(ByteArray(0))
            }
        }
    }

    private fun config(format: SinkFormat = SinkFormat.SYSLOG_RFC5424, host: String = "localhost") = SinkConfig(
        type = SinkType.SYSLOG_TLS,
        format = format,
        host = host,
        port = server!!.localPort,
        pinnedCaPem = TestPki.rootCaPem,
    )

    @Test
    fun octetCountedRfc5424OverTls() {
        val received = startServer("localhost")
        val result = runBlocking { SyslogTlsSink(config()).send(listOf(TestPki.event(1), TestPki.event(2))) }
        assertEquals(SendResult.Ack, result)

        val frames = parseOctetCounted(received.get(5, TimeUnit.SECONDS))
        assertEquals(2, frames.size)
        frames.forEach { assertTrue(it, it.startsWith("<110>1 2026-12-05T08:00:00Z test-device farero-collector - ADB_SHELL_CMD ")) }
    }

    @Test
    fun cefRidesTheSameFraming() {
        val received = startServer("localhost")
        val result = runBlocking { SyslogTlsSink(config(SinkFormat.CEF)).send(listOf(TestPki.event(1))) }
        assertEquals(SendResult.Ack, result)
        val frames = parseOctetCounted(received.get(5, TimeUnit.SECONDS))
        assertTrue(frames.single().startsWith("CEF:0|"))
    }

    @Test
    fun certificateForAnotherHostBlocksTheQueue() {
        val received = startServer("other.example") // trusted CA, wrong name
        val result = runBlocking { SyslogTlsSink(config()).send(listOf(TestPki.event(1))) }
        assertTrue("$result", result is SendResult.Blocked)
        assertEquals(0, received.get(5, TimeUnit.SECONDS).size) // no event bytes left the phone
    }

    @Test
    fun untrustedCertificateBlocksAndSendsNothing() {
        val received = startServer("localhost")
        val otherCa = okhttp3.tls.HeldCertificate.Builder().certificateAuthority(0).build()
        val cfg = config().copy(pinnedCaPem = otherCa.certificatePem())
        val result = runBlocking { SyslogTlsSink(cfg).send(listOf(TestPki.event(1))) }
        assertTrue("$result", result is SendResult.Blocked)
        assertEquals(0, received.get(5, TimeUnit.SECONDS).size)
    }

    /** Splits `<len> <msg><len> <msg>...` (RFC 6587 section 3.4.1); len counts UTF-8 bytes. */
    private fun parseOctetCounted(bytes: ByteArray): List<String> {
        val out = mutableListOf<String>()
        var i = 0
        while (i < bytes.size) {
            val space = (i until bytes.size).first { bytes[it] == ' '.code.toByte() }
            val len = String(bytes, i, space - i, Charsets.US_ASCII).toInt()
            out += String(bytes, space + 1, len, Charsets.UTF_8)
            i = space + 1 + len
        }
        return out
    }

    companion object {
        private var saved: HostnameVerifier? = null

        /**
         * TlsFactory.verifyHostname uses the platform default verifier. On Android that is a
         * real RFC 2818 check. On a plain JVM the default refuses every name, so the tests
         * install OkHttp's verifier (the same rules Android uses) for the run.
         */
        @JvmStatic
        @BeforeClass
        fun installAndroidLikeVerifier() {
            saved = HttpsURLConnection.getDefaultHostnameVerifier()
            HttpsURLConnection.setDefaultHostnameVerifier(OkHostnameVerifier)
        }

        @JvmStatic
        @AfterClass
        fun restoreVerifier() {
            saved?.let { HttpsURLConnection.setDefaultHostnameVerifier(it) }
        }
    }
}
