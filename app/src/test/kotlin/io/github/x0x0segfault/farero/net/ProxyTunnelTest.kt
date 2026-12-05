// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * ProxyTunnel against small fake proxies on a local socket. Each fake accepts one
 * connection, records what the client sends, and replies with a fixed answer.
 */
class ProxyTunnelTest {

    private val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
    private val host = server.inetAddress.hostAddress
    private val port = server.localPort

    @After
    fun tearDown() {
        runCatching { server.close() }
    }

    /** Runs [block] on the accepted connection in a background thread. */
    private fun <T> serve(block: (Socket) -> T): CompletableFuture<T> = CompletableFuture.supplyAsync {
        server.accept().use { s ->
            s.soTimeout = 5_000
            block(s)
        }
    }

    /** Reads bytes up to and including the blank line that ends an HTTP header block. */
    private fun readHead(input: InputStream): String {
        val buf = ByteArrayOutputStream()
        while (!buf.toString(Charsets.US_ASCII.name()).endsWith("\r\n\r\n")) {
            val b = input.read()
            if (b == -1) break
            buf.write(b)
        }
        return buf.toString(Charsets.US_ASCII.name())
    }

    @Test
    fun directConnectionWithoutProxy() {
        val got = serve { s -> s.getInputStream().read() }
        ProxyTunnel.connect(null, host, port, 5_000).use { it.getOutputStream().write(42) }
        assertEquals(42, got.get(5, TimeUnit.SECONDS))
    }

    @Test
    fun httpConnect200ReturnsTheSocketAndSendsExactBytes() {
        val request = serve { s ->
            val head = readHead(s.getInputStream())
            // Reply, then the first "TLS" bytes in the same write: they must not be eaten.
            s.getOutputStream().write("HTTP/1.1 200 Connection established\r\nVia: fake\r\n\r\nHELLO".toByteArray())
            s.getOutputStream().flush()
            s.getInputStream().read() // wait for the client to close
            head
        }
        val proxy = ProxyConfig(ProxyType.HTTP, host, port, "user", "pass")

        ProxyTunnel.connect(proxy, "siem.example", 6514, 5_000).use { tunnel ->
            val after = ByteArray(5)
            DataInputStream(tunnel.getInputStream()).readFully(after)
            assertArrayEquals("HELLO".toByteArray(), after)
        }

        assertEquals(
            "CONNECT siem.example:6514 HTTP/1.1\r\n" +
                "Host: siem.example:6514\r\n" +
                "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" + // base64("user:pass")
                "\r\n",
            request.get(5, TimeUnit.SECONDS),
        )
    }

    @Test
    fun httpConnectWithoutCredentialsSendsNoAuthHeader() {
        val request = serve { s ->
            val head = readHead(s.getInputStream())
            s.getOutputStream().write("HTTP/1.0 200 OK\r\n\r\n".toByteArray())
            s.getInputStream().read()
            head
        }
        ProxyTunnel.connect(ProxyConfig(ProxyType.HTTP, host, port), "10.0.0.5", 6514, 5_000).close()
        assertEquals("CONNECT 10.0.0.5:6514 HTTP/1.1\r\nHost: 10.0.0.5:6514\r\n\r\n", request.get(5, TimeUnit.SECONDS))
    }

    @Test
    fun httpConnect407Throws() {
        serve { s ->
            readHead(s.getInputStream())
            s.getOutputStream().write("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n".toByteArray())
            s.getOutputStream().flush()
        }
        try {
            ProxyTunnel.connect(ProxyConfig(ProxyType.HTTP, host, port, "user", "bad"), "siem.example", 6514, 5_000)
            fail("expected IOException")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("407"))
        }
    }

    @Test
    fun httpConnectGarbageReplyThrows() {
        serve { s ->
            readHead(s.getInputStream())
            s.getOutputStream().write("SSH-2.0-OpenSSH\r\n\r\n".toByteArray())
            s.getOutputStream().flush()
        }
        try {
            ProxyTunnel.connect(ProxyConfig(ProxyType.HTTP, host, port), "siem.example", 6514, 5_000)
            fail("expected IOException")
        } catch (_: IOException) {
        }
    }

    @Test
    fun httpConnectClosedByProxyThrows() {
        serve { s -> readHead(s.getInputStream()) } // then close without a reply
        try {
            ProxyTunnel.connect(ProxyConfig(ProxyType.HTTP, host, port), "siem.example", 6514, 5_000)
            fail("expected IOException")
        } catch (_: IOException) {
        }
    }

    /**
     * SOCKS5 (RFC 1928) with user/password (RFC 1929). Checks that the SIEM name goes to
     * the proxy as a domain name (no DNS lookup on the phone) and that the proxy gets the
     * configured credentials.
     */
    @Test
    fun socks5SendsDomainNameAndCredentials() {
        val seen = serve { s ->
            val input = DataInputStream(s.getInputStream())
            val out = s.getOutputStream()
            // Greeting: VER, NMETHODS, METHODS
            check(input.readUnsignedByte() == 5)
            val methods = ByteArray(input.readUnsignedByte()).also { input.readFully(it) }
            check(2.toByte() in methods) { "client did not offer user/password auth" }
            out.write(byteArrayOf(5, 2)); out.flush()
            // RFC 1929: VER=1, ULEN, UNAME, PLEN, PASSWD
            check(input.readUnsignedByte() == 1)
            val user = String(ByteArray(input.readUnsignedByte()).also { input.readFully(it) })
            val pass = String(ByteArray(input.readUnsignedByte()).also { input.readFully(it) })
            out.write(byteArrayOf(1, 0)); out.flush()
            // Request: VER, CMD=CONNECT, RSV, ATYP, DST.ADDR, DST.PORT
            check(input.readUnsignedByte() == 5)
            check(input.readUnsignedByte() == 1)
            input.readUnsignedByte()
            val atyp = input.readUnsignedByte()
            val dst = if (atyp == 3) String(ByteArray(input.readUnsignedByte()).also { input.readFully(it) }) else "atyp=$atyp"
            val dstPort = input.readUnsignedShort()
            out.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); out.flush()
            val first = input.read()
            listOf(user, pass, dst, dstPort.toString(), first.toString())
        }
        val proxy = ProxyConfig(ProxyType.SOCKS5, host, port, "farero", "s3cret")

        ProxyTunnel.connect(proxy, "siem.example", 6514, 5_000).use { tunnel ->
            tunnel.getOutputStream().write(7)
            tunnel.getOutputStream().flush()
            assertEquals(listOf("farero", "s3cret", "siem.example", "6514", "7"), seen.get(5, TimeUnit.SECONDS))
        }
    }
}
