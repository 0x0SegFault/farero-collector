// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import io.github.x0x0segfault.farero.wire.HttpConnect
import java.io.IOException
import java.io.InputStream
import java.net.Authenticator
import java.net.InetSocketAddress
import java.net.PasswordAuthentication
import java.net.Proxy
import java.net.Socket

/**
 * Opens a plain TCP connection to the SIEM, directly or through the configured proxy.
 * The caller then runs TLS on top of the returned socket, so the proxy only ever sees
 * encrypted bytes.
 */
object ProxyTunnel {

    fun connect(proxy: ProxyConfig?, host: String, port: Int, timeoutMs: Int): Socket = when (proxy?.type) {
        null -> Socket().apply { connect(InetSocketAddress(host, port), timeoutMs) }
        ProxyType.SOCKS5 -> {
            SocksAuth.use(proxy)
            Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress(proxy.host, proxy.port))).apply {
                // Unresolved target: the proxy resolves the SIEM name (no DNS leak, Tor-safe).
                connect(InetSocketAddress.createUnresolved(host, port), timeoutMs)
            }
        }
        ProxyType.HTTP -> httpConnect(proxy, host, port, timeoutMs)
    }

    private fun httpConnect(p: ProxyConfig, host: String, port: Int, timeoutMs: Int): Socket {
        val s = Socket()
        try {
            s.connect(InetSocketAddress(p.host, p.port), timeoutMs)
            s.soTimeout = timeoutMs
            val out = s.getOutputStream()
            out.write(HttpConnect.request(host, port, p.username, p.password).toByteArray(Charsets.US_ASCII))
            out.flush()

            val input = s.getInputStream()
            val status = readLine(input) ?: throw IOException("Proxy closed the connection")
            val code = HttpConnect.statusCode(status) ?: throw IOException("Bad proxy reply")
            while (true) { // drain the response headers
                val line = readLine(input) ?: throw IOException("Proxy closed the connection")
                if (line.isEmpty()) break
            }
            if (code == 407) throw ProxyAuthException("Proxy login refused (HTTP 407)")
            if (code != 200) throw IOException("Proxy CONNECT refused: HTTP $code")
            return s
        } catch (e: Exception) {
            runCatching { s.close() }
            throw e
        }
    }

    /** Reads one CRLF line byte by byte, so no TLS bytes after the reply are consumed. */
    private fun readLine(input: InputStream): String? {
        val buf = StringBuilder()
        while (true) {
            val b = input.read()
            if (b == -1) return if (buf.isEmpty()) null else buf.toString()
            if (b == '\n'.code) return buf.toString().trimEnd('\r')
            buf.append(b.toChar())
            if (buf.length > MAX_LINE) throw IOException("Proxy reply line too long")
        }
    }

    private const val MAX_LINE = 8192
}

/**
 * SOCKS5 user/password (RFC 1929). The platform SOCKS client asks java.net.Authenticator
 * for credentials. This answers ONLY for the configured SOCKS proxy (protocol and port must
 * match), and returns nothing for any other request, so it never leaks the password.
 */
object SocksAuth {
    @Volatile private var current: ProxyConfig? = null
    private var installed = false

    @Synchronized
    fun use(proxy: ProxyConfig) {
        current = proxy
        if (installed) return
        Authenticator.setDefault(object : Authenticator() {
            override fun getPasswordAuthentication(): PasswordAuthentication? {
                val p = current ?: return null
                if (p.type != ProxyType.SOCKS5 || p.username.isNullOrEmpty()) return null
                if (requestingProtocol?.startsWith("SOCKS") != true) return null
                if (requestingPort != p.port) return null
                return PasswordAuthentication(p.username, p.password.orEmpty().toCharArray())
            }
        })
        installed = true
    }
}
