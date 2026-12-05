// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.net

import io.github.x0x0segfault.faro.model.FaroEvent
import io.github.x0x0segfault.faro.wire.EventCodec
import io.github.x0x0segfault.faro.wire.SinkFormat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.Socket
import javax.net.ssl.SSLSocket

/**
 * RFC 5424 syslog lines over a TLS TCP socket (RFC 5425), each framed with RFC 6587
 * octet-counting: `<byte-length> <message>`. CEF can also ride this transport. Any socket
 * or TLS error leaves the whole batch unacked ([SendResult.Retry]).
 */
class SyslogTlsSink(private val config: SinkConfig) : Sink {

    override suspend fun send(events: List<FaroEvent>): SendResult = withContext(Dispatchers.IO) {
        if (events.isEmpty()) return@withContext SendResult.Ack
        val host = config.host ?: return@withContext SendResult.Fatal("No syslog host")
        val port = config.port ?: return@withContext SendResult.Fatal("No syslog port")
        // CEF rides syslog framing; every other format on this transport uses RFC 5424.
        val format = if (config.format == SinkFormat.CEF) SinkFormat.CEF else SinkFormat.SYSLOG_RFC5424

        var socket: Socket? = null
        try {
            // Plain TCP first (direct, SOCKS5 or HTTP CONNECT), then TLS on top of it, so a
            // proxy only ever carries encrypted bytes.
            val raw = ProxyTunnel.connect(config.proxy, host, port, CONNECT_TIMEOUT_MS)
            socket = raw
            val tls = TlsFactory.sslSocketFactory(config).createSocket(raw, host, port, true) as SSLSocket
            socket = tls
            tls.soTimeout = READ_TIMEOUT_MS
            tls.startHandshake() // force the handshake now so a bad cert fails here
            TlsFactory.verifyHostname(tls, host) // chain trust alone is not enough
            val out = tls.getOutputStream()
            for (e in events) {
                val msg = EventCodec.encode(e, format).toByteArray(Charsets.UTF_8)
                out.write("${msg.size} ".toByteArray(Charsets.US_ASCII))
                out.write(msg)
            }
            out.flush()
            SendResult.Ack
        } catch (auth: ProxyAuthException) {
            SendResult.Blocked(auth.message ?: "proxy login refused")
        } catch (io: IOException) {
            // Untrusted CA or host name mismatch: the server settings need a fix, so hold the
            // whole queue (Blocked), never mark events failed. Other socket errors retry.
            if (io.isCertificateProblem()) {
                return@withContext SendResult.Blocked(io.message ?: "server certificate not accepted")
            }
            SendResult.Retry(io.message ?: "syslog socket error")
        } catch (e: Exception) {
            SendResult.Retry(e.message ?: "syslog send failed")
        } finally {
            runCatching { socket?.close() }
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 20_000
        const val READ_TIMEOUT_MS = 30_000
    }
}
