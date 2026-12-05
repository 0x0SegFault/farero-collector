// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import io.github.x0x0segfault.farero.wire.SinkFormat
import kotlinx.serialization.Serializable

/**
 * Where events are forwarded, and how. Serialized to JSON and kept ONLY in the encrypted
 * store, because it may hold a token. Forwarding stays off until a valid config exists.
 *
 * Open standards only: syslog RFC 5424/5425 over TLS is the default; HTTPS carries NDJSON,
 * Splunk HEC or CEF. TLS is always required. A self-hosted SIEM with a private CA is
 * supported through [pinnedCaPem] without having to trust public CAs.
 */
@Serializable
data class SinkConfig(
    val type: SinkType,
    val format: SinkFormat,
    /** For [SinkType.HTTPS]: the full endpoint, e.g. `https://siem.example:8088`. */
    val url: String? = null,
    /** For [SinkType.SYSLOG_TLS]: the syslog host. */
    val host: String? = null,
    /** For [SinkType.SYSLOG_TLS]: the syslog TLS port (commonly 6514). */
    val port: Int? = null,
    /** Splunk HEC token, or a bearer token for a generic HTTPS endpoint. */
    val token: String? = null,
    /** PEM of a user-supplied CA/cert; when set, ONLY this CA is trusted. */
    val pinnedCaPem: String? = null,
    /**
     * Optional proxy between the phone and the SIEM (HTTP CONNECT or SOCKS5). The SIEM can
     * then stay off the public internet, reachable only from the user's own gateway, or the
     * traffic can go through Tor (Orbot's SOCKS port). The SIEM host name is resolved by the
     * proxy, not on the phone.
     */
    val proxy: ProxyConfig? = null,
    /** mTLS: base64 PKCS#12 that holds the client certificate and its private key. */
    val clientCertP12: String? = null,
    /** Password of [clientCertP12]. */
    val clientCertPassword: String? = null,
    val batchSize: Int = 200,
    val maxBufferAgeDays: Int = 14,
) {
    /** A config is usable only when its transport target is complete and TLS-capable. */
    fun isValid(): Boolean {
        val target = when (type) {
            SinkType.SYSLOG_TLS -> !host.isNullOrBlank() && (port ?: 0) in 1..65535 && host.isClean()
            SinkType.HTTPS -> !url.isNullOrBlank() && url.startsWith("https://") && url.isClean()
        }
        return target && (proxy?.isValid() ?: true)
    }

    fun effectiveBatchSize(): Int = batchSize.coerceIn(1, 1000)
}

@Serializable
data class ProxyConfig(
    val type: ProxyType,
    val host: String,
    val port: Int,
    val username: String? = null,
    val password: String? = null,
) {
    fun isValid(): Boolean = host.isNotBlank() && host.isClean() && port in 1..65535 &&
        (username?.isClean() ?: true) && (password?.isClean() ?: true)
}

enum class ProxyType {
    /** HTTP proxy: the sink opens a CONNECT tunnel, then runs TLS inside it. */
    HTTP,

    /** SOCKS5 proxy (RFC 1928), with optional user/password (RFC 1929). Works with Orbot. */
    SOCKS5,
}

/** No CR/LF: values end up in protocol headers. */
private fun String.isClean() = '\r' !in this && '\n' !in this

enum class SinkType {
    /** RFC 5424 syslog over a TLS TCP socket (RFC 5425), octet-counted (RFC 6587). */
    SYSLOG_TLS,

    /** HTTPS POST: Splunk HEC, NDJSON or CEF body. */
    HTTPS,
}
