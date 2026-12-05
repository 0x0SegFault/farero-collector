// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.wire

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Pure helpers for an HTTP CONNECT proxy tunnel (RFC 9110, section 9.3.6). The syslog sink
 * uses them to reach a SIEM through the user's own HTTP proxy, so the SIEM does not need a
 * public port. No I/O here, so the framing is unit-tested off-device.
 */
object HttpConnect {

    /**
     * The CONNECT request for [host]:[port], with optional Basic proxy credentials.
     * Rejects CR/LF in any value, so a crafted host or user name cannot inject headers.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun request(host: String, port: Int, user: String? = null, password: String? = null): String {
        requireClean(host, "host")
        user?.let { requireClean(it, "user") }
        password?.let { requireClean(it, "password") }
        require(port in 1..65535) { "port out of range: $port" }
        require(host.isNotBlank()) { "host is blank" }

        val authority = "${bracketIfIpv6(host)}:$port"
        return buildString {
            append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
            append("Host: ").append(authority).append("\r\n")
            if (!user.isNullOrEmpty()) {
                val token = Base64.encode("$user:${password.orEmpty()}".encodeToByteArray())
                append("Proxy-Authorization: Basic ").append(token).append("\r\n")
            }
            append("\r\n")
        }
    }

    /** Status code of a proxy response line such as `HTTP/1.1 200 Connection established`. */
    fun statusCode(statusLine: String): Int? {
        val parts = statusLine.trim().split(' ')
        if (parts.size < 2 || !parts[0].startsWith("HTTP/")) return null
        return parts[1].toIntOrNull()?.takeIf { it in 100..599 }
    }

    private fun bracketIfIpv6(host: String) =
        if (':' in host && !host.startsWith("[")) "[$host]" else host

    private fun requireClean(value: String, name: String) =
        require('\r' !in value && '\n' !in value) { "$name contains a line break" }
}
