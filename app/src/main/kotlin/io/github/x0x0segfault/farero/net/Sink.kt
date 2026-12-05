// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * A network sink. One batch in, one result out. At-least-once: the caller marks a batch
 * sent ONLY on [SendResult.Ack], so a retry or a crash never loses unacked rows.
 */
interface Sink {
    suspend fun send(events: List<FareroEvent>): SendResult
}

sealed interface SendResult {
    /** The whole batch reached the sink. Mark the rows sent. */
    data object Ack : SendResult

    /** Temporary problem (HTTP 429/503, 5xx, socket error). Keep the batch unacked and retry later. */
    data class Retry(val reason: String) : SendResult

    /**
     * The sink refused THIS batch (for example HTTP 400 or 413). Retrying the same batch will
     * not help, so it is set aside (kept, not sent) and the queue moves on.
     */
    data class Fatal(val reason: String) : SendResult

    /**
     * The CONFIGURATION is wrong, not the batch: bad token (401/403), wrong endpoint (404),
     * proxy login refused (407), untrusted certificate or host name mismatch. Every batch
     * would fail the same way, so nothing is marked: all events stay pending until the user
     * fixes the server settings. Never drains the queue.
     */
    data class Blocked(val reason: String) : SendResult
}

/** The proxy refused our credentials (HTTP 407). A configuration problem, not a network one. */
class ProxyAuthException(message: String) : java.io.IOException(message)

/**
 * This error and everything attached to it: causes AND suppressed errors. OkHttp tries each
 * address of a host (IPv6, then IPv4, ...) and reports the last failure, with the earlier
 * ones only as suppressed errors. So the real reason (a 407, a bad certificate) can sit in a
 * suppressed error under a plain "connection refused".
 */
internal fun Throwable.chain(): Sequence<Throwable> = sequence {
    val seen = HashSet<Throwable>()
    val todo = ArrayDeque<Throwable>().apply { add(this@chain) }
    while (todo.isNotEmpty()) {
        val t = todo.removeFirst()
        if (!seen.add(t)) continue
        yield(t)
        t.cause?.let(todo::add)
        t.suppressed.forEach(todo::add)
    }
}

/**
 * True when a TLS failure comes from the certificate itself (untrusted CA, expired, wrong
 * host), which a retry cannot fix. A reset during the handshake is not one of these.
 */
internal fun Throwable.isCertificateProblem(): Boolean = chain().any {
    it is javax.net.ssl.SSLPeerUnverifiedException ||
        it is java.security.cert.CertificateException ||
        it is java.security.cert.CertPathValidatorException
}

/** True when a proxy refused our login (HTTP 407), on any address that was tried. */
internal fun Throwable.isProxyAuthRefused(): Boolean = chain().any {
    it is ProxyAuthException || it.message?.contains("authenticate with proxy", ignoreCase = true) == true
}
