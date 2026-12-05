// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.net

import io.github.x0x0segfault.faro.model.FaroEvent

/**
 * A network sink. One batch in, one result out. At-least-once: the caller marks a batch
 * sent ONLY on [SendResult.Ack], so a retry or a crash never loses unacked rows.
 */
interface Sink {
    suspend fun send(events: List<FaroEvent>): SendResult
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
 * True when a TLS failure comes from the certificate itself (untrusted CA, expired, wrong
 * host), which a retry cannot fix. A reset during the handshake is not one of these.
 */
internal fun Throwable.isCertificateProblem(): Boolean {
    if (this is javax.net.ssl.SSLPeerUnverifiedException) return true
    var t: Throwable? = this
    while (t != null) {
        if (t is java.security.cert.CertificateException ||
            t is java.security.cert.CertPathValidatorException
        ) return true
        t = t.cause
    }
    return false
}
