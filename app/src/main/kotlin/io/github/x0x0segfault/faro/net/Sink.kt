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

    /** The sink refused the batch for a reason a retry will not fix (bad token, bad request). */
    data class Fatal(val reason: String) : SendResult
}
