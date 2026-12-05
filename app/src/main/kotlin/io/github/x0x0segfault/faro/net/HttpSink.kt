// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.net

import io.github.x0x0segfault.faro.model.FaroEvent
import io.github.x0x0segfault.faro.wire.EventCodec
import io.github.x0x0segfault.faro.wire.SinkFormat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException

/**
 * HTTPS POST sink. Two modes, picked by the configured [SinkFormat]:
 *
 * - Splunk HEC: POST `<url>/services/collector/event`, header `Authorization: Splunk <token>`,
 *   body = one Splunk HEC envelope per line.
 * - Generic: POST NDJSON (or CEF) to `<url>`, optional `Authorization: Bearer <token>`.
 *
 * Backpressure: HTTP 429/503 and other 5xx, plus any socket error, are retryable and keep
 * the batch unacked ([SendResult.Retry]). A 4xx (bad token/request) is [SendResult.Fatal].
 */
class HttpSink(
    private val config: SinkConfig,
    private val client: OkHttpClient = TlsFactory.okHttpClient(config),
) : Sink {

    override suspend fun send(events: List<FaroEvent>): SendResult = withContext(Dispatchers.IO) {
        if (events.isEmpty()) return@withContext SendResult.Ack
        val base = config.url ?: return@withContext SendResult.Fatal("No URL")
        if (!base.startsWith("https://")) return@withContext SendResult.Fatal("TLS required; URL is not https")

        val splunk = config.format == SinkFormat.SPLUNK_HEC
        val url = if (splunk) "${base.trimEnd('/')}/services/collector/event" else base
        val bodyFormat = if (splunk) SinkFormat.SPLUNK_HEC else config.format
        val payload = events.joinToString("\n") { EventCodec.encode(it, bodyFormat) }

        val mediaType = if (bodyFormat == SinkFormat.CEF) "text/plain; charset=utf-8".toMediaType()
        else "application/json; charset=utf-8".toMediaType()

        val builder = Request.Builder().url(url).post(payload.toRequestBody(mediaType))
        config.token?.takeIf { it.isNotBlank() }?.let { token ->
            builder.header("Authorization", if (splunk) "Splunk $token" else "Bearer $token")
        }

        try {
            client.newCall(builder.build()).execute().use { resp ->
                when {
                    resp.isSuccessful -> SendResult.Ack
                    resp.code == 429 || resp.code == 503 || resp.code >= 500 ->
                        SendResult.Retry("HTTP ${resp.code}")
                    else -> SendResult.Fatal("HTTP ${resp.code}")
                }
            }
        } catch (io: IOException) {
            SendResult.Retry(io.message ?: "HTTP socket error")
        }
    }
}
