// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.intel

import io.github.x0x0segfault.farero.net.ProxyConfig
import io.github.x0x0segfault.farero.net.ProxyType
import io.github.x0x0segfault.farero.net.SocksAuth
import io.github.x0x0segfault.farero.net.TlsFactory
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.Credentials
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.time.Instant
import java.util.concurrent.TimeUnit

/**
 * Downloads one feed and parses it. HTTPS only. The request carries only what the server
 * needs (the token); it sends nothing about the phone. Each download is capped in size, and
 * the result in number of IOCs, so a huge feed cannot fill the phone.
 */
class FeedFetcher(private val feed: FeedConfig, proxy: ProxyConfig?) {

    private val client: OkHttpClient = run {
        val tm = TlsFactory.trustManager(feed.pinnedCaPem)
        val b = OkHttpClient.Builder()
            .sslSocketFactory(TlsFactory.sslSocketFactory(tm), tm)
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(120, TimeUnit.SECONDS)
            .followRedirects(true).followSslRedirects(false) // never fall back to http
        if (proxy != null && feed.useSinkProxy) {
            val type = if (proxy.type == ProxyType.SOCKS5) Proxy.Type.SOCKS else Proxy.Type.HTTP
            b.proxy(Proxy(type, InetSocketAddress.createUnresolved(proxy.host, proxy.port)))
            if (proxy.type == ProxyType.HTTP && !proxy.username.isNullOrEmpty()) {
                b.proxyAuthenticator { _, r ->
                    if (r.request.header("Proxy-Authorization") != null) null
                    else r.request.newBuilder().header("Proxy-Authorization", Credentials.basic(proxy.username, proxy.password.orEmpty())).build()
                }
            }
            if (proxy.type == ProxyType.SOCKS5) SocksAuth.use(proxy)
        }
        b.build()
    }

    fun fetch(): ParsedIocs {
        val out = ParsedIocs()
        when (feed.kind) {
            FeedKind.STIX_URL -> StixParser.parse(get(feed.url, ACCEPT_JSON), Instant.now().toString(), out)
            FeedKind.PLAIN_URL -> PlainParser.parse(get(feed.url, "text/plain, */*"), feed.plainType!!, feed.name, out)
            FeedKind.TAXII -> taxii(out)
            FeedKind.MISP_API -> mispApi(out)
            FeedKind.MISP_FEED -> mispFeed(out)
        }
        return out.cap(MAX_IOCS)
    }

    /** TAXII 2.1: page through the collection's objects with `next` until `more` is false. */
    private fun taxii(out: ParsedIocs) {
        val now = Instant.now().toString()
        var next: String? = null
        var pages = 0
        do {
            val url = feed.url.toHttpUrl().newBuilder().apply {
                addQueryParameter("limit", "1000")
                next?.let { addQueryParameter("next", it) }
            }.build().toString()
            val body = Json.parseToJsonElement(get(url, "application/taxii+json;version=2.1")).jsonObject
            val objects = body["objects"]?.jsonArray?.map { it.jsonObject }.orEmpty()
            StixParser.parseObjects(objects, now, out)
            val more = body["more"]?.jsonPrimitive?.booleanOrNull == true
            next = body["next"]?.jsonPrimitive?.contentOrNull?.takeIf { more }
            pages++
        } while (next != null && pages < MAX_PAGES && out.size < MAX_IOCS)
    }

    /** MISP REST API: attributes of the types the phone can match, last N days. */
    private fun mispApi(out: ParsedIocs) {
        val base = feed.url.trimEnd('/')
        val types = listOf(
            "domain", "hostname", "domain|ip", "hostname|port", "ip-dst", "ip-src", "ip-dst|port", "ip-src|port",
            "url", "sha256", "filename|sha256", "x509-fingerprint-sha1", "x509-fingerprint-sha256",
        ).joinToString(",") { "\"$it\"" }
        val toIds = if (feed.onlyToIds) "\"to_ids\":true," else ""
        val body = """{"returnFormat":"json",$toIds"last":"${feed.mispDays.coerceIn(1, 3650)}d","type":[$types],"includeEventTags":true,"limit":$MAX_IOCS}"""
        val req = Request.Builder().url("$base/attributes/restSearch")
            .header("Accept", "application/json")
            .header("Authorization", feed.token.orEmpty())
            .post(body.toRequestBody("application/json".toMediaType()))
            .build()
        MispParser.parse(read(req), feed.onlyToIds, out)
    }

    /** MISP feed folder: manifest.json, then the newest events. */
    private fun mispFeed(out: ParsedIocs) {
        val base = feed.url.trimEnd('/').removeSuffix("/manifest.json")
        val manifest = Json.parseToJsonElement(get("$base/manifest.json", ACCEPT_JSON)).jsonObject
        val newest = manifest.entries
            .sortedByDescending { (_, v) -> (v as? JsonObject)?.get("timestamp")?.jsonPrimitive?.let { it.longOrNull ?: it.contentOrNull?.toLongOrNull() } ?: 0L }
            .map { it.key }
            .filter { uuid -> uuid.all { it.isLetterOrDigit() || it == '-' } }
            .take(MAX_EVENTS)
        for (uuid in newest) {
            if (out.size >= MAX_IOCS) break
            runCatching { MispParser.parse(get("$base/$uuid.json", ACCEPT_JSON), feed.onlyToIds, out) }
                .onFailure { out.skipped++ }
        }
    }

    private fun get(url: String, accept: String): String {
        val b = Request.Builder().url(url).header("Accept", accept)
        feed.token?.takeIf { it.isNotBlank() }?.let { t ->
            b.header("Authorization", if (t.startsWith("Bearer ") || t.startsWith("Basic ") || feed.kind == FeedKind.MISP_FEED) t else "Bearer $t")
        }
        return read(b.build())
    }

    private fun read(req: Request): String = client.newCall(req).execute().use { r ->
        if (!r.isSuccessful) throw IOException("HTTP ${r.code}")
        val body = r.body ?: throw IOException("empty answer")
        if (body.contentLength() > MAX_BYTES) throw IOException("answer too large")
        val bytes = body.byteStream().use { input ->
            val buf = java.io.ByteArrayOutputStream()
            val chunk = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val n = input.read(chunk)
                if (n < 0) break
                total += n
                if (total > MAX_BYTES) throw IOException("answer too large")
                buf.write(chunk, 0, n)
            }
            buf.toByteArray()
        }
        String(bytes, Charsets.UTF_8)
    }

    private companion object {
        const val ACCEPT_JSON = "application/json"
        const val MAX_BYTES = 64L * 1024 * 1024
        const val MAX_IOCS = 200_000
        const val MAX_PAGES = 200
        const val MAX_EVENTS = 500
    }
}
