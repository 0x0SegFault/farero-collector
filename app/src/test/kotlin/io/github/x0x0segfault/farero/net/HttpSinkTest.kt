// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import io.github.x0x0segfault.farero.wire.SinkFormat
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Credentials
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.TimeUnit

/**
 * HttpSink against a local HTTPS server. The client is the production one from
 * TlsFactory.okHttpClient, with the test CA as the pinned CA, so these tests also cover
 * the pinned-trust path.
 */
class HttpSinkTest {

    private lateinit var server: MockWebServer

    @Before
    fun setUp() {
        server = MockWebServer()
        server.useHttps(TestPki.serverHandshake("localhost", "127.0.0.1").sslSocketFactory(), false)
        server.start()
    }

    @After
    fun tearDown() {
        runCatching { server.shutdown() }
    }

    private fun baseUrl() = server.url("/").toString().trimEnd('/')

    private fun config(format: SinkFormat, url: String = baseUrl(), token: String? = "tok-123") = SinkConfig(
        type = SinkType.HTTPS,
        format = format,
        url = url,
        token = token,
        pinnedCaPem = TestPki.rootCaPem,
    )

    private fun send(cfg: SinkConfig, n: Int = 2): SendResult = runBlocking {
        HttpSink(cfg).send((1..n).map { TestPki.event(it.toLong()) })
    }

    @Test
    fun splunkHecPathHeaderAndOneEnvelopePerLine() {
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"text":"Success","code":0}"""))
        assertEquals(SendResult.Ack, send(config(SinkFormat.SPLUNK_HEC), n = 2))

        val req = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertEquals("POST", req.method)
        assertEquals("/services/collector/event", req.path)
        assertEquals("Splunk tok-123", req.getHeader("Authorization"))
        assertTrue(req.getHeader("Content-Type")!!.startsWith("application/json"))

        val lines = req.body.readUtf8().split("\n")
        assertEquals(2, lines.size)
        lines.forEachIndexed { i, line ->
            val obj = Json.parseToJsonElement(line).jsonObject
            assertEquals("farero:android", obj["sourcetype"]!!.jsonPrimitive.content)
            assertEquals("test-device", obj["host"]!!.jsonPrimitive.content)
            val event = obj["event"]!!.jsonObject // embedded object, not a string
            assertEquals((i + 1).toString(), event["event_id"]!!.jsonPrimitive.content)
        }
    }

    @Test
    fun splunkPathIsJoinedWithoutDoubleSlash() {
        server.enqueue(MockResponse().setResponseCode(200))
        assertEquals(SendResult.Ack, send(config(SinkFormat.SPLUNK_HEC, url = baseUrl() + "/"), n = 1))
        assertEquals("/services/collector/event", server.takeRequest(5, TimeUnit.SECONDS)!!.path)
    }

    @Test
    fun genericNdjsonUsesBearerAndTheGivenUrl() {
        server.enqueue(MockResponse().setResponseCode(204))
        assertEquals(SendResult.Ack, send(config(SinkFormat.NDJSON, url = baseUrl() + "/ingest"), n = 3))

        val req = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertEquals("/ingest", req.path)
        assertEquals("Bearer tok-123", req.getHeader("Authorization"))
        val lines = req.body.readUtf8().split("\n")
        assertEquals(3, lines.size)
        lines.forEach { assertEquals("ADB_SHELL_CMD", Json.parseToJsonElement(it).jsonObject["tag"]!!.jsonPrimitive.content) }
    }

    @Test
    fun cefIsSentAsPlainText() {
        server.enqueue(MockResponse().setResponseCode(200))
        assertEquals(SendResult.Ack, send(config(SinkFormat.CEF), n = 1))
        val req = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertTrue(req.getHeader("Content-Type")!!.startsWith("text/plain"))
        assertTrue(req.body.readUtf8().startsWith("CEF:0|"))
    }

    @Test
    fun noTokenSendsNoAuthorizationHeader() {
        server.enqueue(MockResponse().setResponseCode(200))
        assertEquals(SendResult.Ack, send(config(SinkFormat.NDJSON, token = " "), n = 1))
        assertNull(server.takeRequest(5, TimeUnit.SECONDS)!!.getHeader("Authorization"))
    }

    @Test
    fun throttlingAndServerErrorsAreRetried() {
        for (code in listOf(429, 503, 500, 502)) {
            server.enqueue(MockResponse().setResponseCode(code))
            val result = send(config(SinkFormat.SPLUNK_HEC), n = 1)
            assertTrue("HTTP $code -> $result", result is SendResult.Retry)
        }
    }

    @Test
    fun batchRefusalsAreFatal() {
        for (code in listOf(400, 413)) {
            server.enqueue(MockResponse().setResponseCode(code))
            val result = send(config(SinkFormat.SPLUNK_HEC), n = 1)
            assertEquals(SendResult.Fatal("HTTP $code"), result)
        }
    }

    @Test
    fun configErrorsBlockTheQueue() {
        for (code in listOf(401, 403, 404)) {
            server.enqueue(MockResponse().setResponseCode(code))
            val result = send(config(SinkFormat.SPLUNK_HEC), n = 1)
            assertEquals(SendResult.Blocked("HTTP $code"), result)
        }
    }

    @Test
    fun nonHttpsUrlIsRefusedBeforeAnyRequest() {
        val url = baseUrl().replaceFirst("https://", "http://")
        val result = send(config(SinkFormat.NDJSON, url = url), n = 1)
        assertTrue(result is SendResult.Fatal)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun emptyBatchIsAckedWithoutARequest() {
        assertEquals(SendResult.Ack, send(config(SinkFormat.NDJSON), n = 0))
        assertEquals(0, server.requestCount)
    }

    @Test
    fun untrustedServerCertificateBlocksAndSendsNothing() {
        // A certificate problem is a settings problem: hold the queue (Blocked), never retry blindly.
        // Pin a different CA: the handshake must fail, and no event leaves the phone.
        val otherCa = okhttp3.tls.HeldCertificate.Builder().certificateAuthority(0).build()
        val cfg = config(SinkFormat.NDJSON).copy(pinnedCaPem = otherCa.certificatePem())
        assertTrue(send(cfg, n = 1) is SendResult.Blocked)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun socketErrorIsRetried() {
        val cfg = config(SinkFormat.NDJSON)
        server.shutdown()
        assertTrue(send(cfg, n = 1) is SendResult.Retry)
    }

    // --- HTTP proxy ---------------------------------------------------------------

    /**
     * The local server acts as an HTTP proxy, then as the SIEM inside the tunnel. The SIEM
     * name is never resolved on the phone: "siem.example" does not exist, so the send can
     * only work if the proxy receives the name in the CONNECT line.
     */
    private fun proxiedServer(): MockWebServer = MockWebServer().apply {
        useHttps(TestPki.serverHandshake("siem.example").sslSocketFactory(), true)
        start()
    }

    @Test
    fun httpsGoesThroughHttpProxyWithConnect() {
        val proxy = proxiedServer()
        try {
            proxy.enqueue(MockResponse().setSocketPolicy(SocketPolicy.UPGRADE_TO_SSL_AT_END))
            proxy.enqueue(MockResponse().setResponseCode(200))
            val cfg = config(SinkFormat.SPLUNK_HEC, url = "https://siem.example:8088")
                .copy(proxy = ProxyConfig(ProxyType.HTTP, proxy.hostName, proxy.port))

            assertEquals(SendResult.Ack, send(cfg, n = 1))

            val connect = proxy.takeRequest(5, TimeUnit.SECONDS)!!
            assertEquals("CONNECT siem.example:8088 HTTP/1.1", connect.requestLine)
            assertNull(connect.getHeader("Authorization")) // the token stays inside TLS
            val post = proxy.takeRequest(5, TimeUnit.SECONDS)!!
            assertEquals("/services/collector/event", post.path)
            assertEquals("Splunk tok-123", post.getHeader("Authorization"))
        } finally {
            proxy.shutdown()
        }
    }

    /**
     * OkHttp 4 asks the proxy authenticator before the first CONNECT (preemptive auth),
     * so the credentials go with the first CONNECT, with no extra 407 round trip.
     */
    @Test
    fun httpProxyCredentialsGoWithTheFirstConnect() {
        val proxy = proxiedServer()
        try {
            proxy.enqueue(MockResponse().setSocketPolicy(SocketPolicy.UPGRADE_TO_SSL_AT_END))
            proxy.enqueue(MockResponse().setResponseCode(200))
            val cfg = config(SinkFormat.NDJSON, url = "https://siem.example/ingest")
                .copy(proxy = ProxyConfig(ProxyType.HTTP, proxy.hostName, proxy.port, "user", "pa:ss"))

            assertEquals(SendResult.Ack, send(cfg, n = 1))

            val connect = proxy.takeRequest(5, TimeUnit.SECONDS)!!
            assertEquals("CONNECT siem.example:443 HTTP/1.1", connect.requestLine)
            assertEquals(Credentials.basic("user", "pa:ss"), connect.getHeader("Proxy-Authorization"))
            val post = proxy.takeRequest(5, TimeUnit.SECONDS)!!
            assertEquals("/ingest", post.path)
            assertNull(post.getHeader("Proxy-Authorization")) // not repeated inside the tunnel
        } finally {
            proxy.shutdown()
        }
    }

    @Test
    fun refusedProxyCredentialsDoNotLoop() {
        val proxy = proxiedServer()
        try {
            repeat(3) {
                proxy.enqueue(MockResponse().setResponseCode(407).addHeader("Proxy-Authenticate", "Basic realm=\"farero\""))
            }
            val cfg = config(SinkFormat.NDJSON, url = "https://siem.example/ingest")
                .copy(proxy = ProxyConfig(ProxyType.HTTP, proxy.hostName, proxy.port, "user", "wrong"))

            // OkHttp reports a refused proxy login as an IOException, so the sink keeps the
            // batch: the settings are wrong, so the queue is held (Blocked).
            assertTrue(send(cfg, n = 1) is SendResult.Blocked)
            // The CONNECT already had the credentials: a 407 is final, no second try.
            assertEquals(1, proxy.requestCount)
        } finally {
            proxy.shutdown()
        }
    }
}
