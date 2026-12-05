// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import okhttp3.Credentials
import okhttp3.OkHttpClient
import java.io.ByteArrayInputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Builds the TLS plumbing for every sink.
 *
 * Trust:
 * - no pinned CA  -> trust the system CA store (public PKI).
 * - pinned CA set -> trust ONLY that CA. A self-hosted SIEM with a private CA then works
 *   WITHOUT trusting any public CA, which fits an anti-surveillance tool.
 *
 * Client identity (mTLS): when a PKCS#12 client certificate is set, it is presented in
 * the handshake, so the SIEM can accept only enrolled devices.
 *
 * The server host name is ALWAYS checked against its certificate. Cleartext is never
 * allowed: syslog always runs over a TLS socket, HTTPS rejects non-https URLs.
 */
object TlsFactory {

    /** Trust manager for the given pinned CA PEM, or the system trust store when null/blank. */
    fun trustManager(pinnedCaPem: String?): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        val keyStore: KeyStore? = if (pinnedCaPem.isNullOrBlank()) {
            null // null keystore -> the platform default CAs
        } else {
            KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                parseCertificates(pinnedCaPem).forEachIndexed { i, cert ->
                    setCertificateEntry("farero-pinned-$i", cert)
                }
            }
        }
        tmf.init(keyStore)
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: error("No X509TrustManager available")
    }

    /** Key managers for an mTLS client certificate (base64 PKCS#12), or null when unset. */
    fun keyManagers(p12Base64: String?, password: String?): Array<KeyManager>? {
        if (p12Base64.isNullOrBlank()) return null
        val bytes = Base64.getMimeDecoder().decode(p12Base64.trim())
        val pw = (password ?: "").toCharArray()
        val ks = KeyStore.getInstance("PKCS12").apply { load(ByteArrayInputStream(bytes), pw) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, pw)
        return kmf.keyManagers
    }

    fun sslSocketFactory(trustManager: X509TrustManager, keyManagers: Array<KeyManager>? = null): SSLSocketFactory {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(keyManagers, arrayOf(trustManager), null)
        return ctx.socketFactory
    }

    /** SSL socket factory for a sink config: its trust mode plus its optional client cert. */
    fun sslSocketFactory(config: SinkConfig): SSLSocketFactory =
        sslSocketFactory(
            trustManager(config.pinnedCaPem),
            keyManagers(config.clientCertP12, config.clientCertPassword),
        )

    /**
     * Fails unless the handshake certificate matches [host]. A raw SSLSocket does not do
     * this by itself; without it any valid certificate for any name would be accepted.
     */
    fun verifyHostname(socket: SSLSocket, host: String) {
        val ok = HttpsURLConnection.getDefaultHostnameVerifier().verify(host, socket.session)
        if (!ok) throw SSLPeerUnverifiedException("Certificate does not match host $host")
    }

    /** OkHttp client honoring the trust mode, the client cert and the optional proxy. */
    fun okHttpClient(config: SinkConfig): OkHttpClient {
        val tm = trustManager(config.pinnedCaPem)
        val km = keyManagers(config.clientCertP12, config.clientCertPassword)
        val builder = OkHttpClient.Builder()
            .sslSocketFactory(sslSocketFactory(tm, km), tm)
            .connectTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)

        config.proxy?.let { p ->
            val type = if (p.type == ProxyType.SOCKS5) Proxy.Type.SOCKS else Proxy.Type.HTTP
            // OkHttp passes the target unresolved to a SOCKS proxy, so the SIEM name is
            // resolved by the proxy (no DNS leak; works with Tor). HTTPS over an HTTP proxy
            // uses a CONNECT tunnel automatically.
            builder.proxy(Proxy(type, InetSocketAddress.createUnresolved(p.host, p.port)))
            when (p.type) {
                ProxyType.HTTP -> if (!p.username.isNullOrEmpty()) {
                    builder.proxyAuthenticator { _, response ->
                        if (response.request.header("Proxy-Authorization") != null) {
                            null // credentials already refused once: stop, do not loop
                        } else {
                            response.request.newBuilder()
                                .header("Proxy-Authorization", Credentials.basic(p.username, p.password.orEmpty()))
                                .build()
                        }
                    }
                }
                ProxyType.SOCKS5 -> SocksAuth.use(p)
            }
        }
        return builder.build()
    }

    private fun parseCertificates(pem: String): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        ByteArrayInputStream(pem.toByteArray(Charsets.US_ASCII)).use { input ->
            @Suppress("UNCHECKED_CAST")
            val certs = cf.generateCertificates(input) as Collection<X509Certificate>
            require(certs.isNotEmpty()) { "No certificate found in pinned PEM" }
            return certs.toList()
        }
    }
}
