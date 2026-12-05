// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.KeyStore
import java.util.Base64
import javax.net.ssl.X509KeyManager

class TlsFactoryTest {

    private val clientCert: HeldCertificate = HeldCertificate.Builder()
        .commonName("farero-device-1")
        .signedBy(TestPki.rootCa)
        .build()

    /** A PKCS#12 with the client key and certificate, as base64 (what the user imports). */
    private fun p12Base64(password: String, mime: Boolean = false): String {
        val ks = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry(
                "client",
                clientCert.keyPair.private,
                password.toCharArray(),
                arrayOf(clientCert.certificate, TestPki.rootCa.certificate),
            )
        }
        val bytes = ByteArrayOutputStream().also { ks.store(it, password.toCharArray()) }.toByteArray()
        return if (mime) Base64.getMimeEncoder().encodeToString(bytes) else Base64.getEncoder().encodeToString(bytes)
    }

    @Test
    fun keyManagersLoadTheClientCertificate() {
        val kms = TlsFactory.keyManagers(p12Base64("changeit"), "changeit")
        assertNotNull(kms)
        val km = kms!!.filterIsInstance<X509KeyManager>().single()
        val alias = km.getClientAliases("EC", null)?.firstOrNull() ?: km.getClientAliases("RSA", null).first()
        assertEquals(clientCert.certificate, km.getCertificateChain(alias).first())
    }

    @Test
    fun keyManagersAcceptLineWrappedBase64AndSpaces() {
        val text = "\n" + p12Base64("pw", mime = true) + "\n"
        assertNotNull(TlsFactory.keyManagers(text, "pw"))
    }

    @Test
    fun wrongPasswordThrows() {
        try {
            TlsFactory.keyManagers(p12Base64("right"), "wrong")
            fail("expected IOException")
        } catch (_: IOException) {
        }
    }

    @Test
    fun noClientCertificateGivesNull() {
        assertNull(TlsFactory.keyManagers(null, null))
        assertNull(TlsFactory.keyManagers("  ", "pw"))
    }

    @Test
    fun pinnedTrustManagerTrustsOnlyThePinnedCa() {
        val tm = TlsFactory.trustManager(TestPki.rootCaPem)
        assertEquals(listOf(TestPki.rootCa.certificate), tm.acceptedIssuers.toList())
    }

    @Test
    fun systemTrustManagerWhenNothingIsPinned() {
        assertTrue(TlsFactory.trustManager(null).acceptedIssuers.size > 10)
        assertTrue(TlsFactory.trustManager(" ").acceptedIssuers.size > 10)
    }

    @Test
    fun pemWithoutCertificateIsRejected() {
        try {
            TlsFactory.trustManager("not a certificate")
            fail("expected an exception")
        } catch (_: Exception) {
        }
    }
}
