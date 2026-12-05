// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.security.cert.CertPathValidatorException
import javax.net.ssl.SSLHandshakeException

/**
 * OkHttp tries every address of a host and throws the LAST failure, with earlier ones only
 * as suppressed errors. When a SIEM or proxy has an IPv6 and an IPv4 address, the real
 * reason (refused login, bad certificate) can hide under a plain "connection refused".
 * Seen on GitHub's runners, where localhost has both addresses.
 */
class ErrorChainTest {

    private fun lastAddressRefused(earlier: Throwable) =
        ConnectException("Failed to connect to localhost/127.0.0.1").apply { addSuppressed(earlier) }

    @Test fun refusedProxyLoginIsFoundUnderAnotherAddressFailure() {
        val e = lastAddressRefused(IOException("Failed to authenticate with proxy"))
        assertTrue(e.isProxyAuthRefused())
        assertFalse(e.isCertificateProblem())
    }

    @Test fun certificateProblemIsFoundUnderAnotherAddressFailure() {
        val tls = SSLHandshakeException("handshake failed").apply { initCause(CertPathValidatorException("untrusted")) }
        assertTrue(lastAddressRefused(tls).isCertificateProblem())
    }

    @Test fun plainNetworkErrorIsNeither() {
        val e = ConnectException("Network is unreachable")
        assertFalse(e.isProxyAuthRefused())
        assertFalse(e.isCertificateProblem())
    }

    @Test fun suppressedLoopsDoNotHang() {
        val a = IOException("a")
        val b = IOException("b")
        a.addSuppressed(b)
        b.addSuppressed(a)
        assertFalse(a.isProxyAuthRefused())
    }
}
