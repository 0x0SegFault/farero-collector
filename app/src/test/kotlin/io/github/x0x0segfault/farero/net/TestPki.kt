// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.net

import io.github.x0x0segfault.farero.model.FareroEvent
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate

/**
 * Test certificates, made at run time. Nothing is read from disk and no key is committed.
 * A private test CA signs the server certificates, so the tests use the same "pinned CA"
 * trust mode that a self-hosted SIEM uses.
 */
object TestPki {

    val rootCa: HeldCertificate = HeldCertificate.Builder()
        .certificateAuthority(0)
        .commonName("Farero Test CA")
        .build()

    /** PEM of [rootCa], for [SinkConfig.pinnedCaPem]. */
    val rootCaPem: String = rootCa.certificatePem()

    /** A server certificate for the given names, signed by [rootCa]. */
    fun serverCert(vararg names: String): HeldCertificate = HeldCertificate.Builder()
        .commonName(names.first())
        .apply { names.forEach { addSubjectAlternativeName(it) } }
        .signedBy(rootCa)
        .build()

    /** Server-side TLS material for the given names. */
    fun serverHandshake(vararg names: String): HandshakeCertificates =
        HandshakeCertificates.Builder()
            .heldCertificate(serverCert(*names), rootCa.certificate)
            .build()

    fun event(id: Long, tag: String = "ADB_SHELL_CMD") = FareroEvent(
        timestamp = "2026-12-05T08:00:00Z",
        eventId = id,
        tag = tag,
        category = "process",
        deviceId = "test-device",
    )
}
