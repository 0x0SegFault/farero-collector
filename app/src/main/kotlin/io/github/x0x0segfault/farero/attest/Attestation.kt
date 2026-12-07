// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.attest

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * Boot check by key attestation. The secure hardware of the phone makes a new key and signs a
 * record about the phone (verified boot state, bootloader lock, patch levels). The chain of
 * certificates must end at a Google root.
 *
 * The phone checks the chain itself, but a hacked phone can lie to its own apps. The person
 * can share the chain (PEM) and check it on a computer with farero-detect
 * scripts/verify_attestation.py, with a code that they choose as the challenge.
 *
 * No data leaves the phone here: the key is made and deleted in the phone's keystore.
 */
object Attestation {

    data class Result(
        val record: KeyDescription.Record?,
        val certificates: Int,
        val signaturesOk: Boolean,
        val googleRoot: Boolean,
        val challenge: String,
        val pem: String,
        val error: String? = null,
    ) {
        /** True when the phone's own check finds nothing wrong. */
        val looksGood: Boolean get() = error == null && signaturesOk && googleRoot &&
            record?.level in setOf(KeyDescription.Level.TEE, KeyDescription.Level.STRONGBOX) &&
            record?.boot == KeyDescription.Boot.VERIFIED && record.locked == true
    }

    private const val ALIAS = "farero_attestation_check"
    private const val MAX_CHALLENGE = 64

    /** A short random code, for when the person has no code from a checker. */
    fun randomCode(): String {
        val abc = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val r = SecureRandom()
        return (0 until 8).map { abc[r.nextInt(abc.length)] }.joinToString("").chunked(4).joinToString("-")
    }

    fun make(context: Context, code: String): Result {
        val challenge = code.trim().take(MAX_CHALLENGE).ifEmpty { randomCode() }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return try {
            ks.deleteEntry(ALIAS)
            try {
                generate(challenge.encodeToByteArray(), strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                generate(challenge.encodeToByteArray(), strongBox = false)
            }
            val chain = ks.getCertificateChain(ALIAS)?.map { it as X509Certificate }.orEmpty()
            require(chain.isNotEmpty()) { "no chain" }
            inspect(chain, challenge, context)
        } catch (e: Exception) {
            Result(null, 0, signaturesOk = false, googleRoot = false, challenge = challenge, pem = "", error = e.javaClass.simpleName)
        } finally {
            runCatching { ks.deleteEntry(ALIAS) }
        }
    }

    private fun generate(challenge: ByteArray, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }.generateKeyPair()
    }

    private fun inspect(chain: List<X509Certificate>, challenge: String, context: Context): Result {
        val signatures = chain.indices.all { i ->
            runCatching { chain[i].verify((chain.getOrNull(i + 1) ?: chain[i]).publicKey) }.isSuccess
        }
        val roots = googleRoots(context)
        val google = chain.lastOrNull()?.publicKey?.encoded?.let { last -> roots.any { it.contentEquals(last) } } ?: false
        val record = chain.firstOrNull()?.getExtensionValue(KeyDescription.OID)?.let { runCatching { KeyDescription.parse(it) }.getOrNull() }
        return Result(record, chain.size, signatures, google, challenge, pem(chain))
    }

    /** The public keys of the Google attestation roots (asset exported from farero-detect). */
    private fun googleRoots(context: Context): List<ByteArray> = runCatching {
        val text = context.assets.open("farero-attestation-roots.json").bufferedReader().use { it.readText() }
        val cf = CertificateFactory.getInstance("X.509")
        Json.parseToJsonElement(text).jsonObject["roots"]!!.jsonArray.map {
            cf.generateCertificate(ByteArrayInputStream(it.jsonPrimitive.content.encodeToByteArray())).publicKey.encoded
        }
    }.getOrDefault(emptyList())

    private fun pem(chain: List<X509Certificate>): String {
        val enc = Base64.getMimeEncoder(64, "\n".toByteArray())
        return chain.joinToString("") { "-----BEGIN CERTIFICATE-----\n" + enc.encodeToString(it.encoded) + "\n-----END CERTIFICATE-----\n" }
    }
}
