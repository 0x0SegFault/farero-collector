// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.selfcheck

import android.content.Context
import android.content.pm.PackageManager
import io.github.x0x0segfault.farero.BuildConfig
import io.github.x0x0segfault.farero.audit.Audit
import io.github.x0x0segfault.farero.collect.Access
import io.github.x0x0segfault.farero.store.EventStore
import java.security.MessageDigest

/**
 * Farero checks itself:
 * - Signer: is this APK signed with the published Farero key? A changed copy of Farero
 *   (repackaged with other code) has another signer.
 * - Log access: each change (device owner, delegate, none) goes to the "What Farero did" list,
 *   so a lost right (an MDM removed the delegation, the device owner was removed) shows.
 *
 * Limit: a changed copy can also change this check. The signer check helps against an app
 * that was swapped by mistake or by a person with short access, not against a hacked phone.
 */
object SelfCheck {

    /** SHA-256 of the Farero release certificate (CN=Farero), as in README.md. */
    const val RELEASE_CERT_SHA256 = "a68aeb0fd30562d60a3649a111947cba5334e7b03bb2f058a81341385007c9be"

    enum class Signer { RELEASE, DEBUG_BUILD, OTHER, UNKNOWN }

    private const val KEY_ACCESS = "self_access_mode_v1"

    fun signerDigests(context: Context): List<String> = runCatching {
        val info = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val si = info.signingInfo ?: return emptyList()
        val certs = if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
        certs.orEmpty().map { sha256(it.toByteArray()) }
    }.getOrDefault(emptyList())

    fun signer(context: Context): Signer {
        val d = signerDigests(context)
        return when {
            d.isEmpty() -> Signer.UNKNOWN
            RELEASE_CERT_SHA256 in d -> Signer.RELEASE
            BuildConfig.DEBUG -> Signer.DEBUG_BUILD
            else -> Signer.OTHER
        }
    }

    /** Writes an activity entry when the log access mode changed since the last check. */
    fun recordAccess(context: Context, rights: Access.Rights = Access.of(context)) {
        runCatching {
            val store = EventStore.get(context)
            val now = rights.mode.name
            val before = store.getState(KEY_ACCESS)
            if (before != now) {
                store.putState(KEY_ACCESS, now)
                // The first check only records the mode.
                if (before != null) {
                    val lost = rank(now) < rank(before)
                    Audit.add(context, Audit.Kind.ACCESS_CHANGE, to = "$before>$now", ok = !lost)
                }
            }
        }
    }

    private fun rank(mode: String) = when (mode) { "DEVICE_OWNER" -> 2; "DELEGATE" -> 1; else -> 0 }

    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
}
