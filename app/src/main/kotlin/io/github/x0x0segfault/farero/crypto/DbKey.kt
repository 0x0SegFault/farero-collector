// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.crypto

import android.content.Context
import androidx.core.content.edit
import android.util.Base64
import java.security.SecureRandom

/**
 * Supplies the SQLCipher database passphrase. A 32-byte random passphrase is made once,
 * wrapped by a Keystore key ([KeystoreCipher]) and kept wrapped in a private prefs file.
 * So the passphrase never rests in the clear, and only this device can unwrap it.
 */
object DbKey {
    private const val PREFS = "farero_keywrap"
    private const val KEY = "db_passphrase"
    private const val PASSPHRASE_BYTES = 32

    fun passphrase(context: Context): ByteArray {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val cipher = KeystoreCipher("farero_db_key")
        prefs.getString(KEY, null)?.let { stored ->
            return cipher.decrypt(Base64.decode(stored, Base64.NO_WRAP))
        }
        val raw = ByteArray(PASSPHRASE_BYTES).also { SecureRandom().nextBytes(it) }
        val wrapped = Base64.encodeToString(cipher.encrypt(raw), Base64.NO_WRAP)
        // commit = true (synchronous): the encrypted DB is created with this passphrase right
        // after. If an async write were lost in a crash, the DB could never be opened again.
        prefs.edit(commit = true) { putString(KEY, wrapped) }
        return raw
    }
}
