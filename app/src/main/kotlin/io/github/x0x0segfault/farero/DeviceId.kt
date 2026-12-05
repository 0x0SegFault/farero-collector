package io.github.x0x0segfault.farero

import android.content.Context
import androidx.core.content.edit
import java.util.UUID

/**
 * A random, per-enrollment device id. NEVER a hardware identifier (IMEI, serial, MAC),
 * phone number or account — that is a hard privacy rule, asserted in tests. Generated
 * once and persisted; it is the only id that leaves the device with an event.
 *
 * (This lives in a plain prefs file for the scaffold; it moves into the encrypted
 * EventStore when that lands.)
 */
object DeviceId {
    private const val PREFS = "farero_identity"
    private const val KEY = "device_id"

    fun get(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.getString(KEY, null)?.let { return it }
        val id = UUID.randomUUID().toString()
        prefs.edit(commit = true) { putString(KEY, id) } // stable id: write it before use
        return id
    }

    /**
     * Restores the id from a backup, so the SIEM sees one continuous device. Accepts only a
     * UUID: a backup can never set a hardware id or any other value here.
     */
    fun restore(context: Context, id: String) {
        val uuid = runCatching { UUID.fromString(id).toString() }.getOrNull() ?: return
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit(commit = true) { putString(KEY, uuid) }
    }
}
