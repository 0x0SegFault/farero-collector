// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.store

import android.content.Context
import io.github.x0x0segfault.farero.DeviceId
import io.github.x0x0segfault.farero.crypto.BackupCrypto
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.net.SinkConfig
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import java.time.Instant

/** One alert in a backup (the store row without its local ids). */
@Serializable
data class BackupAlert(
    val ruleId: String,
    val level: String,
    val eventId: Long,
    val tag: String,
    val timestamp: String,
)

/**
 * The content of a backup file, before encryption. It holds the server settings (with
 * the token and client certificate), the app settings, the device id and, optionally, the
 * event log and alerts. The whole file is encrypted with the user's password
 * ([BackupCrypto]: PBKDF2-HMAC-SHA256, 600 000 rounds, AES-256-GCM).
 */
@Serializable
@OptIn(ExperimentalSerializationApi::class)
data class FareroBackup(
    // Always written (the store's Json skips defaults): an older app must see a newer
    // format number to refuse the file cleanly instead of misreading it.
    @EncodeDefault val format: Int = FORMAT,
    val created: String,
    val appVersion: String,
    val deviceId: String,
    val appLock: Boolean,
    val secureScreen: Boolean,
    val sink: SinkConfig? = null,
    val events: List<FareroEvent> = emptyList(),
    val alerts: List<BackupAlert> = emptyList(),
) {
    companion object {
        const val FORMAT = 1
    }
}

/** What a restore changed, for the result message. */
data class RestoreResult(val events: Int, val alerts: Int, val sinkRestored: Boolean)

/** Thrown when a backup is newer than this app can read. */
class UnsupportedBackupException : Exception()

/**
 * Makes and reads encrypted backups. Restore is additive for events and alerts (nothing is
 * deleted) and replaces the server settings, app settings and device id.
 */
object Backup {

    /** Minimum password length for a new backup. */
    const val MIN_PASSWORD = 10

    fun export(context: Context, password: CharArray, includeEvents: Boolean): ByteArray {
        val store = EventStore.get(context)
        val settings = Settings(context)
        val sink = store.loadSinkConfigJson()?.let {
            runCatching { EventStore.json.decodeFromString(SinkConfig.serializer(), it) }.getOrNull()
        }
        val backup = FareroBackup(
            created = Instant.now().toString(),
            appVersion = appVersion(context),
            deviceId = DeviceId.get(context),
            appLock = settings.appLock,
            secureScreen = settings.secureScreen,
            sink = sink,
            events = if (includeEvents) store.allEvents() else emptyList(),
            alerts = if (includeEvents) {
                store.allAlerts().map { BackupAlert(it.ruleId, it.level, it.eventId, it.tag, it.timestamp) }
            } else {
                emptyList()
            },
        )
        val plain = EventStore.json.encodeToString(FareroBackup.serializer(), backup).toByteArray(Charsets.UTF_8)
        try {
            return BackupCrypto.encrypt(plain, password)
        } finally {
            plain.fill(0)
        }
    }

    /**
     * Decrypts and parses a backup. Throws WrongPasswordException or NotABackupException
     * (from [BackupCrypto]) or [UnsupportedBackupException].
     */
    fun read(blob: ByteArray, password: CharArray): FareroBackup {
        val plain = BackupCrypto.decrypt(blob, password)
        try {
            val backup = EventStore.json.decodeFromString(FareroBackup.serializer(), plain.toString(Charsets.UTF_8))
            if (backup.format > FareroBackup.FORMAT) throw UnsupportedBackupException()
            return backup
        } finally {
            plain.fill(0)
        }
    }

    fun restore(context: Context, backup: FareroBackup): RestoreResult {
        val store = EventStore.get(context)
        val settings = Settings(context)

        val sinkRestored = backup.sink?.takeIf { it.isValid() }?.let {
            store.saveSinkConfig(EventStore.json.encodeToString(SinkConfig.serializer(), it))
            true
        } ?: false
        settings.appLock = backup.appLock
        settings.secureScreen = backup.secureScreen
        // Same device id as before: the SIEM sees one continuous device.
        DeviceId.restore(context, backup.deviceId)

        val events = store.importArchived(backup.events)
        val alerts = store.importAlerts(backup.alerts)
        return RestoreResult(events, alerts, sinkRestored)
    }

    private fun appVersion(context: Context): String = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName
    }.getOrNull() ?: "?"
}
