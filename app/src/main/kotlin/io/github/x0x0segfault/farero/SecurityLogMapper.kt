package io.github.x0x0segfault.farero

import android.annotation.SuppressLint
import android.app.admin.SecurityLog
import android.app.admin.SecurityLog.SecurityEvent
import android.os.Build
import io.github.x0x0segfault.farero.model.FareroEvent
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Maps a raw [SecurityEvent] to the Farero event model. Android-coupled (it reads the
 * SecurityLog.TAG_* constants and the positional getData() layout), so it lives in app/
 * rather than shared/. The layouts follow farero-collector/docs/design/app-design.md §3,
 * checked against the SecurityLog API.
 *
 * Unknown tags return null for now (added as the model grows). Content-bearing fields the
 * OS redacts on org-owned profiles (ADB_SHELL_CMD, media volume_label) are passed through
 * as the OS gives them — we never try to re-expand them.
 */
object SecurityLogMapper {

    private val RFC3339 = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
        .withZone(ZoneOffset.UTC)

    // SwitchIntDef: the Android 15 tags are plain numbers here (see the end of this file).
    @SuppressLint("InlinedApi", "SwitchIntDef") // Android 14 constants; the tags only arrive on Android 14+
    fun map(e: SecurityEvent, deviceId: String, version: String): FareroEvent? {
        val ts = RFC3339.format(Instant.ofEpochSecond(0).plusNanos(e.timeNanos))
        val level = if (Build.VERSION.SDK_INT >= 34) when (e.logLevel) {
            SecurityLog.LEVEL_INFO -> "info"
            SecurityLog.LEVEL_WARNING -> "warn"
            SecurityLog.LEVEL_ERROR -> "error"
            else -> null
        } else null

        fun base(tag: String, category: String) = FareroEvent(
            timestamp = ts, eventId = e.id, tag = tag, category = category,
            deviceId = deviceId, collectorVersion = version, logLevel = level,
        )

        val d = e.data as? Array<*>
        val str = e.data as? String
        fun outcome(v: Any?) = if ((v as? Int) == 1) "success" else "failure"

        return when (e.tag) {
            SecurityLog.TAG_APP_PROCESS_START -> base("APP_PROCESS_START", "process").copy(
                processName = d?.get(0) as? String,
                uid = (d?.getOrNull(2) as? Int),
                pid = (d?.getOrNull(3) as? Int),
                seinfo = d?.getOrNull(4) as? String,
                apkSha256 = d?.getOrNull(5) as? String,
            )

            SecurityLog.TAG_KEY_DESTRUCTION,
            SecurityLog.TAG_KEY_GENERATED,
            SecurityLog.TAG_KEY_IMPORT -> base(tagName(e.tag), "crypto").copy(
                outcome = outcome(d?.get(0)),
                keyAlias = d?.getOrNull(1) as? String,
                uid = (d?.getOrNull(2) as? Int),
            )
            SecurityLog.TAG_KEY_INTEGRITY_VIOLATION -> base("KEY_INTEGRITY_VIOLATION", "crypto").copy(
                keyAlias = d?.getOrNull(0) as? String,
                uid = (d?.getOrNull(1) as? Int),
            )
            SecurityLog.TAG_CERT_VALIDATION_FAILURE ->
                base("CERT_VALIDATION_FAILURE", "crypto").copy(reason = str)

            SecurityLog.TAG_CERT_AUTHORITY_INSTALLED,
            SecurityLog.TAG_CERT_AUTHORITY_REMOVED -> base(tagName(e.tag), "admin").copy(
                outcome = outcome(d?.get(0)),
                certSubject = d?.getOrNull(1) as? String,
                userId = (d?.getOrNull(2) as? Int), // API 30+
            )
            SecurityLog.TAG_USER_RESTRICTION_ADDED,
            SecurityLog.TAG_USER_RESTRICTION_REMOVED -> base(tagName(e.tag), "admin").copy(
                adminPackage = d?.getOrNull(0) as? String,
                restriction = d?.getOrNull(2) as? String,
            )
            SecurityLog.TAG_REMOTE_LOCK -> base("REMOTE_LOCK", "admin").copy(
                adminPackage = d?.getOrNull(0) as? String,
            )
            SecurityLog.TAG_ADB_SHELL_CMD -> base("ADB_SHELL_CMD", "admin").copy(command = str)
            SecurityLog.TAG_ADB_SHELL_INTERACTIVE -> base("ADB_SHELL_INTERACTIVE", "admin")

            SecurityLog.TAG_KEYGUARD_DISMISS_AUTH_ATTEMPT ->
                base("KEYGUARD_DISMISS_AUTH_ATTEMPT", "auth").copy(outcome = outcome(d?.get(0)))
            SecurityLog.TAG_KEYGUARD_DISMISSED -> base("KEYGUARD_DISMISSED", "auth")
            SecurityLog.TAG_KEYGUARD_SECURED -> base("KEYGUARD_SECURED", "auth")

            // Android 15+: Bluetooth connections and NFC on or off.
            TAG_BLUETOOTH_CONNECTION -> base("BLUETOOTH_CONNECTION", "network").copy(
                address = d?.getOrNull(0) as? String,
                outcome = (d?.getOrNull(1) as? Int)?.let { if (it == 1) "success" else "failure" },
                reason = d?.getOrNull(2) as? String,
            )
            TAG_BLUETOOTH_DISCONNECTION -> base("BLUETOOTH_DISCONNECTION", "network").copy(
                address = d?.getOrNull(0) as? String,
                reason = d?.getOrNull(1) as? String,
            )
            TAG_NFC_ENABLED -> base("NFC_ENABLED", "network")
            TAG_NFC_DISABLED -> base("NFC_DISABLED", "network")

            SecurityLog.TAG_MEDIA_MOUNT,
            SecurityLog.TAG_MEDIA_UNMOUNT -> base(tagName(e.tag), "media").copy(
                mountPoint = d?.getOrNull(0) as? String,
                volumeLabel = d?.getOrNull(1) as? String,
            )

            SecurityLog.TAG_OS_STARTUP -> base("OS_STARTUP", "system").copy(
                verifiedBootState = d?.getOrNull(0) as? String,
                verityMode = d?.getOrNull(1) as? String,
            )
            SecurityLog.TAG_OS_SHUTDOWN -> base("OS_SHUTDOWN", "system")
            SecurityLog.TAG_LOGGING_STARTED -> base("LOGGING_STARTED", "system")
            SecurityLog.TAG_LOGGING_STOPPED -> base("LOGGING_STOPPED", "system")
            SecurityLog.TAG_LOG_BUFFER_SIZE_CRITICAL -> base("LOG_BUFFER_SIZE_CRITICAL", "system")
            SecurityLog.TAG_WIPE_FAILURE -> base("WIPE_FAILURE", "system")
            SecurityLog.TAG_CRYPTO_SELF_TEST_COMPLETED ->
                base("CRYPTO_SELF_TEST_COMPLETED", "crypto").copy(outcome = outcome(d?.getOrNull(0) ?: e.data))

            // adb file transfer: the path of the file pushed to or pulled from the phone.
            SecurityLog.TAG_SYNC_SEND_FILE -> base("SYNC_SEND_FILE", "admin").copy(path = str)
            SecurityLog.TAG_SYNC_RECV_FILE -> base("SYNC_RECV_FILE", "admin").copy(path = str)

            // Android 14+ only. On older phones these tags never arrive.
            SecurityLog.TAG_PACKAGE_INSTALLED,
            SecurityLog.TAG_PACKAGE_UPDATED,
            SecurityLog.TAG_PACKAGE_UNINSTALLED -> base(packageTag(e.tag), "package").copy(
                packageName = d?.getOrNull(0) as? String,
                versionCode = (d?.getOrNull(1) as? Number)?.toLong(),
                userId = d?.getOrNull(2) as? Int,
            )
            SecurityLog.TAG_PASSWORD_CHANGED -> base("PASSWORD_CHANGED", "auth").copy(
                passwordComplexity = (d?.getOrNull(0) as? Int)?.toString(),
                userId = d?.getOrNull(1) as? Int,
            )

            else -> null // not modeled yet (WIFI_*, BLUETOOTH_*, ...)
        }
    }

    @SuppressLint("InlinedApi") // Android 14 constants; the tags only arrive on Android 14+
    private fun packageTag(tag: Int): String = when (tag) {
        SecurityLog.TAG_PACKAGE_INSTALLED -> "PACKAGE_INSTALLED"
        SecurityLog.TAG_PACKAGE_UPDATED -> "PACKAGE_UPDATED"
        else -> "PACKAGE_UNINSTALLED"
    }

    private fun tagName(tag: Int): String = when (tag) {
        SecurityLog.TAG_KEY_GENERATED -> "KEY_GENERATED"
        SecurityLog.TAG_KEY_IMPORT -> "KEY_IMPORT"
        SecurityLog.TAG_KEY_DESTRUCTION -> "KEY_DESTRUCTION"
        SecurityLog.TAG_CERT_AUTHORITY_INSTALLED -> "CERT_AUTHORITY_INSTALLED"
        SecurityLog.TAG_CERT_AUTHORITY_REMOVED -> "CERT_AUTHORITY_REMOVED"
        SecurityLog.TAG_USER_RESTRICTION_ADDED -> "USER_RESTRICTION_ADDED"
        SecurityLog.TAG_USER_RESTRICTION_REMOVED -> "USER_RESTRICTION_REMOVED"
        SecurityLog.TAG_MEDIA_MOUNT -> "MEDIA_MOUNT"
        SecurityLog.TAG_MEDIA_UNMOUNT -> "MEDIA_UNMOUNT"
        else -> "UNKNOWN"
    }

/** SecurityLog tags of Android 15 (API 35); the values are fixed in the platform. */
private const val TAG_BLUETOOTH_CONNECTION = 210039
private const val TAG_BLUETOOTH_DISCONNECTION = 210040
private const val TAG_NFC_ENABLED = 210045
private const val TAG_NFC_DISABLED = 210046
}
