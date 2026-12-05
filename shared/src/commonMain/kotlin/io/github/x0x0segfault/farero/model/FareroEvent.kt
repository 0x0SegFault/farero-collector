package io.github.x0x0segfault.farero.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * A normalized Android security event — the Farero event model.
 *
 * This is the on-device, serializable form of the contract defined in
 * farero-detect/schema/event-model.md. The collector fills it from a
 * SecurityLog.SecurityEvent; the on-device [io.github.x0x0segfault.farero.match.SigmaMatcher]
 * reads it; the SIEM forwarder serializes it to JSON.
 *
 * Every field name here is the event-model field name, so a rule written against the
 * model matches without translation. Property names serialize to snake_case to match
 * the schema exactly.
 */
@Serializable
data class FareroEvent(
    // Envelope
    val timestamp: String,
    @SerialName("event_id") val eventId: Long,
    val tag: String,
    val category: String,
    val source: String = "security_log",
    @SerialName("device_id") val deviceId: String,
    @SerialName("collector_version") val collectorVersion: String? = null,
    @SerialName("log_level") val logLevel: String? = null,

    // process
    @SerialName("process_name") val processName: String? = null,
    val pid: Int? = null,
    val uid: Int? = null,
    val seinfo: String? = null,
    @SerialName("apk_sha256") val apkSha256: String? = null,

    // package
    @SerialName("package_name") val packageName: String? = null,
    @SerialName("version_code") val versionCode: Long? = null,

    // admin
    @SerialName("cert_subject") val certSubject: String? = null,
    @SerialName("user_id") val userId: Int? = null,
    val outcome: String? = null,
    val restriction: String? = null,
    @SerialName("admin_package") val adminPackage: String? = null,
    val command: String? = null,
    val path: String? = null,
    val enabled: Boolean? = null,

    // auth
    @SerialName("password_complexity") val passwordComplexity: String? = null,

    // crypto
    @SerialName("key_alias") val keyAlias: String? = null,
    val reason: String? = null,

    // network
    val bssid: String? = null,
    val address: String? = null,

    // media
    @SerialName("mount_point") val mountPoint: String? = null,
    @SerialName("volume_label") val volumeLabel: String? = null,

    // system
    @SerialName("verified_boot_state") val verifiedBootState: String? = null,
    @SerialName("verity_mode") val verityMode: String? = null,
) {
    /**
     * Value of a field by its event-model (snake_case) name, as a string, for the
     * matcher. Returns null when the field is absent. The matcher only does string
     * equality / in-list / not, so one string view of every field is enough.
     */
    fun field(name: String): String? = when (name) {
        "timestamp" -> timestamp
        "event_id" -> eventId.toString()
        "tag" -> tag
        "category" -> category
        "source" -> source
        "device_id" -> deviceId
        "log_level" -> logLevel
        "process_name" -> processName
        "pid" -> pid?.toString()
        "uid" -> uid?.toString()
        "seinfo" -> seinfo
        "apk_sha256" -> apkSha256
        "package_name" -> packageName
        "version_code" -> versionCode?.toString()
        "cert_subject" -> certSubject
        "user_id" -> userId?.toString()
        "outcome" -> outcome
        "restriction" -> restriction
        "admin_package" -> adminPackage
        "command" -> command
        "path" -> path
        "enabled" -> enabled?.toString()
        "password_complexity" -> passwordComplexity
        "key_alias" -> keyAlias
        "reason" -> reason
        "bssid" -> bssid
        "address" -> address
        "mount_point" -> mountPoint
        "volume_label" -> volumeLabel
        "verified_boot_state" -> verifiedBootState
        "verity_mode" -> verityMode
        else -> null
    }
}
