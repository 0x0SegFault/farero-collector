// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.inventory

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.Serializable

/** What the collector reads about one installed app. Also its stored fingerprint. */
@Serializable
data class AppInfo(
    val packageName: String,
    val label: String? = null,
    val versionCode: Long? = null,
    val installer: String? = null,
    val certSha1: String? = null,
    val certSha256: String? = null,
    val firstInstallTime: String? = null,
    val systemApp: Boolean = false,
    val launcherVisible: Boolean = true,
    val accessibilityService: Boolean = false,
    val deviceAdmin: Boolean = false,
    val notificationListener: Boolean? = null,
    val inputMethod: Boolean = false,
    val permissions: List<String> = emptyList(),
    val smsReceiver: Boolean? = null,
    val callReceiver: Boolean? = null,
    val installApps: Boolean? = null,
    /** The app that started the install (Android 11+). com.android.shell: adb. */
    val initiatingPackage: String? = null,
    val overlay: Boolean? = null,
    val vpnService: Boolean? = null,
    val hceService: Boolean? = null,
    val defaultSmsApp: Boolean? = null,
) {
    /**
     * This app as [newer] would record it, for fields that this saved copy does not have
     * (null: saved by an older version, or unknown). So an update of Farero that reads more
     * does not mark every app as changed.
     */
    fun withUnknownFrom(newer: AppInfo) = copy(
        initiatingPackage = initiatingPackage ?: newer.initiatingPackage,
        overlay = overlay ?: newer.overlay,
        vpnService = vpnService ?: newer.vpnService,
        hceService = hceService ?: newer.hceService,
        defaultSmsApp = defaultSmsApp ?: newer.defaultSmsApp,
    )
}

/** The device settings snapshot. */
@Serializable
data class Posture(
    val adbEnabled: Boolean,
    val developerOptions: Boolean,
    val securityPatch: String?,
    val userCaCount: Int?,
    val autoTime: Boolean,
    val lockSecure: Boolean,
    val androidRelease: String? = null,
    /** Exploited Android bugs this patch level lacks the fix of (farero-vulns.json). */
    val exploitedMissing: List<String> = emptyList(),
    val exploitedMissingCount: Int = 0,
    /** Names (CN) of the CA certificates a user or an app added (AndroidCAStore "user:"). */
    val userCaNames: List<String> = emptyList(),
    /** host:port of a proxy set for all traffic, or a PAC URL. */
    val httpProxy: String? = null,
    /** Private DNS server name when the phone uses one (strict mode). */
    val privateDns: String? = null,
    /** A VPN of another app is up. */
    val vpnActive: Boolean? = null,
    /** The device owner app, when it is not Farero. */
    val deviceOwnerOther: String? = null,
    /** Profile owner apps (work profile, or a profile made by an app), when not Farero. */
    val profileOwnerOther: List<String> = emptyList(),
    /** Profiles of this user (2 or more: a work profile or a cloned-app profile). */
    val profiles: Int? = null,
)

/**
 * Turns scans into events. Only changes become events, so a phone with 300 apps does not
 * send 300 events a day: the first scan sends a `baseline` per app, later scans send `new`,
 * `changed` and `removed`. A label change alone is not a change (it follows the language).
 */
object Inventory {
    /**
     * True for the app scan event of Farero itself. Farero is installed with adb and is the
     * device admin, so app rules would always flag it. Its event is still stored and sent;
     * it only raises no alert.
     */
    fun isOwnApp(e: FareroEvent, ownPackage: String): Boolean =
        e.tag == "APP_INVENTORY" && e.packageName == ownPackage


    fun diff(
        previous: Map<String, AppInfo>?,
        current: List<AppInfo>,
        deviceId: String,
        timestamp: String,
        firstEventId: Long,
    ): List<FareroEvent> {
        val out = ArrayList<FareroEvent>()
        var id = firstEventId
        val now = current.associateBy { it.packageName }
        for (app in current.sortedBy { it.packageName }) {
            val before = previous?.get(app.packageName)
            val change = when {
                previous == null -> "baseline"
                before == null -> "new"
                before.withUnknownFrom(app).copy(label = null) != app.copy(label = null) -> "changed"
                else -> null
            } ?: continue
            out += event(app, change, deviceId, timestamp, id++)
        }
        previous?.values?.filter { it.packageName !in now }?.sortedBy { it.packageName }?.forEach {
            out += event(it, "removed", deviceId, timestamp, id++)
        }
        return out
    }

    fun event(app: AppInfo, change: String, deviceId: String, timestamp: String, eventId: Long) = FareroEvent(
        timestamp = timestamp, eventId = eventId, tag = "APP_INVENTORY", category = "package",
        source = "app_inventory", deviceId = deviceId,
        change = change, packageName = app.packageName, appLabel = app.label, versionCode = app.versionCode,
        installerPackage = app.installer, signingCertSha1 = app.certSha1, signingCertSha256 = app.certSha256,
        firstInstallTime = app.firstInstallTime, systemApp = app.systemApp, launcherVisible = app.launcherVisible,
        accessibilityService = app.accessibilityService, deviceAdmin = app.deviceAdmin,
        notificationListener = app.notificationListener, inputMethod = app.inputMethod,
        permissions = app.permissions.ifEmpty { null },
        smsReceiver = app.smsReceiver, callReceiver = app.callReceiver, installApps = app.installApps,
        initiatingPackage = app.initiatingPackage,
        overlay = app.overlay, vpnService = app.vpnService, hceService = app.hceService,
        defaultSmsApp = app.defaultSmsApp,
    )

    /** A posture event when the settings changed since [previous] (or on the first scan). */
    fun postureEvent(previous: Posture?, current: Posture, deviceId: String, timestamp: String, eventId: Long): FareroEvent? {
        if (previous == current) return null
        return FareroEvent(
            timestamp = timestamp, eventId = eventId, tag = "DEVICE_POSTURE", category = "system",
            source = "posture", deviceId = deviceId,
            adbEnabled = current.adbEnabled, developerOptions = current.developerOptions,
            securityPatch = current.securityPatch, userCaCount = current.userCaCount,
            autoTime = current.autoTime, lockSecure = current.lockSecure,
            androidRelease = current.androidRelease,
            exploitedFixesMissing = current.exploitedMissingCount > 0,
            exploitedFixesMissingCount = current.exploitedMissingCount,
            exploitedFixesMissingCves = current.exploitedMissing.ifEmpty { null },
            userCaPresent = current.userCaCount?.let { it > 0 },
            userCaNames = current.userCaNames.ifEmpty { null },
            httpProxy = current.httpProxy, httpProxySet = current.httpProxy != null,
            privateDns = current.privateDns, vpnActive = current.vpnActive,
            deviceOwnerApp = current.deviceOwnerOther, deviceOwnerOther = current.deviceOwnerOther != null,
            profileOwnerApps = current.profileOwnerOther.ifEmpty { null }, profiles = current.profiles,
        )
    }

    /** Sensitive permissions worth showing, by their short name. */
    val SENSITIVE = setOf(
        "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION", "READ_CALL_LOG", "READ_CONTACTS", "READ_PHONE_STATE",
        "PROCESS_OUTGOING_CALLS", "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW",
        "BIND_ACCESSIBILITY_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_DEVICE_ADMIN",
        "QUERY_ALL_PACKAGES", "PACKAGE_USAGE_STATS", "MANAGE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE",
        "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "BODY_SENSORS", "RECEIVE_BOOT_COMPLETED",
    )

    /** "android.permission.READ_SMS" -> "READ_SMS" when sensitive, else null. */
    fun shortSensitive(permission: String): String? =
        permission.substringAfterLast('.').takeIf { permission.startsWith("android.permission.") && it in SENSITIVE }
}
