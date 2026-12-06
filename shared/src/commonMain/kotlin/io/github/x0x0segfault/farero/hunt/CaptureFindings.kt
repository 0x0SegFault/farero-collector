// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * What a one-shot check of a bug report (or an AndroidQF archive) found, in the order a
 * person should read it: the rule flags, the apps with special powers, the apps that used
 * private data, the crashes, and the phone settings. Pure, so the report is tested on a JVM.
 */
object CaptureFindings {

    /** A rule that fired on one event of the capture. */
    data class Flag(
        val ruleId: String,
        val level: String,
        val detail: String?,
        val packageName: String?,
        val time: String,
        val tag: String,
    )

    /** An app (not part of the system) with a power stalkerware needs. */
    data class AppPowers(
        val packageName: String,
        val installer: String?,
        val fromStore: Boolean,
        val deviceAdmin: Boolean,
        val accessibility: Boolean,
        val notifications: Boolean,
        val flagged: Boolean,
    )

    /** One private-data app-op that a user app used. */
    data class OpUse(
        val packageName: String,
        val op: PrivateOp,
        val lastUse: String,
        val background: Boolean,
        val fromStore: Boolean,
        val installer: String?,
    )

    enum class PrivateOp(vararg val appOps: String) {
        MICROPHONE("RECORD_AUDIO", "PHONE_CALL_MICROPHONE"),
        CAMERA("CAMERA", "PHONE_CALL_CAMERA"),
        LOCATION("FINE_LOCATION", "COARSE_LOCATION"),
        SMS("READ_SMS", "RECEIVE_SMS", "SEND_SMS"),
        CONTACTS("READ_CONTACTS"),
        CALL_LOG("READ_CALL_LOG"),
        CLIPBOARD("READ_CLIPBOARD"),
        SCREEN("PROJECT_MEDIA"),
        OVERLAY("SYSTEM_ALERT_WINDOW"),
        USAGE("GET_USAGE_STATS"),
        NOTIFICATIONS("ACCESS_NOTIFICATIONS"),
        FILES("MANAGE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO");

        companion object {
            fun of(appOp: String?): PrivateOp? = entries.firstOrNull { appOp in it.appOps }
        }
    }

    /** What the capture was checked with: the rule count, the indicator count and their sources. */
    data class Checked(val rules: Int, val indicators: Int, val sources: List<String>)

    data class Summary(
        val format: String,
        val capturedAt: String,
        val apps: Int,
        val userApps: Int,
        val notFromStore: Int,
        val flags: List<Flag>,
        val powers: List<AppPowers>,
        val opUses: List<OpUse>,
        val crashes: List<FareroEvent>,
        val posture: FareroEvent?,
        val checked: Checked? = null,
    ) {
        val highest: String? get() = flags.firstOrNull()?.level
    }

    private val LEVELS = listOf("critical", "high", "medium", "low", "informational")

    fun summarize(
        format: String,
        events: List<FareroEvent>,
        flags: List<Flag>,
        selfPackage: String? = null,
        checked: Checked? = null,
    ): Summary {
        val apps = events.filter { it.tag == "APP_INVENTORY" && it.packageName != selfPackage }
        val user = apps.filter { it.systemApp != true }
        fun fromStore(installer: String?) = installer != null && installer in Hunt.STORES
        val flaggedApps = flags.mapNotNull { it.packageName }.toSet()
        val powers = user
            .filter { it.deviceAdmin == true || it.accessibilityService == true || it.notificationListener == true }
            .map {
                AppPowers(it.packageName!!, it.installerPackage, fromStore(it.installerPackage), it.deviceAdmin == true,
                    it.accessibilityService == true, it.notificationListener == true, it.packageName in flaggedApps)
            }
            .sortedWith(compareBy<AppPowers>({ !it.flagged }, { it.fromStore }, { it.packageName }))
        val ops = events
            .filter { it.tag == "APP_OP_USED" && it.systemApp == false && it.packageName != selfPackage }
            .mapNotNull { e ->
                val op = PrivateOp.of(e.appOp) ?: return@mapNotNull null
                OpUse(e.packageName!!, op, e.lastAccessTime.orEmpty(), e.backgroundAccess == true,
                    fromStore(e.installerPackage), e.installerPackage)
            }
            // The most worrying first: not from a store, then used in the background, then by sense.
            .sortedWith(compareBy<OpUse>({ it.fromStore }, { !it.background }, { it.op.ordinal }, { it.packageName }))
        return Summary(
            format = format,
            capturedAt = events.firstOrNull()?.timestamp.orEmpty(),
            apps = apps.size,
            userApps = user.size,
            notFromStore = user.count { !fromStore(it.installerPackage) },
            flags = flags
                .filter { selfPackage == null || it.packageName != selfPackage }
                .sortedWith(compareBy<Flag>({ LEVELS.indexOf(it.level).let { i -> if (i < 0) LEVELS.size else i } }, { it.time })),
            powers = powers,
            opUses = ops,
            crashes = events.filter { it.tag == "SYSTEM_CRASH" }.sortedBy { it.timestamp },
            posture = events.firstOrNull { it.tag == "DEVICE_POSTURE" },
            checked = checked,
        )
    }
}
