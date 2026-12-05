// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.inventory.AppInfo
import io.github.x0x0segfault.farero.match.IocIndex

/**
 * Hunting without a SIEM: rank what on the phone deserves a look. Each reason is a trait
 * stalkerware needs (to read the screen, hide, resist removal, read notifications, log
 * keys) or a match on a known IOC. One trait alone is common in good apps; several
 * together, on an app no store installed, are not.
 */
object Hunt {

    enum class Reason(val weight: Int) {
        KNOWN_STALKERWARE(100),
        HIDDEN_ICON(25),
        ACCESSIBILITY(30),
        DEVICE_ADMIN(20),
        NOTIFICATION_ACCESS(15),
        KEYBOARD(15),
        NOT_FROM_STORE(10),
        SENSITIVE_PERMISSIONS(2), // per permission, up to 10
    }

    data class AppFinding(val app: AppInfo, val reasons: List<Reason>, val score: Int, val family: String?)

    /** App stores and the system updater. A file manager install ("packageinstaller") is not a store. */
    val STORES = setOf(
        "com.android.vending", "org.fdroid.fdroid", "org.fdroid.basic", "com.aurora.store",
        "com.looker.droidify", "com.machiav3lli.fdroid", "app.accrescent.client", "dev.imranr.obtainium",
        "com.amazon.venezia", "com.sec.android.app.samsungapps", "com.huawei.appmarket",
        "com.xiaomi.market", "com.heytap.market", "com.oppo.market", "com.bbk.appstore",
        "com.google.android.feedback", "app.grapheneos.apps",
    )

    fun appsToCheck(apps: List<AppInfo>, iocs: IocIndex, selfPackage: String? = null): List<AppFinding> =
        apps.asSequence()
            .filter { it.packageName != selfPackage }
            .mapNotNull { assess(it, iocs) }
            .sortedWith(compareByDescending<AppFinding> { it.score }.thenBy { it.app.packageName })
            .toList()

    fun assess(app: AppInfo, iocs: IocIndex): AppFinding? {
        val family = iocs.match("farero_stalkerware_pkg", app.packageName, "exact")
            ?: app.certSha1?.let { iocs.match("farero_stalkerware_cert_sha1", it, "exact") }
            ?: app.certSha256?.let { iocs.match("farero_stalkerware_cert_sha256", it, "exact") }
        // System apps hold these powers by design; only a known IOC makes one worth a look.
        if (app.systemApp && family == null) return null
        val reasons = buildList {
            if (family != null) add(Reason.KNOWN_STALKERWARE)
            if (!app.launcherVisible) add(Reason.HIDDEN_ICON)
            if (app.accessibilityService) add(Reason.ACCESSIBILITY)
            if (app.deviceAdmin) add(Reason.DEVICE_ADMIN)
            if (app.notificationListener == true) add(Reason.NOTIFICATION_ACCESS)
            if (app.inputMethod) add(Reason.KEYBOARD)
            if (app.installer == null || app.installer !in STORES) add(Reason.NOT_FROM_STORE)
            if (app.permissions.isNotEmpty()) add(Reason.SENSITIVE_PERMISSIONS)
        }
        val score = reasons.sumOf { if (it == Reason.SENSITIVE_PERMISSIONS) 2 * app.permissions.size.coerceAtMost(10) else it.weight }
        // A power (not only "not from a store" or permissions) or an IOC is needed to list it.
        val strong = reasons.any { it != Reason.NOT_FROM_STORE && it != Reason.SENSITIVE_PERMISSIONS }
        val sideloadedSpyShape = Reason.NOT_FROM_STORE in reasons && app.permissions.size >= 4
        return if (strong || sideloadedSpyShape) AppFinding(app, reasons, score, family) else null
    }

    /** One domain an app asked for in the period. */
    data class DomainStat(
        val packageName: String?,
        val domain: String,
        val count: Int,
        val firstSeen: Long,
        val lastSeen: Long,
        val family: String? = null,
    )

    /**
     * Domains to look at: known stalkerware first, then domains first seen recently (new
     * contacts), then the rest by count. [recentSince] is epoch seconds.
     */
    fun rankDomains(stats: List<DomainStat>, iocs: IocIndex, recentSince: Long): List<DomainStat> =
        stats.map { it.copy(family = iocs.match("farero_stalkerware_domain", it.domain, "domain")) }
            .sortedWith(
                compareByDescending<DomainStat> { it.family != null }
                    .thenByDescending { it.firstSeen >= recentSince }
                    .thenByDescending { it.firstSeen }
                    .thenByDescending { it.count },
            )

    /** Data sent per app in the period. */
    data class Upload(val packageName: String?, val txBytes: Long, val rxBytes: Long)

    /**
     * Apps that sent the most. An app that sends much more than it receives is unusual for
     * most apps (backups and camera uploads are the honest exceptions).
     */
    fun rankUploads(uploads: List<Upload>, limit: Int = 10): List<Upload> =
        uploads.filter { it.txBytes > 0 }.sortedByDescending { it.txBytes }.take(limit)

    fun sendsMoreThanReceives(u: Upload) = u.txBytes > 10L * 1024 * 1024 && u.txBytes > 2 * u.rxBytes
}
