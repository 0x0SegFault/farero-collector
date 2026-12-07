// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.match.IocPack
import io.github.x0x0segfault.farero.match.RuleDef
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent

/**
 * What a one-shot check of a bug report (or an AndroidQF archive) found, in the order a
 * person should read it: the rule flags, the apps with special powers, the apps that used
 * private data, the crashes, and the phone settings. Pure, so the report is tested on a JVM.
 */
object CaptureFindings {

    /**
     * A rule that fired on the capture. After [summarize], one flag stands for all hits of
     * the same rule on the same app or process with the same detail: [count] hits, from
     * [first] to [time] (the last).
     */
    data class Flag(
        val ruleId: String,
        val level: String,
        val detail: String?,
        val packageName: String?,
        val time: String,
        val tag: String,
        val count: Int = 1,
        val first: String = time,
        /** The indicator list the rule looked up, for an indicator match. */
        val iocList: String? = null,
    ) {
        /** Days from the first to the last hit, or null if a time is not known. */
        val spanDays: Long? get() = runCatching {
            (kotlinx.datetime.Instant.parse(time) - kotlinx.datetime.Instant.parse(first)).inWholeDays
        }.getOrNull()

        /** The same hit again and again for a month or more: more often a bug than an attack. */
        val recurring: Boolean get() = count >= RECURRING_COUNT && (spanDays ?: 0) >= RECURRING_DAYS
    }

    const val RECURRING_COUNT = 5
    const val RECURRING_DAYS = 30L

    /** Totals for one rule: how many hits, on how many apps or processes. */
    data class RuleTotal(val ruleId: String, val level: String, val hits: Int, val subjects: Int, val first: String, val last: String)

    /** Totals for one app, process or domain: the rules that fired on it. */
    data class SubjectTotal(val subject: String, val level: String, val hits: Int, val rules: List<String>)

    /** Totals for one indicator list: hits and the names (families) that matched. */
    data class IndicatorTotal(val list: String, val hits: Int, val names: List<String>)

    /** Joins the hits of the same rule, subject and detail. Input in any order. */
    fun group(flags: List<Flag>): List<Flag> =
        flags.groupBy { Triple(it.ruleId, it.packageName, it.detail) }.values.map { same ->
            val sorted = same.sortedBy { it.time }
            sorted.last().copy(count = same.sumOf { it.count }, first = sorted.first().first)
        }

    private fun levelRank(level: String) = LEVELS.indexOf(level).let { if (it < 0) LEVELS.size else it }

    private fun highestOf(flags: List<Flag>) = flags.minBy { levelRank(it.level) }.level

    fun byRule(flags: List<Flag>): List<RuleTotal> = flags.groupBy { it.ruleId }.map { (id, l) ->
        RuleTotal(id, highestOf(l), l.sumOf { it.count }, l.mapNotNull { it.packageName }.distinct().size,
            l.minOf { it.first }, l.maxOf { it.time })
    }.sortedWith(compareBy<RuleTotal>({ levelRank(it.level) }, { -it.hits }, { it.ruleId }))

    fun bySubject(flags: List<Flag>): List<SubjectTotal> = flags.filter { it.packageName != null }.groupBy { it.packageName!! }
        .map { (who, l) -> SubjectTotal(who, highestOf(l), l.sumOf { it.count }, l.map { it.ruleId }.distinct()) }
        .sortedWith(compareBy<SubjectTotal>({ levelRank(it.level) }, { -it.hits }, { it.subject }))

    fun byIndicator(flags: List<Flag>): List<IndicatorTotal> = flags.filter { it.iocList != null }.groupBy { it.iocList!! }
        .map { (list, l) -> IndicatorTotal(list, l.sumOf { it.count }, l.mapNotNull { it.detail }.distinct().sorted()) }
        .sortedWith(compareBy<IndicatorTotal>({ -it.hits }, { it.list }))

    /** An app (not part of the system) with a power stalkerware needs. */
    data class AppPowers(
        val packageName: String,
        val installer: String?,
        val fromStore: Boolean,
        val deviceAdmin: Boolean,
        val accessibility: Boolean,
        val notifications: Boolean,
        val flagged: Boolean,
        /** The next three are listed only for apps not from a store: many store apps have them. */
        val smsReceiver: Boolean = false,
        val callReceiver: Boolean = false,
        val installApps: Boolean = false,
        val overlay: Boolean = false,
        val vpn: Boolean = false,
        val nfcCard: Boolean = false,
        val defaultSms: Boolean = false,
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
        SMS("READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "READ_ICC_SMS"),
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

    /** Kinds of rule, by the data they read. */
    enum class RuleType { APPS, PRIVATE_DATA, CRASHES, SETTINGS, NETWORK, MESSAGES, SECURITY_LOG }

    /** Kinds of data a bug report or an AndroidQF archive can hold, and what Farero read. */
    enum class DataPart { APPS, ACCESSIBILITY, DEVICE_ADMINS, NOTIFICATION_ACCESS, PRIVATE_DATA, CRASHES, SETTINGS }

    data class RuleCount(val type: RuleType, val total: Int, val applied: Int)

    /**
     * What the capture was checked with and what it held: rules by type (and how many can
     * apply to a capture), indicators by type and their sources, and the data parts read.
     */
    data class Checked(
        val rules: Int,
        val indicators: Int,
        val sources: List<String>,
        val ruleTypes: List<RuleCount> = emptyList(),
        val indicatorTypes: Map<String, Int> = emptyMap(),
        val seen: Map<DataPart, Int> = emptyMap(),
        /** The capture is an Android intrusion log (not a bug report or AndroidQF archive). */
        val intrusion: Boolean = false,
        /** The capture is an AndroidQF archive that also holds an intrusion log (intrusion_logs/). */
        val withIntrusionLog: Boolean = false,
        /** The capture is an Android backup: only the links of its SMS. */
        val smsBackup: Boolean = false,
        /** The capture also holds the SMS links of an Android backup (AndroidQF backup.ab). */
        val withSmsBackup: Boolean = false,
    ) {
        val applied: Int get() = ruleTypes.sumOf { it.applied }
    }

    /** Crashes of one process (or one DropBox tag): how many, the last one first, and the most serious kind. */
    data class CrashGroup(val what: String, val count: Int, val last: FareroEvent, val first: FareroEvent, val kind: CrashKind = crashKind(last))

    /**
     * What a crash most likely is, most serious first. A memory-safety error is what a failed
     * exploit leaves; a null pointer or a signal from another process is most often a bug or
     * a person.
     */
    enum class CrashKind { MTE, MEMORY_ERROR, NULL_POINTER, KILLED, UNKNOWN }

    fun crashKind(e: FareroEvent): CrashKind = when {
        e.crashMte == true -> CrashKind.MTE
        e.crashMemoryError == true -> CrashKind.MEMORY_ERROR
        e.crashKilled == true -> CrashKind.KILLED
        e.crashNullDeref == true -> CrashKind.NULL_POINTER
        else -> CrashKind.UNKNOWN
    }

    /**
     * Processes that read data from other people (media, Bluetooth, NFC, radio, messaging,
     * the browser sandbox): the targets of zero-click and one-click exploits. Same list as the
     * farero-detect rule farero_crash_memory_attack_surface.
     */
    val ATTACK_SURFACE = listOf(
        "media.extractor", "media.codec", "media.swcodec", "mediaserver", "media.c2", "bluetooth",
        "com.android.nfc", "rild", "com.android.phone", "sandboxed_process", "com.google.android.apps.messaging",
        "com.android.messaging", "com.android.mms", "com.whatsapp", "org.thoughtcrime.securesms",
        "org.telegram.messenger", "com.facebook.orca", "com.viber.voip", "surfaceflinger",
    )

    fun attackSurface(e: FareroEvent): Boolean = e.processName?.let { p -> ATTACK_SURFACE.any { p.contains(it) } } == true

    /** [crashes] grouped by what crashed, the group with the latest crash first. */
    fun crashGroups(crashes: List<FareroEvent>): List<CrashGroup> =
        crashes.groupBy { crashWhat(it) }
            .map { (what, list) ->
                CrashGroup(what, list.size, list.maxBy { it.timestamp }, list.minBy { it.timestamp }, list.minOf { crashKind(it) })
            }
            .sortedByDescending { it.last.timestamp }

    /** What crashed: the process from a crash file, or the DropBox tag. */
    fun crashWhat(e: FareroEvent): String = e.processName ?: e.crashTag ?: "?"

    /** How it crashed, from a crash file: signal, then the cause, the abort message or the code. Null for DropBox records. */
    const val ABORT_MAX = 160

    /** The first line of an abort message, cut at [ABORT_MAX] characters: some hold a full stack. */
    fun short(abort: String): String {
        val first = abort.substringBefore("\\12").substringBefore('\n').trim()
        return if (first.length <= ABORT_MAX && first.length == abort.length) first else first.take(ABORT_MAX).trimEnd() + " …"
    }

    private val HEX = Regex("0x[0-9a-fA-F]{6,}")

    /** [crashHow] with long hex numbers (addresses) hidden: crashes with the same cause match. */
    fun crashCause(e: FareroEvent): String? = crashHow(e)?.replace(HEX, "0x…")

    fun crashHow(e: FareroEvent): String? {
        val why = e.crashCause ?: e.crashAbort?.let { "\"${short(it)}\"" } ?: e.crashCode
        return listOfNotNull(e.crashSignal, why, e.crashFrame).joinToString(" · ").ifEmpty { null }
    }

    fun ruleType(tag: String?): RuleType = when (tag) {
        "APP_INVENTORY" -> RuleType.APPS
        "APP_OP_USED" -> RuleType.PRIVATE_DATA
        "SYSTEM_CRASH" -> RuleType.CRASHES
        "DEVICE_POSTURE", "INPUT_DEVICE", "USB_DEVICE", "BLUETOOTH_DEVICE" -> RuleType.SETTINGS
        "DNS_QUERY", "NETWORK_CONNECT" -> RuleType.NETWORK
        SmsBackup.TAG -> RuleType.MESSAGES
        else -> RuleType.SECURITY_LOG
    }

    /**
     * A rule can apply to a capture when it reads data a capture holds. A capture is one
     * snapshot: it has no "new app" change. Rules that count events in a time window do
     * apply: each event keeps its own time (crashes, intrusion log records).
     */
    fun appliesToCapture(rule: RuleDef): Boolean =
        ruleType(rule.tag) in setOf(RuleType.APPS, RuleType.PRIVATE_DATA, RuleType.CRASHES, RuleType.SETTINGS) &&
            rule.equals["change"].let { it == null || it == "baseline" }

    /** The events the intrusion log parsers make (farero-detect parsers/intrusion_log/). */
    val INTRUSION_TAGS = setOf(
        "DNS_QUERY", "NETWORK_CONNECT", "APP_PROCESS_START", "ADB_SHELL_CMD", "ADB_SHELL_INTERACTIVE",
        "SYNC_SEND_FILE", "SYNC_RECV_FILE", "OS_STARTUP", "OS_SHUTDOWN", "USER_RESTRICTION_ADDED",
        "USER_RESTRICTION_REMOVED", "PACKAGE_INSTALLED", "PACKAGE_UPDATED", "PACKAGE_UNINSTALLED",
        "CERT_AUTHORITY_INSTALLED", "KEYGUARD_DISMISS_AUTH_ATTEMPT", "KEYGUARD_DISMISSED",
        "BLUETOOTH_CONNECTION", "KEY_INTEGRITY_VIOLATION", "CRYPTO_SELF_TEST_COMPLETED", "LOGGING_STOPPED",
    )

    fun appliesToIntrusionLog(rule: RuleDef): Boolean =
        rule.tag in INTRUSION_TAGS && rule.correlation?.steps.orEmpty().all { it.tag in INTRUSION_TAGS }

    /**
     * Runs [matcher] on the events of a file, oldest first, each at its own time: a rule that
     * counts events in a time window (5 failed unlocks in 5 minutes) sees the real gaps.
     */
    fun flags(matcher: SigmaMatcher, events: List<FareroEvent>, progress: ((Int, Int) -> Unit)? = null): List<Flag> {
        fun epoch(e: FareroEvent) = runCatching { kotlinx.datetime.Instant.parse(e.timestamp).epochSeconds }.getOrNull()
        var n = 0
        return events.sortedBy { epoch(it) ?: Long.MIN_VALUE }.flatMap { e ->
            if (progress != null && (++n % 200 == 0 || n == events.size)) progress(n, events.size)
            matcher.onCaptureEvent(e, epoch(e)).map { h ->
                Flag(h.ruleId, h.level, h.detail, e.packageName ?: e.processName ?: e.linkDomain, e.timestamp, e.tag,
                    iocList = matcher.iocListOf[h.ruleId])
            }
        }
    }

    fun checked(rules: List<RuleDef>, pack: IocPack, extraSources: List<String>, events: List<FareroEvent>): Checked {
        val sms = events.isNotEmpty() && events.all { it.source == SmsBackup.SOURCE }
        val withSms = !sms && events.any { it.source == SmsBackup.SOURCE }
        val rest = events.filter { it.source != SmsBackup.SOURCE }
        val intrusion = rest.isNotEmpty() && rest.all { it.source == "intrusion_log" }
        val withIntrusionLog = !intrusion && rest.any { it.source == "intrusion_log" }
        val base: (RuleDef) -> Boolean = when {
            sms -> { _ -> false }
            intrusion -> ::appliesToIntrusionLog
            withIntrusionLog -> { r -> appliesToCapture(r) || appliesToIntrusionLog(r) }
            else -> ::appliesToCapture
        }
        val applies: (RuleDef) -> Boolean = if (sms || withSms) { r -> base(r) || r.tag == SmsBackup.TAG } else base
        val apps = events.filter { it.tag == "APP_INVENTORY" }
        val seen = linkedMapOf(
            DataPart.APPS to apps.size,
            DataPart.ACCESSIBILITY to apps.count { it.accessibilityService == true },
            DataPart.DEVICE_ADMINS to apps.count { it.deviceAdmin == true },
            DataPart.NOTIFICATION_ACCESS to apps.count { it.notificationListener == true },
            DataPart.PRIVATE_DATA to events.count { it.tag == "APP_OP_USED" },
            DataPart.CRASHES to events.count { it.tag == "SYSTEM_CRASH" },
            DataPart.SETTINGS to events.count { it.tag == "DEVICE_POSTURE" },
        )
        val types = RuleType.entries.map { type ->
            val of = rules.filter { ruleType(it.tag) == type }
            RuleCount(type, of.size, of.count(applies))
        }.filter { it.total > 0 }
        val iocTypes = pack.lists.values.groupBy { it.type }
            .mapValues { (_, l) -> l.sumOf { it.entries.size } }
            .filterValues { it > 0 }
        return Checked(
            rules = rules.size,
            indicators = iocTypes.values.sum(),
            sources = (pack.attribution.map { it.name } + extraSources).distinct(),
            ruleTypes = types,
            indicatorTypes = iocTypes,
            seen = seen,
            intrusion = intrusion,
            withIntrusionLog = withIntrusionLog,
            smsBackup = sms,
            withSmsBackup = withSms,
        )
    }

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
        /** Apps the battery history saw removed and that are not installed now. */
        val removed: List<String> = emptyList(),
        /** User apps with the highest battery use, highest first (at most [TOP_BATTERY]). */
        val battery: List<FareroEvent> = emptyList(),
    ) {
        val highest: String? get() = flags.firstOrNull()?.level
        /** All hits before grouping. */
        val hits: Int get() = flags.sumOf { it.count }
        val byRule: List<RuleTotal> get() = byRule(flags)
        val bySubject: List<SubjectTotal> get() = bySubject(flags)
        val byIndicator: List<IndicatorTotal> get() = byIndicator(flags)
    }

    const val TOP_BATTERY = 5

    /** Battery use in mAh with one decimal, the same in every language. */
    fun mah(value: Double?): String = ((value ?: 0.0) * 10).let { kotlin.math.round(it) / 10 }.toString()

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
        val installed = events.filter { it.tag == "APP_INVENTORY" }.mapNotNull { it.packageName }.toSet()
        fun fromStore(installer: String?) = installer != null && installer in Hunt.STORES
        val flaggedApps = flags.mapNotNull { it.packageName }.toSet()
        val powers = user
            .map {
                val outside = !fromStore(it.installerPackage)
                AppPowers(it.packageName!!, it.installerPackage, !outside, it.deviceAdmin == true,
                    it.accessibilityService == true, it.notificationListener == true, it.packageName in flaggedApps,
                    smsReceiver = outside && it.smsReceiver == true, callReceiver = outside && it.callReceiver == true,
                    installApps = outside && it.installApps == true, overlay = outside && it.overlay == true,
                    vpn = outside && it.vpnService == true, nfcCard = outside && it.hceService == true,
                    defaultSms = outside && it.defaultSmsApp == true)
            }
            .filter { it.deviceAdmin || it.accessibility || it.notifications || it.smsReceiver || it.callReceiver || it.installApps ||
                it.overlay || it.vpn || it.nfcCard || it.defaultSms }
            .sortedWith(compareBy<AppPowers>({ !it.flagged }, { it.fromStore }, { it.packageName }))
        val ops = events
            .filter { it.tag == "APP_OP_USED" && it.systemApp == false && it.packageName != selfPackage }
            .mapNotNull { e ->
                val op = PrivateOp.of(e.appOp) ?: return@mapNotNull null
                OpUse(e.packageName!!, op, e.lastAccessTime.orEmpty(), e.backgroundAccess == true,
                    fromStore(e.installerPackage), e.installerPackage)
            }
            // One line per app and sense: images and videos are both "files", keep the latest use.
            .groupBy { it.packageName to it.op }.map { (_, same) -> same.maxBy { it.lastUse } }
            // The most worrying first: not from a store, then used in the background, then by sense.
            .sortedWith(compareBy<OpUse>({ it.fromStore }, { !it.background }, { it.op.ordinal }, { it.packageName }))
        return Summary(
            format = format,
            // An intrusion log has no capture time: show its last event.
            capturedAt = if (format == "intrusion_log" || format == SmsBackup.SOURCE) {
                events.maxByOrNull { runCatching { kotlinx.datetime.Instant.parse(it.timestamp) }.getOrNull() ?: kotlinx.datetime.Instant.DISTANT_PAST }?.timestamp.orEmpty()
            } else {
                events.firstOrNull { it.source != "intrusion_log" && it.source != SmsBackup.SOURCE }?.timestamp.orEmpty()
            },
            apps = apps.size,
            userApps = user.size,
            notFromStore = user.count { !fromStore(it.installerPackage) },
            // One flag per rule, subject and detail. Most serious first; in a level, a hit that
            // repeats for months comes after the others, then the latest first.
            flags = group(flags.filter { selfPackage == null || it.packageName != selfPackage })
                .sortedWith(compareBy<Flag>({ levelRank(it.level) }, { it.recurring }).thenByDescending { it.time }),
            powers = powers,
            opUses = ops,
            crashes = events.filter { it.tag == "SYSTEM_CRASH" }.sortedBy { it.timestamp },
            posture = events.firstOrNull { it.tag == "DEVICE_POSTURE" },
            checked = checked,
            removed = events.filter { it.tag == "APP_REMOVED" }.mapNotNull { it.packageName }
                .filter { it !in installed }.distinct().sorted(),
            battery = events
                .filter { it.tag == "APP_BATTERY_USE" && it.systemApp == false && it.packageName != null && it.packageName != selfPackage }
                .sortedByDescending { it.powerMah ?: 0.0 }
                .take(TOP_BATTERY),
        )
    }
}
