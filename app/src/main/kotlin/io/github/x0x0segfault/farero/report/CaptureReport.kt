// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.report

import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.hunt.CaptureFindings
import io.github.x0x0segfault.farero.hunt.CaptureFindings.PrivateOp

/**
 * The plain-text report of a one-time check of a bug report. It holds only the findings:
 * the flags, the apps with powers, the private-data uses, the crashes and the settings. It
 * does not hold the full app list or anything else from the bug report, so a person can
 * share it with a helpline. [s] resolves a string resource (tests pass their own).
 */
object CaptureReport {

    fun write(
        sum: CaptureFindings.Summary,
        appLine: String,
        madeAt: String,
        s: (Int, Array<out Any>) -> String,
        ruleTitle: (String) -> String,
        ruleAdvice: (String) -> String,
    ): String {
        fun str(id: Int, vararg a: Any) = s(id, a)
        val out = StringBuilder()
        fun line(x: String = "") = out.append(x).append('\n')
        fun heading(x: String) { line(); line(x.uppercase()); line("-".repeat(x.length)) }
        fun time(t: String) = t.removeSuffix("Z").replace('T', ' ').take(16)

        line(str(R.string.capture_report_title).uppercase())
        line(appLine)
        line(str(R.string.capture_report_source, formatName(sum.format, s), time(sum.capturedAt)))
        line(str(R.string.report_made_line, madeAt))

        sum.checked?.let { c ->
            heading(str(R.string.capture_checked_title))
            line(str(R.string.capture_checked_help))
            checkedLines(c, s).forEach { line(it) }
        }

        heading(str(R.string.capture_report_result))
        line(verdict(sum, s))
        line(str(R.string.capture_apps_line, sum.apps, sum.userApps, sum.notFromStore))

        heading(str(R.string.capture_flags))
        if (sum.flags.isEmpty()) line(str(R.string.capture_no_flags))
        for (f in sum.flags) {
            val what = listOfNotNull(f.packageName, f.detail).joinToString(" · ")
            line("${f.level.uppercase()}  ${ruleTitle(f.ruleId)}" + (if (what.isNotEmpty()) "  ($what)" else ""))
            line("  " + (if (f.count > 1) str(R.string.capture_flag_times, f.count, time(f.first), time(f.time)) else time(f.time)) +
                "  [${f.ruleId}]")
            if (f.recurring) line("  " + str(R.string.capture_flag_recurring))
            ruleAdvice(f.ruleId).takeIf { it.isNotBlank() }?.let { line("  $it") }
        }

        if (sum.flags.isNotEmpty()) {
            heading(str(R.string.capture_overview))
            line(str(R.string.capture_overview_help))
            line()
            line(str(R.string.capture_by_rule) + ":")
            for (r in sum.byRule) {
                line("  ${r.level.uppercase()}  ${ruleTitle(r.ruleId)}  [${r.ruleId}]")
                line("    " + str(R.string.capture_by_rule_row, r.hits, r.subjects, time(r.first), time(r.last)))
            }
            line(str(R.string.capture_by_subject) + ":")
            for (w in sum.bySubject) {
                line("  ${w.level.uppercase()}  ${w.subject}")
                line("    " + str(R.string.capture_by_subject_row, w.hits, w.rules.joinToString(", ")))
            }
            line(str(R.string.capture_by_indicator) + ":")
            if (sum.byIndicator.isEmpty()) line("  " + str(R.string.capture_no_indicator_hits))
            for (i in sum.byIndicator) line("  ${i.list}: " + str(R.string.capture_by_indicator_row, i.hits, i.names.joinToString(", ")))
        }

        heading(str(R.string.capture_powers))
        line(str(R.string.capture_powers_help))
        if (sum.powers.isEmpty()) line(str(R.string.capture_no_powers))
        for (a in sum.powers) {
            val powers = listOfNotNull(
                str(R.string.capture_power_admin).takeIf { a.deviceAdmin },
                str(R.string.capture_power_a11y).takeIf { a.accessibility },
                str(R.string.capture_power_notif).takeIf { a.notifications },
                str(R.string.capture_power_sms).takeIf { a.smsReceiver },
                str(R.string.capture_power_calls).takeIf { a.callReceiver },
                str(R.string.capture_power_install).takeIf { a.installApps },
                str(R.string.capture_power_overlay).takeIf { a.overlay },
                str(R.string.capture_power_vpn).takeIf { a.vpn },
                str(R.string.capture_power_nfc).takeIf { a.nfcCard },
                str(R.string.capture_power_default_sms).takeIf { a.defaultSms },
            ).joinToString(", ")
            line("• ${a.packageName}" + (if (a.flagged) "  [${str(R.string.capture_flagged)}]" else ""))
            line("  $powers · ${origin(a.fromStore, a.installer, s)}")
        }

        heading(str(R.string.capture_private))
        line(str(R.string.capture_private_help))
        if (sum.opUses.isEmpty()) line(str(R.string.capture_no_private))
        for ((pkg, uses) in sum.opUses.groupBy { it.packageName }) {
            val first = uses.first()
            line("• $pkg · ${origin(first.fromStore, first.installer, s)}")
            for (u in uses) {
                line("  ${opName(u.op, s)}: " + str(R.string.capture_last_use, time(u.lastUse)) +
                    (if (u.background) " · " + str(R.string.capture_background) else ""))
            }
        }

        heading(str(R.string.capture_removed))
        if (sum.removed.isEmpty()) line(str(R.string.capture_no_removed))
        for (pkg in sum.removed) line("• $pkg")

        heading(str(R.string.capture_battery))
        if (sum.battery.isEmpty()) line(str(R.string.capture_no_battery))
        for (b in sum.battery) line("• " + str(R.string.capture_battery_row, b.packageName ?: "?", CaptureFindings.mah(b.powerMah)))

        heading(str(R.string.capture_crashes))
        if (sum.crashes.isEmpty()) line(str(R.string.capture_no_crashes))
        for (c in sum.crashes) {
            val kind = when (c.systemProcess) {
                true -> " · " + str(R.string.capture_crash_system)
                false -> " · " + str(R.string.capture_crash_app)
                null -> ""
            }
            val surface = if (CaptureFindings.attackSurface(c)) " · " + str(R.string.crash_attack_surface) else ""
            line("${time(c.timestamp)}  ${CaptureFindings.crashWhat(c)}$kind$surface")
            crashKindRes(CaptureFindings.crashKind(c))?.let { line("  " + str(it)) }
            c.crashMissingCves?.takeIf { c.crashMissingFix == true }?.let { line("  " + str(R.string.crash_missing_fix, it.joinToString(", "))) }
            CaptureFindings.crashHow(c)?.let { line("  $it") }
        }

        heading(str(R.string.capture_settings))
        val p = sum.posture
        fun onOff(b: Boolean?) = when (b) { true -> str(R.string.capture_on); false -> str(R.string.capture_off); null -> str(R.string.capture_unknown) }
        val patch = p?.securityPatch ?: str(R.string.capture_unknown)
        line(if (p?.securityPatchOutdated == true) str(R.string.capture_patch_old, patch) else str(R.string.capture_patch, patch))
        p?.exploitedFixesMissingCount?.takeIf { it > 0 }?.let {
            line(str(R.string.capture_exploited_missing, it, p.exploitedFixesMissingCves.orEmpty().joinToString(", ")))
        }
        p?.buildDate?.let { line(str(R.string.capture_update, it.take(10))) }
        p?.buildType?.takeIf { it != "user" }?.let { line(str(R.string.capture_build_type, it)) }
        line(p?.lastBackup?.let { str(R.string.capture_backup, time(it)) } ?: str(R.string.capture_backup_none))
        line(str(R.string.capture_boot, p?.verifiedBootState ?: str(R.string.capture_unknown)))
        line(str(R.string.capture_adb, onOff(p?.adbEnabled)))
        line(str(R.string.capture_devopts, onOff(p?.developerOptions)))

        heading(str(R.string.capture_report_cannot))
        line("• " + str(limitsRes(sum)))
        line("• " + str(R.string.capture_report_note_last))
        line("• " + str(R.string.report_note_absence))

        heading(str(R.string.report_notes))
        line("• " + str(R.string.capture_report_note_findings))
        line("• " + str(R.string.report_note_safety))
        return out.toString()
    }

    fun verdict(sum: CaptureFindings.Summary, s: (Int, Array<out Any>) -> String): String = when {
        sum.flags.isEmpty() -> s(R.string.capture_verdict_clean, emptyArray())
        sum.hits > sum.flags.size -> s(R.string.capture_verdict_hits, arrayOf(sum.flags.size, sum.hits))
        else -> s(R.string.capture_verdict_flags, arrayOf(sum.flags.size))
    }

    fun formatName(format: String, s: (Int, Array<out Any>) -> String) = s(formatRes(format), emptyArray())

    fun formatRes(format: String): Int = when (format) {
        "androidqf" -> R.string.capture_format_androidqf
        "intrusion_log" -> R.string.capture_format_intrusion
        "sms_backup" -> R.string.capture_format_sms
        else -> R.string.capture_format_bugreport
    }

    /** What this kind of file cannot show. */
    fun limitsRes(s: CaptureFindings.Summary): Int = when {
        s.format == "intrusion_log" -> R.string.capture_limits_intrusion
        s.format == "sms_backup" -> R.string.capture_limits_sms
        s.checked?.withSmsBackup == true -> R.string.capture_limits_with_sms
        s.checked?.withIntrusionLog == true -> R.string.capture_limits_with_intrusion
        else -> R.string.capture_limits
    }

    fun rulesAppliedRes(c: CaptureFindings.Checked): Int = when {
        c.smsBackup -> R.string.capture_rules_applied_sms
        c.intrusion -> R.string.capture_rules_applied_intrusion
        c.withSmsBackup -> R.string.capture_rules_applied_with_sms
        c.withIntrusionLog -> R.string.capture_rules_applied_with_intrusion
        else -> R.string.capture_rules_applied
    }

    fun notInRes(c: CaptureFindings.Checked): Int = when {
        c.smsBackup -> R.string.capture_not_in_sms
        c.intrusion -> R.string.capture_not_in_intrusion
        c.withSmsBackup -> R.string.capture_not_in_with_sms
        c.withIntrusionLog -> R.string.capture_not_in_with_intrusion
        else -> R.string.capture_not_in_report
    }

    fun crashKindRes(k: CaptureFindings.CrashKind): Int? = when (k) {
        CaptureFindings.CrashKind.MTE -> R.string.crash_kind_mte
        CaptureFindings.CrashKind.MEMORY_ERROR -> R.string.crash_kind_memory
        CaptureFindings.CrashKind.NULL_POINTER -> R.string.crash_kind_null
        CaptureFindings.CrashKind.KILLED -> R.string.crash_kind_killed
        CaptureFindings.CrashKind.UNKNOWN -> null
    }

    fun origin(fromStore: Boolean, installer: String?, s: (Int, Array<out Any>) -> String) = when {
        fromStore -> s(R.string.capture_from_store, arrayOf(installer.orEmpty()))
        installer == null -> s(R.string.capture_not_from_store, emptyArray()) + ", " + s(R.string.capture_installer_unknown, emptyArray())
        else -> s(R.string.capture_not_from_store, emptyArray()) + " ($installer)"
    }

    fun opRes(op: PrivateOp): Int = when (op) {
        PrivateOp.MICROPHONE -> R.string.op_microphone
        PrivateOp.CAMERA -> R.string.op_camera
        PrivateOp.LOCATION -> R.string.op_location
        PrivateOp.SMS -> R.string.op_sms
        PrivateOp.CONTACTS -> R.string.op_contacts
        PrivateOp.CALL_LOG -> R.string.op_call_log
        PrivateOp.CLIPBOARD -> R.string.op_clipboard
        PrivateOp.SCREEN -> R.string.op_screen
        PrivateOp.OVERLAY -> R.string.op_overlay
        PrivateOp.USAGE -> R.string.op_usage
        PrivateOp.NOTIFICATIONS -> R.string.op_notifications
        PrivateOp.FILES -> R.string.op_files
    }

    fun ruleTypeRes(t: CaptureFindings.RuleType): Int = when (t) {
        CaptureFindings.RuleType.APPS -> R.string.rule_type_apps
        CaptureFindings.RuleType.PRIVATE_DATA -> R.string.rule_type_private
        CaptureFindings.RuleType.CRASHES -> R.string.rule_type_crashes
        CaptureFindings.RuleType.SETTINGS -> R.string.rule_type_settings
        CaptureFindings.RuleType.NETWORK -> R.string.rule_type_network
        CaptureFindings.RuleType.MESSAGES -> R.string.rule_type_messages
        CaptureFindings.RuleType.SECURITY_LOG -> R.string.rule_type_security
    }

    fun dataRes(d: CaptureFindings.DataPart): Int = when (d) {
        CaptureFindings.DataPart.APPS -> R.string.data_apps
        CaptureFindings.DataPart.ACCESSIBILITY -> R.string.data_a11y
        CaptureFindings.DataPart.DEVICE_ADMINS -> R.string.data_admins
        CaptureFindings.DataPart.NOTIFICATION_ACCESS -> R.string.data_notif
        CaptureFindings.DataPart.PRIVATE_DATA -> R.string.data_private
        CaptureFindings.DataPart.CRASHES -> R.string.data_crashes
        CaptureFindings.DataPart.SETTINGS -> R.string.data_settings
    }

    fun iocRes(type: String): Int? = when (type) {
        "package" -> R.string.ioc_package
        "cert_sha1" -> R.string.ioc_cert_sha1
        "cert_sha256" -> R.string.ioc_cert_sha256
        "apk_sha256" -> R.string.ioc_apk_sha256
        "domain" -> R.string.ioc_domain
        "ip" -> R.string.ioc_ip
        else -> null
    }

    /** The "what was checked" lines, shared by the screen and the text report. */
    fun checkedLines(c: CaptureFindings.Checked, s: (Int, Array<out Any>) -> String): List<String> = buildList {
        fun str(id: Int, vararg a: Any) = s(id, a)
        add(str(rulesAppliedRes(c), c.rules, c.applied))
        c.ruleTypes.forEach { add("  " + str(R.string.capture_rule_type_line, str(ruleTypeRes(it.type)), it.applied, it.total)) }
        add(str(R.string.capture_data_read))
        c.seen.forEach { (d, n) -> add("  " + str(R.string.capture_data_line, str(dataRes(d)), n)) }
        add(str(notInRes(c)))
        add(str(R.string.capture_checked, c.rules, c.indicators))
        add(str(R.string.capture_iocs_by_type))
        c.indicatorTypes.forEach { (type, n) -> iocRes(type)?.let { add("  " + str(R.string.capture_data_line, str(it), n)) } }
        if (c.sources.isNotEmpty()) add(str(R.string.capture_sources, c.sources.joinToString(", ")))
    }

    private fun opName(op: PrivateOp, s: (Int, Array<out Any>) -> String) = s(opRes(op), emptyArray())
}
