// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.hunt.BugReportRequest
import androidx.compose.ui.graphics.Color
import io.github.x0x0segfault.farero.hunt.CaptureFindings
import io.github.x0x0segfault.farero.hunt.CaptureReader
import io.github.x0x0segfault.farero.report.CaptureReport
import io.github.x0x0segfault.farero.report.ReportTexts
import io.github.x0x0segfault.farero.LockGate

/**
 * File types in the file picker: a bug report or AndroidQF archive (ZIP), or an Android 16
 * intrusion log (.txt or ZIP). The short .txt summary next to a bug report is refused with a hint.
 */
private val CAPTURE_TYPES = arrayOf(
    "application/zip", "application/x-zip-compressed", "application/vnd.android.bugreport", "application/octet-stream",
    "text/plain",
)

/** The picker opens in Android's "Bug reports" folder when the phone has it. */
private val BUG_REPORTS_ROOT: Uri = DocumentsContract.buildRootUri("com.android.shell.documents", "bugreport")

private class OpenBugReport : ActivityResultContracts.OpenDocument() {
    override fun createIntent(context: Context, input: Array<String>): Intent =
        super.createIntent(context, input).putExtra(DocumentsContract.EXTRA_INITIAL_URI, BUG_REPORTS_ROOT)
}

/** Rows shown before "Show more" in a long list. */
private const val FIRST_ROWS = 5

/**
 * The one-time check of a bug report in the Hunt tab: the steps and a file picker, then
 * the result in sections, with the report to share and the events to export.
 */
fun LazyListScope.captureItems(vm: FareroViewModel, cap: FareroViewModel.CaptureState) {
    val r = cap.result
    if (r == null) {
        item(key = "capture:start") { CaptureStart(vm, cap) }
        return
    }
    val s = r.summary
    item(key = "capture:head") { CaptureHead(vm, s) }
    s.checked?.let { c -> item(key = "capture:checked") { CheckedCard(c) } }
    item(key = "capture:flags-t") { Eyebrow(stringResource(R.string.capture_flags), modifier = Modifier.padding(top = 12.dp)) }
    if (s.flags.isEmpty()) {
        item(key = "capture:flags-none") { GlassPane { Text(stringResource(R.string.capture_no_flags), style = MaterialTheme.typography.bodyMedium) } }
    } else {
        items(s.flags.size, key = { "capture:flag:$it" }) { i -> FlagCard(vm, s, s.flags[i]) }
        item(key = "capture:overview") { OverviewCard(s) }
    }
    item(key = "capture:powers") {
        Section(stringResource(R.string.capture_powers), stringResource(R.string.capture_powers_help),
            stringResource(R.string.capture_no_powers), s.powers) { PowerRow(it) }
    }
    item(key = "capture:private") {
        val byApp = s.opUses.groupBy { it.packageName }.entries.toList()
        Section(stringResource(R.string.capture_private), stringResource(R.string.capture_private_help),
            stringResource(R.string.capture_no_private), byApp) { (pkg, uses) -> OpRow(pkg, uses) }
    }
    item(key = "capture:removed") {
        Section(stringResource(R.string.capture_removed), stringResource(R.string.capture_removed_help),
            stringResource(R.string.capture_no_removed), s.removed) { pkg ->
            Text(pkg, style = MaterialTheme.typography.bodySmall, fontFamily = Mono)
        }
    }
    item(key = "capture:battery") {
        Section(stringResource(R.string.capture_battery), stringResource(R.string.capture_battery_help),
            stringResource(R.string.capture_no_battery), s.battery) { b ->
            Text(stringResource(R.string.capture_battery_row, b.packageName ?: "?", CaptureFindings.mah(b.powerMah)),
                style = MaterialTheme.typography.bodySmall, fontFamily = Mono)
        }
    }
    item(key = "capture:crashes") {
        Section(stringResource(R.string.capture_crashes), stringResource(R.string.capture_crashes_help),
            stringResource(R.string.capture_no_crashes), CaptureFindings.crashGroups(s.crashes)) { g -> CrashRow(g) }
    }
    item(key = "capture:settings") { SettingsSection(s) }
    item(key = "capture:export") { ExportCard(vm) }
}

@Composable
private fun CaptureStart(vm: FareroViewModel, cap: FareroViewModel.CaptureState) {
    val ctx = LocalContext.current
    val pick = rememberLauncherForActivityResult(OpenBugReport()) { uri -> uri?.let(vm::checkCapture) }
    var devOn by remember { mutableStateOf(BugReportRequest.developerOptionsOn(ctx)) }
    val owner = remember { BugReportRequest.canRequest(ctx) }
    // The user comes back from Settings: check again if Developer options are on.
    LifecycleResumeEffect(Unit) {
        devOn = BugReportRequest.developerOptionsOn(ctx)
        onPauseOrDispose { }
    }
    fun open(action: String) {
        LockGate.skipNextLock() // Settings stops this activity; do not re-lock
        runCatching { ctx.startActivity(Intent(action)) }
            .onFailure { runCatching { ctx.startActivity(Intent(Settings.ACTION_SETTINGS)) } }
    }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.capture_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.capture_intro), style = MaterialTheme.typography.bodySmall)
            when {
                cap.reading -> CheckProgress(cap.progress)
                cap.waiting -> {
                    Text(stringResource(if (owner) R.string.capture_waiting else R.string.capture_waiting_share), style = MaterialTheme.typography.bodySmall)
                    var now by remember { mutableStateOf(System.currentTimeMillis()) }
                    LaunchedEffect(cap.waitingSince) {
                        while (true) { now = System.currentTimeMillis(); kotlinx.coroutines.delay(1000) }
                    }
                    val s = ((now - cap.waitingSince) / 1000).coerceAtLeast(0)
                    Text(stringResource(R.string.capture_waited, s / 60, s % 60), style = MaterialTheme.typography.bodyMedium, fontFamily = Mono)
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    if (!owner) {
                        OutlinedButton(onClick = { open(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) }) { Text(stringResource(R.string.capture_open_dev)) }
                    }
                    TextButton(onClick = {
                        LockGate.skipNextLock()
                        pick.launch(CAPTURE_TYPES)
                    }) { Text(stringResource(R.string.capture_pick)) }
                    TextButton(onClick = vm::clearCapture) { Text(stringResource(R.string.capture_cancel)) }
                }
                else -> {
                    cap.error?.let {
                        Text(stringResource(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    val last by vm.lastCheck.collectAsState()
                    last?.let { l ->
                        Text(stringResource(R.string.capture_last_check, stringResource(CaptureReport.formatRes(l.format)), time(l.madeAt),
                            shortTime(java.time.Instant.ofEpochMilli(l.checkedAt).toString()), l.flags, l.hits),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (owner) {
                        Text(stringResource(R.string.capture_owner_help), style = MaterialTheme.typography.bodySmall)
                        Button(onClick = { vm.requestBugReport() }) { Text(stringResource(R.string.capture_request)) }
                    } else {
                        Step(1, stringResource(if (devOn) R.string.capture_step_dev_done else R.string.capture_step_dev), done = devOn)
                        if (!devOn) {
                            OutlinedButton(onClick = { open(Settings.ACTION_DEVICE_INFO_SETTINGS) }) {
                                Text(stringResource(R.string.capture_open_about))
                            }
                        }
                        Step(2, stringResource(R.string.capture_step_report), done = false)
                        Button(onClick = { vm.waitForReport(); open(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) }, enabled = devOn) {
                            Text(stringResource(R.string.capture_make_report))
                        }
                        Step(3, stringResource(R.string.capture_step_share), done = false)
                    }
                    Text(stringResource(R.string.capture_which), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(stringResource(R.string.capture_pick_help), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    TextButton(onClick = {
                        LockGate.skipNextLock() // the picker stops this activity; do not re-lock
                        pick.launch(CAPTURE_TYPES)
                    }) { Text(stringResource(R.string.capture_pick)) }
                    Text(stringResource(R.string.capture_intrusion_hint), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(stringResource(R.string.capture_backup_hint), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

/** The check at work: the step (of 4), what it reads, and a bar with the count. */
@Composable
private fun CheckProgress(p: CaptureReader.Progress?) {
    val step = p?.step ?: CaptureReader.Step.OPEN
    val name = stringResource(when (step) {
        CaptureReader.Step.OPEN -> R.string.capture_step_open
        CaptureReader.Step.READ -> R.string.capture_step_read
        CaptureReader.Step.PARSE -> R.string.capture_step_parse
        CaptureReader.Step.RULES -> R.string.capture_step_rules
    })
    Text(stringResource(R.string.capture_step_of, step.ordinal + 1, CaptureReader.Step.entries.size, name), style = MaterialTheme.typography.bodyMedium)
    val total = p?.total ?: 0
    if (total > 0) {
        LinearProgressIndicator(progress = { (p!!.done.toFloat() / total).coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
        Text(
            if (step == CaptureReader.Step.RULES) stringResource(R.string.capture_count_events, p!!.done, total)
            else stringResource(R.string.capture_count_mb, p!!.done shr 20, total shr 20),
            style = MaterialTheme.typography.bodySmall, fontFamily = Mono,
        )
    } else {
        LinearProgressIndicator(Modifier.fillMaxWidth())
    }
    p?.detail?.let {
        Text(
            if (step == CaptureReader.Step.RULES) stringResource(R.string.capture_rules_detail, it) else it,
            style = MaterialTheme.typography.labelSmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun Step(n: Int, text: String, done: Boolean) {
    Row {
        Text(if (done) "✓" else "$n.", style = MaterialTheme.typography.bodySmall, fontFamily = Mono,
            color = if (done) LocalSea.current.info else MaterialTheme.colorScheme.onSurface, modifier = Modifier.width(20.dp))
        Text(text, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun CaptureHead(vm: FareroViewModel, s: CaptureFindings.Summary) {
    val sea = LocalSea.current
    val formatName = stringResource(io.github.x0x0segfault.farero.report.CaptureReport.formatRes(s.format))
    val intrusion = s.format == "intrusion_log"
    // An intrusion log and an SMS backup have no app list: hide the app counts.
    val noApps = intrusion || s.format == "sms_backup"
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Eyebrow(stringResource(R.string.capture_result_title), modifier = Modifier.padding(top = 12.dp))
        GlassPane {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                val res = LocalResources.current
                Text(
                    CaptureReport.verdict(s) { id, a -> res.getString(id, *a) },
                    style = MaterialTheme.typography.titleMedium,
                    color = if (s.flags.any { it.level in setOf("critical", "high", "medium") }) sea.warn else MaterialTheme.colorScheme.onSurface,
                )
                Text("$formatName · " + stringResource(
                    when {
                        intrusion -> R.string.capture_made_intrusion
                        s.format == "sms_backup" -> R.string.capture_made_sms
                        s.format == "androidqf" -> R.string.capture_made_androidqf
                        else -> R.string.capture_made
                    },
                    time(s.capturedAt),
                ), style = MaterialTheme.typography.bodySmall)
                if (!noApps) Text(stringResource(R.string.capture_apps_line, s.apps, s.userApps, s.notFromStore), style = MaterialTheme.typography.bodySmall)
                s.checked?.let { c ->
                    Text(stringResource(R.string.capture_checked, c.rules, c.indicators), style = MaterialTheme.typography.bodySmall)
                }
                Text(stringResource(io.github.x0x0segfault.farero.report.CaptureReport.limitsRes(s)), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                TextButton(onClick = vm::clearCapture) { Text(stringResource(R.string.capture_again)) }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Tile(s.flags.size, stringResource(R.string.capture_tile_flags), if (s.flags.isNotEmpty()) sea.warn else null, Modifier.weight(1f))
            // No app list: a 0 there would look like a clean result.
            if (!noApps) {
                Tile(s.powers.size, stringResource(R.string.capture_tile_powers), null, Modifier.weight(1f))
                Tile(s.opUses.size, stringResource(R.string.capture_tile_private), null, Modifier.weight(1f))
            } else {
                Spacer(Modifier.weight(2f))
            }
        }
    }
}

@Composable
private fun FlagCard(vm: FareroViewModel, s: CaptureFindings.Summary, f: CaptureFindings.Flag) {
    val sea = LocalSea.current
    val rules by vm.rules.collectAsState()
    LaunchedEffect(Unit) { if (rules.isEmpty()) vm.loadRules() }
    val rule = rules.firstOrNull { it.id == f.ruleId }
    // The crashes behind a crash flag: the same process, oldest first.
    val crashes = if (f.tag == "SYSTEM_CRASH") s.crashes.filter { it.processName == f.packageName } else emptyList()
    var open by rememberSaveable(f.ruleId, f.packageName, f.time) { mutableStateOf(false) }
    val title = ReportTexts.ruleTitleRes(f.ruleId)?.let { stringResource(it) } ?: f.ruleId
    val advice = ReportTexts.ruleAdviceRes(f.ruleId)?.let { stringResource(it) }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Eyebrow(f.level.uppercase() + (f.detail?.let { " · $it" } ?: ""),
                color = if (f.level == "low") sea.info else sea.warn)
            Text(title, style = MaterialTheme.typography.titleMedium)
            f.packageName?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text(
                if (f.count > 1) stringResource(R.string.capture_flag_times, f.count, time(f.first), time(f.time)) else time(f.time),
                style = MaterialTheme.typography.bodySmall,
            )
            if (f.recurring) Text(stringResource(R.string.capture_flag_recurring), style = MaterialTheme.typography.bodySmall, color = sea.info)
            if (open) {
                if (crashes.isNotEmpty()) {
                    Text(stringResource(R.string.capture_evidence), style = MaterialTheme.typography.titleSmall)
                    val causes = crashes.mapNotNull { CaptureFindings.crashCause(it) }.groupingBy { it }.eachCount()
                    causes.entries.sortedByDescending { it.value }.take(3).forEach { (how, n) ->
                        Text(stringResource(R.string.capture_evidence_cause, n, how), style = MaterialTheme.typography.bodySmall, fontFamily = Mono)
                    }
                    Text(crashes.joinToString(", ") { time(it.timestamp).take(10) }, style = MaterialTheme.typography.labelSmall,
                        fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (causes.size == 1 && crashes.size > 1) {
                        Text(stringResource(R.string.capture_evidence_same), style = MaterialTheme.typography.bodySmall, color = sea.info)
                    }
                }
                if (rule != null) RuleDocView(rule, null, null) else advice?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                Text("${f.ruleId} · ${f.tag}" + (f.iocList?.let { " · $it" } ?: ""), style = MaterialTheme.typography.labelSmall,
                    fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton(onClick = { open = !open }, contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp)) {
                Text(stringResource(if (open) R.string.capture_show_less else R.string.capture_what_to_do))
            }
        }
    }
}

/** The hits counted by rule, by app or process and by indicator list, as an analyst reads them. */
@Composable
private fun OverviewCard(s: CaptureFindings.Summary) {
    var open by rememberSaveable { mutableStateOf(false) }
    @Composable fun title(id: Int) = Text(stringResource(id), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 6.dp))
    @Composable fun row(head: String, body: String) = Column {
        Text(head, style = MaterialTheme.typography.bodySmall, fontFamily = Mono)
        Text(body, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Eyebrow(stringResource(R.string.capture_overview), modifier = Modifier.padding(top = 12.dp))
        GlassPane {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.capture_overview_help), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (open) {
                    title(R.string.capture_by_rule)
                    for (r in s.byRule) {
                        val name = ReportTexts.ruleTitleRes(r.ruleId)?.let { stringResource(it) } ?: r.ruleId
                        row("${r.level.uppercase()} · $name", stringResource(R.string.capture_by_rule_row, r.hits, r.subjects, time(r.first), time(r.last)))
                    }
                    title(R.string.capture_by_subject)
                    for (w in s.bySubject) row("${w.level.uppercase()} · ${w.subject}", stringResource(R.string.capture_by_subject_row, w.hits, w.rules.joinToString(", ")))
                    title(R.string.capture_by_indicator)
                    if (s.byIndicator.isEmpty()) Text(stringResource(R.string.capture_no_indicator_hits), style = MaterialTheme.typography.bodySmall)
                    for (i in s.byIndicator) row(i.list, stringResource(R.string.capture_by_indicator_row, i.hits, i.names.joinToString(", ")))
                }
                TextButton(onClick = { open = !open }) {
                    Text(stringResource(if (open) R.string.capture_show_less else R.string.capture_details))
                }
            }
        }
    }
}

/** A titled list in a glass pane, with the first rows and "Show more". */
@Composable
internal fun <T> Section(title: String, help: String?, empty: String, rows: List<T>, row: @Composable (T) -> Unit) {
    var all by rememberSaveable(title) { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Eyebrow(title, modifier = Modifier.padding(top = 12.dp))
        GlassPane {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                help?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (rows.isEmpty()) Text(empty, style = MaterialTheme.typography.bodyMedium)
                val shown = if (all) rows else rows.take(FIRST_ROWS)
                shown.forEachIndexed { i, it ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
                    row(it)
                }
                if (rows.size > FIRST_ROWS) {
                    TextButton(onClick = { all = !all }) {
                        Text(if (all) stringResource(R.string.capture_show_less) else stringResource(R.string.capture_show_more, rows.size - FIRST_ROWS))
                    }
                }
            }
        }
    }
}

@Composable
private fun PowerRow(a: CaptureFindings.AppPowers) {
    val sea = LocalSea.current
    val powers = listOfNotNull(
        stringResource(R.string.capture_power_admin).takeIf { a.deviceAdmin },
        stringResource(R.string.capture_power_a11y).takeIf { a.accessibility },
        stringResource(R.string.capture_power_notif).takeIf { a.notifications },
                stringResource(R.string.capture_power_sms).takeIf { a.smsReceiver },
                stringResource(R.string.capture_power_calls).takeIf { a.callReceiver },
                stringResource(R.string.capture_power_install).takeIf { a.installApps },
                stringResource(R.string.capture_power_overlay).takeIf { a.overlay },
                stringResource(R.string.capture_power_vpn).takeIf { a.vpn },
                stringResource(R.string.capture_power_nfc).takeIf { a.nfcCard },
                stringResource(R.string.capture_power_default_sms).takeIf { a.defaultSms },
    ).joinToString(", ")
    Column {
        Text(a.packageName, style = MaterialTheme.typography.bodyMedium, fontFamily = Mono,
            color = if (a.flagged) sea.warn else MaterialTheme.colorScheme.onSurface)
        Text(powers, style = MaterialTheme.typography.bodySmall)
        Text(origin(a.fromStore, a.installer), style = MaterialTheme.typography.bodySmall,
            color = if (a.fromStore) MaterialTheme.colorScheme.onSurfaceVariant else sea.warn)
    }
}

@Composable
private fun OpRow(pkg: String, uses: List<CaptureFindings.OpUse>) {
    val sea = LocalSea.current
    Column {
        Text(pkg, style = MaterialTheme.typography.bodyMedium, fontFamily = Mono)
        Text(origin(uses.first().fromStore, uses.first().installer), style = MaterialTheme.typography.bodySmall,
            color = if (uses.first().fromStore) MaterialTheme.colorScheme.onSurfaceVariant else sea.warn)
        Spacer(Modifier.height(2.dp))
        for (u in uses) {
            Text(
                stringResource(CaptureReport.opRes(u.op)) + " · " + stringResource(R.string.capture_last_use, time(u.lastUse)) +
                    (if (u.background) " · " + stringResource(R.string.capture_background) else ""),
                style = MaterialTheme.typography.bodySmall,
                color = if (u.background) sea.warn else MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}

@Composable
internal fun CrashRow(g: CaptureFindings.CrashGroup) {
    val c = g.last
    Column {
        val kind = when (c.systemProcess) {
            true -> " · " + stringResource(R.string.capture_crash_system)
            false -> " · " + stringResource(R.string.capture_crash_app)
            null -> ""
        }
        val surface = if (CaptureFindings.attackSurface(c)) " · " + stringResource(R.string.crash_attack_surface) else ""
        Text("${g.what}$kind$surface", style = MaterialTheme.typography.bodyMedium, fontFamily = Mono)
        crashSourceRes(c.crashTag)?.let {
            Text(stringResource(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        g.last.crashMissingCves?.takeIf { g.last.crashMissingFix == true }?.let {
            Text(stringResource(R.string.crash_missing_fix, it.joinToString(", ")), style = MaterialTheme.typography.bodySmall,
                color = LocalSea.current.warn)
        }
        CaptureReport.crashKindRes(g.kind)?.let {
            val serious = g.kind == CaptureFindings.CrashKind.MTE || g.kind == CaptureFindings.CrashKind.MEMORY_ERROR
            Text(stringResource(it), style = MaterialTheme.typography.bodySmall,
                color = if (serious) LocalSea.current.warn else MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(
            if (g.count == 1) time(c.timestamp)
            else stringResource(R.string.capture_crash_count, g.count, time(g.first.timestamp), time(c.timestamp)),
            style = MaterialTheme.typography.bodySmall,
        )
        CaptureFindings.crashHow(c)?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun SettingsSection(s: CaptureFindings.Summary) {
    val p = s.posture
    val unknown = stringResource(R.string.capture_unknown)
    @Composable fun onOff(b: Boolean?) = when (b) {
        true -> stringResource(R.string.capture_on)
        false -> stringResource(R.string.capture_off)
        null -> unknown
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Eyebrow(stringResource(R.string.capture_settings), modifier = Modifier.padding(top = 12.dp))
        GlassPane {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    if (p?.securityPatchOutdated == true) stringResource(R.string.capture_patch_old, p.securityPatch ?: unknown)
                    else stringResource(R.string.capture_patch, p?.securityPatch ?: unknown),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (p?.securityPatchOutdated == true) MaterialTheme.colorScheme.error else Color.Unspecified,
                )
                p?.exploitedFixesMissingCount?.takeIf { it > 0 }?.let { n ->
                    Text(stringResource(R.string.capture_exploited_missing, n, p.exploitedFixesMissingCves.orEmpty().joinToString(", ")),
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                }
                p?.buildDate?.let { Text(stringResource(R.string.capture_update, it.take(10)), style = MaterialTheme.typography.bodyMedium) }
                p?.buildType?.takeIf { it != "user" }?.let {
                    Text(stringResource(R.string.capture_build_type, it), style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error)
                }
                Text(p?.lastBackup?.let { stringResource(R.string.capture_backup, time(it)) } ?: stringResource(R.string.capture_backup_none),
                    style = MaterialTheme.typography.bodyMedium)
                Text(stringResource(R.string.capture_boot, p?.verifiedBootState ?: unknown), style = MaterialTheme.typography.bodyMedium)
                Text(stringResource(R.string.capture_adb, onOff(p?.adbEnabled)), style = MaterialTheme.typography.bodyMedium)
                Text(stringResource(R.string.capture_devopts, onOff(p?.developerOptions)), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun CheckedCard(c: CaptureFindings.Checked) {
    val res = LocalResources.current
    var open by rememberSaveable { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Eyebrow(stringResource(R.string.capture_checked_title), modifier = Modifier.padding(top = 12.dp))
        GlassPane {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.capture_checked_help), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (!open) {
                    Text(stringResource(io.github.x0x0segfault.farero.report.CaptureReport.rulesAppliedRes(c), c.rules, c.applied),
                        style = MaterialTheme.typography.bodySmall)
                    Text(stringResource(io.github.x0x0segfault.farero.report.CaptureReport.notInRes(c)), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    CaptureReport.checkedLines(c) { id, a -> res.getString(id, *a) }.forEach {
                        Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = if (it.startsWith("  ")) Mono else null)
                    }
                }
                TextButton(onClick = { open = !open }) {
                    Text(stringResource(if (open) R.string.capture_show_less else R.string.capture_details))
                }
            }
        }
    }
}

@Composable
@OptIn(ExperimentalLayoutApi::class)
private fun ExportCard(vm: FareroViewModel) {
    val context = LocalContext.current
    val state by vm.state.collectAsState()
    val share by vm.captureShare.collectAsState()
    val shareTitle = stringResource(R.string.report_share_title)
    LaunchedEffect(share) {
        val (uri, mime) = share ?: return@LaunchedEffect
        vm.captureShare.value = null
        val send = Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        LockGate.skipNextLock() // the share menu stops this activity; do not re-lock
        context.startActivity(Intent.createChooser(send, shareTitle))
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        uri?.let { vm.saveCapture(it, raw = false) }
    }
    val saveRaw = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/x-ndjson")) { uri ->
        uri?.let { vm.saveCapture(it, raw = true) }
    }
    GlassPane(Modifier.padding(top = 12.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.capture_export_which), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.capture_share_hint), style = MaterialTheme.typography.bodySmall)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = !state.busy, onClick = { vm.shareCapture(raw = false) }) { Text(stringResource(R.string.capture_share_report)) }
                OutlinedButton(enabled = !state.busy, onClick = {
                    LockGate.skipNextLock()
                    save.launch(vm.captureFileName(raw = false))
                }) { Text(stringResource(R.string.report_save)) }
            }
            HorizontalDivider()
            Text(stringResource(R.string.capture_export_hint), style = MaterialTheme.typography.bodySmall)
            OutlinedButton(enabled = !state.busy, onClick = {
                LockGate.skipNextLock()
                saveRaw.launch(vm.captureFileName(raw = true))
            }) { Text(stringResource(R.string.capture_export_events)) }
        }
    }
}

@Composable
private fun origin(fromStore: Boolean, installer: String?): String = when {
    fromStore -> stringResource(R.string.capture_from_store, installer.orEmpty())
    installer == null -> stringResource(R.string.capture_not_from_store) + ", " + stringResource(R.string.capture_installer_unknown)
    else -> stringResource(R.string.capture_not_from_store) + " ($installer)"
}

internal fun time(t: String) = t.removeSuffix("Z").replace('T', ' ').take(16)

/** A plain name for where a crash record comes from (DropBox tag or crash file). */
internal fun crashSourceRes(tag: String?): Int? = when (tag) {
    "SYSTEM_TOMBSTONE" -> R.string.crash_src_tombstone
    "data_app_native_crash" -> R.string.crash_src_app_native
    "system_app_native_crash" -> R.string.crash_src_system_app_native
    "system_server_native_crash" -> R.string.crash_src_server_native
    "data_app_crash" -> R.string.crash_src_app
    "system_app_crash" -> R.string.crash_src_system_app
    "system_server_crash" -> R.string.crash_src_server
    "system_server_watchdog" -> R.string.crash_src_watchdog
    "SYSTEM_LAST_KMSG", "last_kmsg" -> R.string.crash_src_kernel
    "tombstone" -> R.string.crash_src_file
    else -> null
}
