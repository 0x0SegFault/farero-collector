// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.hunt.CaptureFindings
import io.github.x0x0segfault.farero.match.RuleDef
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.report.CaptureReport
import io.github.x0x0segfault.farero.report.ReportTexts

private val LEVEL_ORDER = listOf("critical", "high", "medium", "low", "informational")

/** The title of a rule: the app's own text when it has one, else the Sigma title. */
@Composable
internal fun ruleTitle(id: String, doc: String? = null): String =
    ReportTexts.ruleTitleRes(id)?.let { stringResource(it) } ?: doc?.takeIf { it.isNotBlank() } ?: id

/**
 * The Rules tab: every rule the phone runs, with what it means and how to investigate a hit,
 * and the indicator sources with a lookup.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RulesTab(vm: FareroViewModel, state: FareroUiState) {
    LaunchedEffect(Unit) { vm.loadRules() }
    val rules by vm.rules.collectAsState()
    val sources by vm.iocSources.collectAsState()
    val lookup by vm.iocLookup.collectAsState()
    var query by rememberSaveable { mutableStateOf("") }
    var type by rememberSaveable { mutableStateOf<String?>(null) }
    var open by rememberSaveable { mutableStateOf<String?>(null) }
    var ioc by rememberSaveable { mutableStateOf("") }
    val shown = rules.filter { r ->
        (type == null || CaptureFindings.ruleType(r.tag).name == type) &&
            (query.isBlank() || listOfNotNull(r.id, r.doc?.title, r.doc?.summary, r.tag).any { it.contains(query.trim(), ignoreCase = true) })
    }.sortedWith(compareBy<RuleDef>({ LEVEL_ORDER.indexOf(it.level).let { i -> if (i < 0) 9 else i } }, { it.id }))
    TabList {
        item { ScreenHeader(stringResource(R.string.tab_rules), beaconOf(state), stringResource(R.string.rules_subtitle, rules.size)) }
        item {
            OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text(stringResource(R.string.rules_search)) })
        }
        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(type == null, { type = null }, { Text(stringResource(R.string.data_all)) })
                CaptureFindings.RuleType.entries.filter { t -> rules.any { CaptureFindings.ruleType(it.tag) == t } }.forEach { t ->
                    FilterChip(type == t.name, { type = if (type == t.name) null else t.name }, { Text(stringResource(CaptureReport.ruleTypeRes(t))) })
                }
            }
        }
        item {
            GlassPane(padding = 0.dp) {
                Column {
                    if (shown.isEmpty()) Text(stringResource(R.string.rules_none), Modifier.padding(16.dp), style = MaterialTheme.typography.bodyMedium)
                    shown.forEachIndexed { i, r ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
                        Column(Modifier.fillMaxWidth().clickable { open = r.id }.padding(horizontal = 16.dp, vertical = 10.dp)) {
                            Eyebrow(r.level + " · " + stringResource(CaptureReport.ruleTypeRes(CaptureFindings.ruleType(r.tag))) +
                                (r.correlation?.let { " · " + stringResource(R.string.rules_window) } ?: ""),
                                color = levelColor(r.level))
                            Text(ruleTitle(r.id, r.doc?.title), style = MaterialTheme.typography.bodyMedium)
                            Text(r.id, style = MaterialTheme.typography.labelSmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
        item { Eyebrow(stringResource(R.string.iocs_title), modifier = Modifier.padding(top = 12.dp)) }
        item {
            GlassPane {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.iocs_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    OutlinedTextField(ioc, { ioc = it; vm.lookupIoc(it) }, Modifier.fillMaxWidth(), singleLine = true,
                        label = { Text(stringResource(R.string.iocs_lookup)) })
                    lookup?.let { (v, hits) ->
                        if (hits.isEmpty()) Text(stringResource(R.string.iocs_no_match, v), style = MaterialTheme.typography.bodySmall)
                        hits.forEach { h ->
                            Text(stringResource(R.string.iocs_match, h.name, h.source, iocType(h.type)), style = MaterialTheme.typography.bodySmall,
                                color = LocalSea.current.warn)
                        }
                    }
                }
            }
        }
        sources.forEach { s ->
            item {
                GlassPane {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Eyebrow(stringResource(if (s.builtIn) R.string.iocs_built_in else R.string.iocs_feed))
                        Text(s.name, style = MaterialTheme.typography.titleMedium)
                        listOfNotNull(s.url, s.license).takeIf { it.isNotEmpty() }?.let {
                            Text(it.joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        s.updated?.let { Text(stringResource(R.string.iocs_updated, shortTime(java.time.Instant.ofEpochSecond(it).toString())), style = MaterialTheme.typography.bodySmall) }
                        s.byType.forEach { (t, n) -> Text("${iocType(t)}: $n", style = MaterialTheme.typography.bodySmall, fontFamily = Mono) }
                    }
                }
            }
        }
        item {
            Text(stringResource(R.string.iocs_context), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    open?.let { id -> rules.firstOrNull { it.id == id }?.let { RuleSheet(it, null, onPivot = null) { open = null } } }
}

@Composable
private fun iocType(t: String): String = CaptureReport.iocRes(t)?.let { stringResource(it) } ?: t

@Composable
internal fun levelColor(level: String) = if (level == "low" || level == "informational" || level == "info") LocalSea.current.info else LocalSea.current.warn

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun RuleSheet(rule: RuleDef, event: FareroEvent?, onPivot: ((String, String) -> Unit)?, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Eyebrow(rule.level, color = levelColor(rule.level))
            Text(ruleTitle(rule.id, rule.doc?.title), style = MaterialTheme.typography.titleLarge)
            RuleDocView(rule, event, onPivot)
            TextButton(onClick = onDismiss, modifier = Modifier.align(Alignment.End)) { Text(stringResource(R.string.close)) }
        }
    }
}

/**
 * What a rule means and how to investigate a hit: summary, why, the owner's check, the false
 * positives, the analyst's steps, the fields to search (with the event's values when there is
 * one), where the rule runs, and its references.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RuleDocView(rule: RuleDef, event: FareroEvent?, onPivot: ((String, String) -> Unit)?) {
    val d = rule.doc
    @Composable fun part(title: Int, body: String?) {
        if (body.isNullOrBlank()) return
        Text(stringResource(title), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 4.dp))
        Text(body, style = MaterialTheme.typography.bodySmall)
    }
    @Composable fun list(title: Int, items: List<String>, numbered: Boolean = false) {
        if (items.isEmpty()) return
        Text(stringResource(title), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 4.dp))
        items.forEachIndexed { i, s -> Text((if (numbered) "${i + 1}. " else "• ") + s, style = MaterialTheme.typography.bodySmall) }
    }
    part(R.string.rule_doc_what, d?.summary?.ifBlank { null } ?: d?.what)
    part(R.string.rule_doc_why, d?.why)
    part(R.string.rule_doc_check, d?.check ?: ReportTexts.ruleAdviceRes(rule.id)?.let { stringResource(it) })
    list(R.string.rule_doc_fp, d?.falsepositives.orEmpty())
    list(R.string.rule_doc_investigate, d?.investigation.orEmpty(), numbered = true)
    val fields = (d?.fields.orEmpty() + rule.equals.keys + rule.ioc.keys + rule.isTrue + listOf("package_name", "process_name", "dns_query"))
        .distinct().filter { f -> event == null && f in d?.fields.orEmpty() || event?.field(f) != null }
    if (fields.isNotEmpty()) {
        Text(stringResource(if (event != null) R.string.rule_doc_pivot else R.string.rule_doc_fields), style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.padding(top = 4.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            fields.forEach { f ->
                val v = event?.field(f)
                if (v != null && onPivot != null) {
                    TextButton(onClick = { onPivot(f, v) }) { Text("$f=$v".take(60), fontFamily = Mono, style = MaterialTheme.typography.labelSmall) }
                } else {
                    Text(f, fontFamily = Mono, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(vertical = 4.dp))
                }
            }
        }
    }
    Text(stringResource(R.string.rule_doc_runs), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 4.dp))
    Text(
        listOfNotNull(
            stringResource(R.string.rule_runs_live).takeIf { rule.tag != io.github.x0x0segfault.farero.hunt.SmsBackup.TAG },
            stringResource(R.string.rule_runs_sms).takeIf { rule.tag == io.github.x0x0segfault.farero.hunt.SmsBackup.TAG },
            stringResource(R.string.rule_runs_capture).takeIf { CaptureFindings.appliesToCapture(rule) },
            stringResource(R.string.rule_runs_intrusion).takeIf { CaptureFindings.appliesToIntrusionLog(rule) },
        ).joinToString(" · ") + (rule.tag?.let { " · tag=$it" } ?: ""),
        style = MaterialTheme.typography.bodySmall,
    )
    rule.correlation?.let { c ->
        Text(
            if (c.isSequence) stringResource(R.string.rule_doc_sequence, c.steps.size, c.timespanSeconds / 60)
            else stringResource(R.string.rule_doc_count, c.gte, c.timespanSeconds / 60, c.groupBy),
            style = MaterialTheme.typography.bodySmall,
        )
    }
    val refs = d?.attack.orEmpty().map { it.removePrefix("attack.").uppercase() } + d?.references.orEmpty()
    list(R.string.rule_doc_refs, refs)
    Text(listOfNotNull(rule.id, d?.sigmaId, d?.file).joinToString(" · "), style = MaterialTheme.typography.labelSmall, fontFamily = Mono,
        color = MaterialTheme.colorScheme.onSurfaceVariant)
}
