// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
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
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

/** A short line for an event in a list: what it is about. */
internal fun eventSubject(e: FareroEvent): String = when {
    e.ruleId != null -> e.ruleId + ((e.packageName ?: e.processName)?.let { " · $it" } ?: "")
    e.dnsQuery != null -> e.dnsQuery + (e.packageName?.let { " · $it" } ?: "")
    e.linkDomain != null -> e.linkDomain!!
    e.dstIp != null -> "${e.dstIp}:${e.dstPort ?: "?"}" + (e.packageName?.let { " · $it" } ?: "")
    e.packageName != null -> e.packageName!! + (e.appOp?.let { " · $it" } ?: "")
    e.processName != null -> e.processName!!
    else -> e.category
}

/** The Data tab: every stored event, newest first, with a search and a filter by source. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun DataTab(vm: FareroViewModel, state: FareroUiState) {
    val data by vm.data.collectAsState()
    LaunchedEffect(Unit) { vm.searchData() }
    var query by rememberSaveable(data.query) { mutableStateOf(data.query) }
    var help by rememberSaveable { mutableStateOf(false) }
    TabList {
        item { ScreenHeader(stringResource(R.string.tab_data), beaconOf(state), stringResource(R.string.data_subtitle, state.total)) }
        item {
            OutlinedTextField(
                query, { query = it; vm.searchData(query = it) }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text(stringResource(R.string.data_search)) },
                placeholder = { Text("dns_query:example tag=DNS_QUERY -package_name:example", fontFamily = Mono, style = MaterialTheme.typography.labelSmall) },
            )
            TextButton(onClick = { help = !help }) { Text(stringResource(if (help) R.string.capture_show_less else R.string.data_search_how)) }
            if (help) Text(stringResource(R.string.data_search_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(data.source == null, { vm.searchData(source = null) }, { Text(stringResource(R.string.data_all)) })
                // Sources with the same name (the app scan writes three) are one chip.
                val named = data.sources.map { (src, n) -> Triple(sourceName(src), src, n) }.groupBy { it.first }
                named.forEach { (name, group) ->
                    val key = group.joinToString(",") { it.second }
                    FilterChip(data.source == key, { vm.searchData(source = if (data.source == key) null else key) },
                        { Text("$name · ${group.sumOf { it.third }}") })
                }
            }
        }
        if (data.loading && data.rows.isEmpty()) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
        item {
            GlassPane(padding = 0.dp) {
                Column {
                    if (data.rows.isEmpty() && !data.loading) {
                        Text(stringResource(R.string.data_none), Modifier.padding(16.dp), style = MaterialTheme.typography.bodyMedium)
                    }
                    data.rows.forEachIndexed { i, row ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
                        val e = row.toEventOrNull()
                        Column(Modifier.fillMaxWidth().clickable { vm.openEvent(row) }.padding(horizontal = 16.dp, vertical = 9.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(row.tag, style = MaterialTheme.typography.labelSmall, fontFamily = Mono,
                                    color = if (e?.dnsBlocked == true || e?.ruleId != null) LocalSea.current.warn else MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.weight(1f))
                                Text(shortTime(row.timestamp), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            e?.let {
                                Text((if (it.dnsBlocked == true) "⛔ " else "") + eventSubject(it), style = MaterialTheme.typography.bodySmall,
                                    fontFamily = Mono, maxLines = 2)
                            }
                        }
                    }
                    if (data.more) {
                        TextButton(onClick = { vm.searchData(more = true) }, modifier = Modifier.padding(8.dp)) {
                            Text(stringResource(R.string.data_more))
                        }
                    }
                }
            }
        }
        item { ReportCard(vm, state) }
    }
}

@Composable
internal fun sourceName(src: String): String = when (src) {
    "dns_vpn" -> stringResource(R.string.src_dns_vpn)
    "network_log" -> stringResource(R.string.src_network_log)
    "security_log" -> stringResource(R.string.src_security_log)
    "app_inventory", "posture", "net_stats" -> stringResource(R.string.src_app_scan)
    "dropbox" -> stringResource(R.string.src_crashes)
    "farero_alert" -> stringResource(R.string.src_farero)
    "" -> "?"
    else -> src
}

/** One event: its fields, a block note, and the local rule hits on it with how to investigate. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun EventSheet(vm: FareroViewModel) {
    val d by vm.detail.collectAsState()
    val detail = d ?: return
    val rules by vm.rules.collectAsState()
    LaunchedEffect(Unit) { if (rules.isEmpty()) vm.loadRules() }
    val e = detail.event
    ModalBottomSheet(onDismissRequest = vm::closeEvent, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Eyebrow("${e.tag} · ${sourceName(e.source)}")
            Text(eventSubject(e), style = MaterialTheme.typography.titleMedium, fontFamily = Mono)
            Text(stringResource(R.string.data_time, shortTime(e.timestamp), e.timestamp), style = MaterialTheme.typography.bodySmall)
            if (e.dnsBlocked == true) {
                GlassPane {
                    Text(stringResource(R.string.data_blocked, e.iocName ?: "?", e.iocList ?: "?"), style = MaterialTheme.typography.bodySmall,
                        color = LocalSea.current.warn)
                }
            }
            detail.alerts.forEach { a ->
                val rule = rules.firstOrNull { it.id == a.ruleId }
                GlassPane {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Eyebrow(a.level + (a.detail?.let { " · $it" } ?: ""), color = levelColor(a.level))
                        Text(ruleTitle(a.ruleId, rule?.doc?.title), style = MaterialTheme.typography.titleMedium)
                        if (rule != null) RuleDocView(rule, e, vm::pivot)
                    }
                }
            }
            Text(stringResource(R.string.data_fields), style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 8.dp))
            Text(stringResource(R.string.data_fields_help), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val obj = runCatching { io.github.x0x0segfault.farero.store.EventStore.json.parseToJsonElement(detail.row.json).jsonObject }.getOrNull()
            obj?.filterValues { it != JsonNull }?.forEach { (k, v) ->
                val text = when (v) {
                    is JsonPrimitive -> v.content
                    is JsonArray -> v.joinToString(", ") { (it as? JsonPrimitive)?.content ?: it.toString() }
                    else -> v.toString()
                }
                Row(Modifier.fillMaxWidth().clickable { vm.pivot(k, if (v is JsonArray) (v.firstOrNull() as? JsonPrimitive)?.content ?: text else text) }
                    .padding(vertical = 3.dp)) {
                    Text(k, style = MaterialTheme.typography.labelSmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.width(140.dp))
                    Text(text.take(400), style = MaterialTheme.typography.labelSmall, fontFamily = Mono, modifier = Modifier.weight(1f))
                }
            }
            TextButton(onClick = vm::closeEvent, modifier = Modifier.align(Alignment.End)) { Text(stringResource(R.string.close)) }
        }
    }
}
