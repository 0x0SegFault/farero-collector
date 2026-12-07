// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.IconButton
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.em
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import android.util.Base64
import androidx.compose.foundation.layout.size
import androidx.compose.ui.Alignment
import androidx.compose.ui.res.pluralStringResource
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.platform.LocalContext
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Search
import io.github.x0x0segfault.farero.hunt.Hunt
import io.github.x0x0segfault.farero.intel.FeedConfig
import io.github.x0x0segfault.farero.intel.FeedKind
import io.github.x0x0segfault.farero.intel.IocType
import androidx.compose.material3.AlertDialog
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.saveable.rememberSaveable
import io.github.x0x0segfault.farero.LockGate
import java.time.LocalDate
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.DateRangePicker
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDateRangePickerState
import io.github.x0x0segfault.farero.report.ReportPeriod
import io.github.x0x0segfault.farero.store.AlertMode
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.hunt.CaptureFindings
import io.github.x0x0segfault.farero.report.ReportTexts
import io.github.x0x0segfault.farero.net.ProxyConfig
import io.github.x0x0segfault.farero.net.ProxyType
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.net.SinkType
import io.github.x0x0segfault.farero.wire.SinkFormat
import androidx.compose.ui.res.stringResource

@Composable
fun AppRoot(vm: FareroViewModel) {
    val state by vm.state.collectAsState()
    when {
        !state.introDone -> IntroScreen(onDone = vm::finishIntro)
        !state.consentGiven -> ConsentScreen(onAccept = vm::giveConsent)
        else -> MainScreen(vm, state)
    }
}

@Composable
private fun ConsentScreen(onAccept: () -> Unit) {
    val activity = LocalContext.current as? android.app.Activity
    SeaBox {
        Column(
            Modifier
                .fillMaxSize()
                .safeDrawingPadding()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            BrandHeader()
            Spacer(Modifier.height(24.dp))
            Text(stringResource(R.string.consent_title), style = MaterialTheme.typography.headlineMedium)
            GlassPane {
                Text(stringResource(R.string.consent_body), style = MaterialTheme.typography.bodyMedium)
            }
            Button(onClick = onAccept, Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                Text(stringResource(R.string.consent_accept))
            }
            // Declining collects nothing: the app simply closes.
            OutlinedButton(onClick = { activity?.finish() }, Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                Text(stringResource(R.string.consent_decline))
            }
        }
    }
}

/** The badge, the name and the FARERO acronym. */
@Composable
fun BrandHeader(beacon: Beacon = Beacon.WATCHING) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        KeeperBadge(Modifier.size(56.dp), beacon)
        Column {
            Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge)
            Text(stringResource(R.string.app_tagline), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Small mono label above a section, like a chart label. */
@Composable
fun Eyebrow(text: String, modifier: Modifier = Modifier, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Text(text.uppercase(), style = MaterialTheme.typography.labelSmall, color = color, modifier = modifier)
}

/** Top of each tab: the small badge with the name, then the screen title in large serif. */
@Composable
private fun ScreenHeader(title: String, beacon: Beacon, subtitle: String? = null, action: @Composable (() -> Unit)? = null) {
    Column(Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            KeeperBadge(Modifier.size(34.dp), beacon, description = stringResource(beaconLabel(beacon)))
            Spacer(Modifier.width(10.dp))
            Text("FARERO", style = MaterialTheme.typography.labelMedium, letterSpacing = 0.3.em, modifier = Modifier.weight(1f))
            action?.invoke()
        }
        Spacer(Modifier.height(36.dp))
        Text(title, style = MaterialTheme.typography.displaySmall)
        subtitle?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

private fun beaconLabel(b: Beacon) = when (b) {
    Beacon.WATCHING -> R.string.beacon_watching
    Beacon.OFF -> R.string.beacon_off
    Beacon.FLAG -> R.string.beacon_flag
}

/** The light shows the state: off without device owner, red with a recent medium or high flag. */
private fun beaconOf(state: FareroUiState): Beacon {
    if (!state.logAccess) return Beacon.OFF
    val weekAgo = System.currentTimeMillis() - 7 * DAY_SECONDS * 1000
    val flagged = state.alerts.any { it.createdAt >= weekAgo && it.level in setOf("medium", "high", "critical") }
    return if (flagged) Beacon.FLAG else Beacon.WATCHING
}

private enum class Tab { HOME, HUNT, SETTINGS }

/** A tab: a scrolling list over the sea, clear of the status bar and the floating navigation. */
@Composable
private fun TabList(
    state: androidx.compose.foundation.lazy.LazyListState = androidx.compose.foundation.lazy.rememberLazyListState(),
    content: androidx.compose.foundation.lazy.LazyListScope.() -> Unit,
) {
    val top = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
    val bottom = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    LazyColumn(
        Modifier.fillMaxSize().imePadding(),
        state = state,
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = top + 20.dp, bottom = bottom + 112.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        content = content,
    )
}

@Composable
private fun MainScreen(vm: FareroViewModel, state: FareroUiState) {
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    // A bug report shared to Farero opens the Hunt tab, where its result shows.
    val openHunt by vm.openHunt.collectAsState()
    LaunchedEffect(openHunt) {
        if (openHunt) { tab = Tab.HUNT; vm.openHunt.value = false }
    }
    val whatsNew by vm.whatsNew.collectAsState()
    if (whatsNew) WhatsNewDialog(vm, state.appVersion)
    val snackbar = remember { SnackbarHostState() }
    // Results of user actions (server saved, backup done, wrong password, ...) as a snackbar.
    LaunchedEffect(state.message) {
        val text = state.message ?: return@LaunchedEffect
        vm.clearMessage()
        snackbar.showSnackbar(text)
    }
    SeaBox {
        Crossfade(tab, label = "tab") { t ->
            when (t) {
                Tab.HOME -> HomeTab(vm, state)
                Tab.HUNT -> HuntTab(vm, state)
                Tab.SETTINGS -> SettingsTab(vm, state)
            }
        }
        // A soft fade under the floating navigation, so the list does not run into it.
        val sea = LocalSea.current
        Box(
            Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .height(WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding() + 110.dp)
                .background(Brush.verticalGradient(listOf(Color.Transparent, sea.skyBottom.copy(alpha = 0.92f), sea.skyBottom))),
        )
        Column(
            Modifier.align(Alignment.BottomCenter).navigationBarsPadding().padding(horizontal = 20.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            SnackbarHost(snackbar)
            GlassPane(shape = RoundedCornerShape(30.dp), padding = 5.dp) {
                Row(Modifier.fillMaxWidth().selectableGroup()) {
                    NavItem(Icons.Outlined.Home, R.string.tab_home, tab == Tab.HOME) { tab = Tab.HOME }
                    NavItem(Icons.Outlined.Search, R.string.tab_hunt, tab == Tab.HUNT) { tab = Tab.HUNT }
                    NavItem(Icons.Outlined.Settings, R.string.tab_settings, tab == Tab.SETTINGS) { tab = Tab.SETTINGS }
                }
            }
        }
    }
}

@Composable
private fun RowScope.NavItem(icon: ImageVector, label: Int, selected: Boolean, onClick: () -> Unit) {
    val color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
    val bg by animateColorAsState(
        if (selected) LocalSea.current.beam.copy(alpha = 0.32f) else Color.Transparent, label = "nav",
    )
    Column(
        Modifier
            .weight(1f)
            .clip(RoundedCornerShape(25.dp))
            .background(bg)
            .selectable(selected = selected, onClick = onClick, role = Role.Tab)
            .heightIn(min = 56.dp)
            .padding(vertical = 7.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(icon, null, Modifier.size(22.dp), tint = color)
        Spacer(Modifier.height(2.dp))
        Text(stringResource(label).uppercase(), style = MaterialTheme.typography.labelSmall, color = color)
    }
}

@Composable
private fun SettingsTab(vm: FareroViewModel, state: FareroUiState) {
    TabList {
        item { ScreenHeader(stringResource(R.string.tab_settings), beaconOf(state)) }
        item { SinkCard(vm, state) }
        item { SourcesCard(vm, state) }
        item { DnsMonitorCard(vm, state) }
        item { ActivityCard(state) }
        item { SelfCheckCard(state) }
        item { FeedsCard(vm, state) }
        item { VpnCard(vm, state) }
        item { AlertsCard(vm, state) }
        item { LockCard(vm, state) }
        item { BackupCard(vm, state) }
        item { AboutCard(vm, state) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HomeTab(vm: FareroViewModel, state: FareroUiState) {
    val beacon = beaconOf(state)
    val total = state.total.toInt()
    val pending = state.pending.toInt()
    val events = pluralStringResource(R.plurals.status_events, total, total)
    // Without a server nothing is sent, so a "waiting to send" count only confuses.
    val store = if (state.sinkConfigured) events + " · " + pluralStringResource(R.plurals.status_waiting, pending, pending) else events
    val where = stringResource(if (state.sinkConfigured) R.string.status_forwarding_on else R.string.status_forwarding_off)
    TabList {
        item {
            ScreenHeader(
                title = stringResource(
                    when (beacon) {
                        Beacon.WATCHING -> R.string.home_title_watching
                        Beacon.OFF -> R.string.home_title_off
                        Beacon.FLAG -> R.string.home_title_flag
                    },
                ),
                beacon = beacon,
                subtitle = "$store. $where",
            )
        }
        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SourcePill(stringResource(R.string.pill_security_log), state.logAccess)
                SourcePill(stringResource(R.string.pill_network_log), state.networkLogOn)
                SourcePill(stringResource(R.string.pill_app_scan), state.appScan && state.logAccess)
                if (state.sinkConfigured) SourcePill(stringResource(R.string.pill_siem), state.forwardBlocked == null)
            }
        }
        if (!state.logAccess) item { EnrollmentCard() }
        state.forwardBlocked?.let { why ->
            item {
                GlassPane {
                    Eyebrow(stringResource(R.string.status_title), color = LocalSea.current.warn)
                    Text(stringResource(R.string.status_forwarding_blocked, why), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        item { Eyebrow(stringResource(R.string.alerts_title), modifier = Modifier.padding(top = 12.dp)) }
        if (state.alerts.isEmpty()) {
            item { GlassPane { Text(stringResource(R.string.alerts_empty), style = MaterialTheme.typography.bodyMedium) } }
        } else {
            items(state.alerts, key = { "alert:" + it.rowId }) { a -> FlagPane(a) }
        }
        item { Spacer(Modifier.height(4.dp)) }
        item { ReportCard(vm, state) }
        item { Eyebrow(stringResource(R.string.events_title), modifier = Modifier.padding(top = 12.dp)) }
        item {
            GlassPane(padding = 0.dp) {
                if (state.events.isEmpty()) {
                    Text(stringResource(R.string.events_empty), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp))
                }
                state.events.forEachIndexed { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
                    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(e.tag, style = MaterialTheme.typography.bodySmall, fontFamily = Mono, modifier = Modifier.weight(1f))
                        Text(shortTime(e.timestamp), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        item {
            Text(stringResource(R.string.status_latency), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
        }
    }
}

@Composable
private fun SourcePill(label: String, on: Boolean) {
    val sea = LocalSea.current
    GlassPane(shape = RoundedCornerShape(50), padding = 0.dp, fill = false) {
        Row(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(7.dp).clip(CircleShape).background(if (on) sea.beam else MaterialTheme.colorScheme.outline))
            Spacer(Modifier.width(7.dp))
            Text(label.uppercase(), style = MaterialTheme.typography.labelSmall,
                color = if (on) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun FlagPane(a: io.github.x0x0segfault.farero.store.AlertRow) {
    val sea = LocalSea.current
    val title = ReportTexts.ruleTitleRes(a.ruleId)?.let { stringResource(it) } ?: a.ruleId
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Eyebrow("${a.level} · ${shortTime(a.timestamp)}", color = if (a.level == "low" || a.level == "info") sea.info else sea.warn)
            Text(title, style = MaterialTheme.typography.titleMedium)
            if (!a.detail.isNullOrBlank()) Text(a.detail, style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** "6 Dec 06:21" in the phone's time zone, from an ISO-8601 timestamp. */
private fun shortTime(iso: String): String = runCatching {
    java.time.Instant.parse(iso).atZone(java.time.ZoneId.systemDefault())
        .format(java.time.format.DateTimeFormatter.ofPattern("d MMM HH:mm"))
}.getOrDefault(iso)

@Composable
private fun EnrollmentCard() {
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.enrollment_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.enrollment_no), style = MaterialTheme.typography.bodyMedium)
            Text(stringResource(R.string.enrollment_hint), style = MaterialTheme.typography.bodySmall, fontFamily = Mono)
        }
    }
}

@Composable
private fun LockCard(vm: FareroViewModel, state: FareroUiState) {
    GlassPane {
        Column {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(stringResource(R.string.lock_app), style = MaterialTheme.typography.bodyLarge)
                Switch(checked = state.appLock, onCheckedChange = vm::setAppLock)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(stringResource(R.string.lock_secure_screen), style = MaterialTheme.typography.bodyLarge)
                Switch(checked = state.secureScreen, onCheckedChange = vm::setSecureScreen)
            }
        }
    }
}

@Composable
private fun SinkCard(vm: FareroViewModel, state: FareroUiState) {
    var expanded by remember { mutableStateOf(false) }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.sink_title), style = MaterialTheme.typography.titleMedium)
            Text(
                if (state.sinkConfigured) stringResource(R.string.sink_set) else stringResource(R.string.sink_none),
                style = MaterialTheme.typography.bodySmall,
            )
            if (state.managedServer || state.managedLocked) {
                Text(stringResource(R.string.managed_by_org), style = MaterialTheme.typography.bodySmall)
            }
            if (!state.managedLocked) {
                OutlinedButton(onClick = { expanded = !expanded }) {
                    Text(stringResource(if (expanded) R.string.sink_hide else R.string.sink_edit))
                }
                if (expanded) SinkForm(vm, onDone = { expanded = false })
                if (state.sinkConfigured) {
                    OutlinedButton(onClick = { vm.clearSink() }) { Text(stringResource(R.string.sink_clear)) }
                }
            }
        }
    }
}

@Composable
private fun SinkForm(vm: FareroViewModel, onDone: () -> Unit) {
    var type by remember { mutableStateOf(SinkType.SYSLOG_TLS) }
    var format by remember { mutableStateOf(SinkFormat.SYSLOG_RFC5424) }
    var url by remember { mutableStateOf("") }
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("6514") }
    var token by remember { mutableStateOf("") }
    var ca by remember { mutableStateOf("") }
    var batch by remember { mutableStateOf("200") }

    // Proxy (optional): keeps the SIEM off the public internet, or routes through Tor.
    var proxyType by remember { mutableStateOf<ProxyType?>(null) }
    var proxyHost by remember { mutableStateOf("") }
    var proxyPort by remember { mutableStateOf("1080") }
    var proxyUser by remember { mutableStateOf("") }
    var proxyPass by remember { mutableStateOf("") }

    // mTLS client certificate (optional), picked as a .p12 file.
    val context = LocalContext.current
    var p12 by remember { mutableStateOf<String?>(null) }
    var p12Name by remember { mutableStateOf<String?>(null) }
    var p12Pass by remember { mutableStateOf("") }
    val pickP12 = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            if (bytes != null) {
                p12 = Base64.encodeToString(bytes, Base64.NO_WRAP)
                p12Name = uri.lastPathSegment
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.sink_type), style = MaterialTheme.typography.labelMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SinkType.entries.forEach { t ->
                FilterChip(selected = type == t, onClick = { type = t }, label = { Text(t.name) })
            }
        }
        Text(stringResource(R.string.sink_format), style = MaterialTheme.typography.labelMedium)
        Column {
            SinkFormat.entries.forEach { f ->
                FilterChip(selected = format == f, onClick = { format = f }, label = { Text(f.name) })
            }
        }
        if (type == SinkType.HTTPS) {
            OutlinedTextField(url, { url = it }, label = { Text(stringResource(R.string.sink_url)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
        } else {
            OutlinedTextField(host, { host = it }, label = { Text(stringResource(R.string.sink_host)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(port, { port = it }, label = { Text(stringResource(R.string.sink_port)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
        }
        OutlinedTextField(
            token, { token = it }, label = { Text(stringResource(R.string.sink_token)) },
            singleLine = true, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(ca, { ca = it }, label = { Text(stringResource(R.string.sink_ca)) }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(
            batch, { batch = it }, label = { Text(stringResource(R.string.sink_batch)) },
            singleLine = true, modifier = Modifier.fillMaxWidth(),
        )

        HorizontalDivider()
        Text(stringResource(R.string.proxy_title), style = MaterialTheme.typography.labelMedium)
        Text(stringResource(R.string.proxy_help), style = MaterialTheme.typography.bodySmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = proxyType == null, onClick = { proxyType = null },
                label = { Text(stringResource(R.string.proxy_none)) })
            ProxyType.entries.forEach { t ->
                FilterChip(selected = proxyType == t, onClick = { proxyType = t }, label = { Text(t.name) })
            }
        }
        if (proxyType != null) {
            OutlinedTextField(proxyHost, { proxyHost = it }, label = { Text(stringResource(R.string.proxy_host)) },
                singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(proxyPort, { proxyPort = it }, label = { Text(stringResource(R.string.proxy_port)) },
                singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth())
            OutlinedTextField(proxyUser, { proxyUser = it }, label = { Text(stringResource(R.string.proxy_user)) },
                singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(proxyPass, { proxyPass = it }, label = { Text(stringResource(R.string.proxy_password)) },
                singleLine = true, visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth())
        }

        HorizontalDivider()
        Text(stringResource(R.string.mtls_title), style = MaterialTheme.typography.labelMedium)
        Text(stringResource(R.string.mtls_help), style = MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick = {
            // The system file picker stops this activity; do not re-lock when it returns.
            io.github.x0x0segfault.farero.LockGate.skipNextLock()
            pickP12.launch(arrayOf("application/x-pkcs12", "application/octet-stream", "*/*"))
        }) {
            Text(p12Name ?: stringResource(R.string.mtls_pick))
        }
        if (p12 != null) {
            OutlinedTextField(p12Pass, { p12Pass = it }, label = { Text(stringResource(R.string.mtls_password)) },
                singleLine = true, visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth())
            OutlinedButton(onClick = { p12 = null; p12Name = null; p12Pass = "" }) {
                Text(stringResource(R.string.mtls_remove))
            }
        }

        Button(
            onClick = {
                val config = SinkConfig(
                    type = type, format = format,
                    url = url.trim().ifBlank { null },
                    host = host.trim().ifBlank { null },
                    port = port.toIntOrNull(),
                    token = token.ifBlank { null },
                    pinnedCaPem = ca.ifBlank { null },
                    proxy = proxyType?.let {
                        ProxyConfig(
                            type = it,
                            host = proxyHost.trim(),
                            port = proxyPort.toIntOrNull() ?: 0,
                            username = proxyUser.ifBlank { null },
                            password = proxyPass.ifBlank { null },
                        )
                    },
                    clientCertP12 = p12,
                    clientCertPassword = p12Pass.ifBlank { null },
                    batchSize = batch.toIntOrNull() ?: 200,
                )
                vm.saveSink(config) { saved -> if (saved) onDone() }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text(stringResource(R.string.sink_save)) }
        Spacer(Modifier.height(4.dp))
    }
}

@Composable
private fun VpnCard(vm: FareroViewModel, state: FareroUiState) {
    var selected by remember(state.alwaysOnVpn) { mutableStateOf(state.alwaysOnVpn) }
    var lockdown by remember { mutableStateOf(true) }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.vpn_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.vpn_help), style = MaterialTheme.typography.bodySmall)
            if (!state.deviceOwner) {
                Text(stringResource(R.string.vpn_needs_owner), style = MaterialTheme.typography.bodySmall)
            } else if (state.vpnApps.isEmpty()) {
                Text(stringResource(R.string.vpn_no_apps), style = MaterialTheme.typography.bodySmall)
            } else {
                FilterChip(selected = selected == null, onClick = { selected = null },
                    label = { Text(stringResource(R.string.vpn_off)) })
                state.vpnApps.forEach { app ->
                    FilterChip(selected = selected == app.packageName, onClick = { selected = app.packageName },
                        label = { Text(app.label) })
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(stringResource(R.string.vpn_lockdown), style = MaterialTheme.typography.bodyLarge)
                    Switch(checked = lockdown, onCheckedChange = { lockdown = it })
                }
                Button(onClick = { vm.applyVpn(selected, lockdown) }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.vpn_apply))
                }
            }
        }
    }
}

/** What the password dialog is for. */
private sealed interface PasswordFor {
    data object Share : PasswordFor
    data class File(val uri: Uri) : PasswordFor
    data class Restore(val uri: Uri) : PasswordFor
}

@Composable
private fun BackupCard(vm: FareroViewModel, state: FareroUiState) {
    val context = LocalContext.current
    var choose by remember { mutableStateOf(false) }
    var passwordFor by remember { mutableStateOf<PasswordFor?>(null) }
    val createFile = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) passwordFor = PasswordFor.File(uri)
    }
    val openFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) passwordFor = PasswordFor.Restore(uri)
    }
    val shareUri by vm.shareBackupUri.collectAsState()
    val shareTitle = stringResource(R.string.backup_share_title)
    LaunchedEffect(shareUri) {
        val uri = shareUri ?: return@LaunchedEffect
        vm.shareBackupUri.value = null
        val send = Intent(Intent.ACTION_SEND)
            .setType("application/octet-stream")
            .putExtra(Intent.EXTRA_STREAM, uri)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        LockGate.skipNextLock() // the share menu stops this activity; do not re-lock
        context.startActivity(Intent.createChooser(send, shareTitle))
    }

    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.backup_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.backup_help), style = MaterialTheme.typography.bodySmall)
            if (state.busy) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    Text(stringResource(R.string.backup_busy), style = MaterialTheme.typography.bodySmall)
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = !state.busy, onClick = { choose = true }) { Text(stringResource(R.string.backup_make)) }
                OutlinedButton(enabled = !state.busy, onClick = {
                    LockGate.skipNextLock()
                    openFile.launch(arrayOf("application/octet-stream", "*/*"))
                }) { Text(stringResource(R.string.restore_pick)) }
            }
        }
    }

    if (choose) {
        BackupChoiceSheet(
            onApp = { choose = false; passwordFor = PasswordFor.Share },
            onFile = {
                choose = false
                LockGate.skipNextLock()
                createFile.launch("farero-backup-${LocalDate.now()}.farero")
            },
            onDismiss = { choose = false },
        )
    }
    passwordFor?.let { target ->
        BackupPasswordDialog(
            restore = target is PasswordFor.Restore,
            onConfirm = { password, includeEvents ->
                passwordFor = null
                when (target) {
                    PasswordFor.Share -> vm.shareBackup(password, includeEvents)
                    is PasswordFor.File -> vm.backupToFile(target.uri, password, includeEvents)
                    is PasswordFor.Restore -> vm.restoreFrom(target.uri, password)
                }
            },
            onDismiss = { passwordFor = null },
        )
    }
}

@Composable
private fun AboutCard(vm: FareroViewModel, state: FareroUiState) {
    var tour by remember { mutableStateOf(false) }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            BrandHeader()
            Text(stringResource(R.string.about_version, state.appVersion), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.about_text), style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = { tour = true }) { Text(stringResource(R.string.about_tour)) }
            OutlinedButton(onClick = { vm.whatsNew.value = true }) { Text(stringResource(R.string.whats_new_button)) }
        }
    }
    if (tour) IntroDialog(onDismiss = { tour = false })
}

private enum class Range { DAY, WEEK, MONTH, TRIP, ALL }

/** A readable report or the raw log for a period, for people without a SIEM. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun ReportCard(vm: FareroViewModel, state: FareroUiState) {
    val context = LocalContext.current
    var range by rememberSaveable { mutableStateOf(Range.WEEK) }
    var tripFrom by rememberSaveable { mutableStateOf<Long?>(null) } // UTC midnight, epoch ms
    var tripTo by rememberSaveable { mutableStateOf<Long?>(null) }
    var picking by remember { mutableStateOf(false) }

    fun period(): ReportPeriod {
        val now = java.time.Instant.now().epochSecond
        return when (range) {
            Range.DAY -> ReportPeriod(now - DAY_SECONDS, now)
            Range.WEEK -> ReportPeriod(now - 7 * DAY_SECONDS, now)
            Range.MONTH -> ReportPeriod(now - 30 * DAY_SECONDS, now)
            Range.TRIP -> ReportPeriod(tripFrom?.div(1000), tripTo?.let { it / 1000 + DAY_SECONDS - 1 })
            Range.ALL -> ReportPeriod(null, null)
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        uri?.let { vm.saveReport(it, period(), raw = false) }
    }
    val saveRaw = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/x-ndjson")) { uri ->
        uri?.let { vm.saveReport(it, period(), raw = true) }
    }
    val share by vm.shareFile.collectAsState()
    val shareTitle = stringResource(R.string.report_share_title)
    LaunchedEffect(share) {
        val (uri, mime) = share ?: return@LaunchedEffect
        vm.shareFile.value = null
        val send = Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        LockGate.skipNextLock() // the share menu stops this activity; do not re-lock
        context.startActivity(Intent.createChooser(send, shareTitle))
    }
    val ready = !state.busy && !(range == Range.TRIP && tripFrom == null)

    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.report_card_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.report_card_help), style = MaterialTheme.typography.bodySmall)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Range.entries.forEach { r ->
                    FilterChip(
                        selected = range == r, onClick = { range = r; if (r == Range.TRIP && tripFrom == null) picking = true },
                        label = { Text(stringResource(rangeLabel(r))) },
                    )
                }
            }
            if (range == Range.TRIP) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        if (tripFrom == null) stringResource(R.string.report_trip_none)
                        else stringResource(R.string.report_trip_dates, day(tripFrom!!), day(tripTo ?: tripFrom!!)),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    TextButton(onClick = { picking = true }) { Text(stringResource(R.string.report_trip_choose)) }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = ready, onClick = { vm.shareReport(period(), raw = false) }) {
                    Text(stringResource(R.string.report_share))
                }
                OutlinedButton(enabled = ready, onClick = { LockGate.skipNextLock(); save.launch(vm.reportFileName(false)) }) {
                    Text(stringResource(R.string.report_save))
                }
            }
            TextButton(enabled = ready, onClick = { LockGate.skipNextLock(); saveRaw.launch(vm.reportFileName(true)) }) {
                Text(stringResource(R.string.report_raw))
            }
        }
    }

    if (picking) {
        val dates = rememberDateRangePickerState()
        DatePickerDialog(
            onDismissRequest = { picking = false },
            confirmButton = {
                TextButton(enabled = dates.selectedStartDateMillis != null, onClick = {
                    tripFrom = dates.selectedStartDateMillis
                    tripTo = dates.selectedEndDateMillis ?: dates.selectedStartDateMillis
                    picking = false
                }) { Text(stringResource(R.string.report_trip_ok)) }
            },
            dismissButton = { TextButton(onClick = { picking = false }) { Text(stringResource(R.string.cancel)) } },
        ) {
            DateRangePicker(state = dates, modifier = Modifier.weight(1f))
        }
    }
}

private const val DAY_SECONDS = 86_400L

private fun rangeLabel(r: Range) = when (r) {
    Range.DAY -> R.string.report_range_day
    Range.WEEK -> R.string.report_range_week
    Range.MONTH -> R.string.report_range_month
    Range.TRIP -> R.string.report_range_trip
    Range.ALL -> R.string.report_range_all
}

private fun day(epochMs: Long): String = java.time.LocalDate.ofEpochDay(epochMs / 86_400_000L).toString()

/** Alerts on the phone: off, discreet (default) or detailed. */
@Composable
private fun AlertsCard(vm: FareroViewModel, state: FareroUiState) {
    val context = LocalContext.current
    fun openSettings() {
        context.startActivity(
            Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, context.packageName)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) openSettings() // denied before: only Android settings can turn it on
        vm.refresh()
    }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.alerts_card_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.alerts_card_help), style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AlertMode.entries.forEach { m ->
                    FilterChip(selected = state.alertMode == m, onClick = { vm.setAlertMode(m) },
                        label = { Text(stringResource(alertModeLabel(m))) })
                }
            }
            Text(stringResource(alertModeHelp(state.alertMode)), style = MaterialTheme.typography.bodySmall)
            if (state.alertMode != AlertMode.OFF && !state.alertsAllowed) {
                Text(stringResource(R.string.alerts_blocked), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error)
                OutlinedButton(onClick = {
                    if (android.os.Build.VERSION.SDK_INT >= 33) ask.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                    else openSettings()
                }) { Text(stringResource(R.string.alerts_allow)) }
            }
        }
    }
}

private fun alertModeLabel(m: AlertMode) = when (m) {
    AlertMode.OFF -> R.string.alerts_off
    AlertMode.DISCREET -> R.string.alerts_discreet
    AlertMode.DETAILED -> R.string.alerts_detailed
}

private fun alertModeHelp(m: AlertMode) = when (m) {
    AlertMode.OFF -> R.string.alerts_off_help
    AlertMode.DISCREET -> R.string.alerts_discreet_help
    AlertMode.DETAILED -> R.string.alerts_detailed_help
}

/** How Farero got its log access: device owner, or delegate of the organisation's MDM. */
@Composable
private fun AccessLine(state: FareroUiState) {
    val text = when {
        state.deviceOwner -> stringResource(R.string.access_device_owner)
        state.securityLogAccess && state.networkLogAccess -> stringResource(R.string.access_delegate)
        state.securityLogAccess -> stringResource(R.string.access_delegate_partial, stringResource(R.string.pill_security_log))
        state.networkLogAccess -> stringResource(R.string.access_delegate_partial, stringResource(R.string.pill_network_log))
        else -> return
    }
    Text(text, style = MaterialTheme.typography.bodySmall)
}

/** The log sources: security log (always), network log, app scan. */
@Composable
private fun SourcesCard(vm: FareroViewModel, state: FareroUiState) {
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.sources_card_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.sources_card_help), style = MaterialTheme.typography.bodySmall)
            AccessLine(state)
            if (state.managedLocked) {
                Text(stringResource(R.string.managed_by_org), style = MaterialTheme.typography.bodySmall)
            }
            Text(stringResource(R.string.sources_security), style = MaterialTheme.typography.bodyLarge)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.sources_network), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Switch(checked = state.networkLogging, onCheckedChange = vm::setNetworkLogging, enabled = !state.managedLocked)
            }
            Text(stringResource(R.string.sources_network_help), style = MaterialTheme.typography.bodySmall)
            if (state.networkLogging && !state.networkLogOn) {
                Text(stringResource(R.string.sources_network_off), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.sources_apps), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Switch(checked = state.appScan, onCheckedChange = vm::setAppScan, enabled = !state.managedLocked)
            }
            Text(stringResource(R.string.sources_apps_help), style = MaterialTheme.typography.bodySmall)
            OutlinedButton(enabled = state.appScan, onClick = vm::scanNow) { Text(stringResource(R.string.sources_scan_now)) }
            Text(stringResource(R.string.sources_crashes), style = MaterialTheme.typography.bodyLarge)
            Text(stringResource(if (state.crashLogAccess) R.string.sources_crashes_on else R.string.sources_crashes_off),
                style = MaterialTheme.typography.bodySmall)
            if (!state.crashLogAccess) {
                Text("adb shell pm grant ${LocalContext.current.packageName} android.permission.READ_LOGS\n" +
                    "adb shell pm grant ${LocalContext.current.packageName} android.permission.READ_DROPBOX_DATA\n" +
                    "adb shell appops set ${LocalContext.current.packageName} GET_USAGE_STATS allow",
                    style = MaterialTheme.typography.bodySmall, fontFamily = Mono)
            }
        }
    }
}

/**
 * Hunting without a SIEM: what on this phone needs a look. Apps ranked by stalkerware
 * traits and IOC matches, domains (known stalkerware, then new), and the apps that send most.
 */
@Composable
private fun HuntTab(vm: FareroViewModel, state: FareroUiState) {
    val h by vm.hunt.collectAsState()
    val cap by vm.capture.collectAsState()
    val sea = LocalSea.current
    LaunchedEffect(Unit) { vm.loadHunt() }
    val divider = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f)
    // With log access, rules run on each batch by themselves; the bug-report check is for
    // phones without it, so it comes first there and last here.
    val live = state.logAccess
    // A report being read, or its result, always comes first.
    val captureFirst = !live || cap.reading || cap.result != null || cap.error != null
    val list = androidx.compose.foundation.lazy.rememberLazyListState()
    // A result that arrives while the person reads lower in the list: show its top.
    LaunchedEffect(cap.result) { if (cap.result != null) list.animateScrollToItem(0) }
    TabList(list) {
        item {
            ScreenHeader(
                title = stringResource(R.string.tab_hunt), beacon = beaconOf(state),
                subtitle = stringResource(R.string.hunt_intro, h.iocCount),
                action = {
                    IconButton(enabled = !h.loading, onClick = { vm.loadHunt() }) {
                        Icon(Icons.Outlined.Refresh, stringResource(R.string.hunt_refresh))
                    }
                },
            )
        }
        if (captureFirst) {
            captureItems(vm, cap)
            item { Eyebrow(stringResource(R.string.hunt_live_title), modifier = Modifier.padding(top = 20.dp)) }
        }
        if (live) {
            item {
                GlassPane { Text(stringResource(R.string.hunt_live_status), style = MaterialTheme.typography.bodySmall) }
            }
        }
        if (h.loading) {
            item { Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() } }
            return@TabList
        }
        if (live) item {
            val newDomains = h.domains.count { it.firstSeen >= h.newSince }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Tile(h.apps.size, stringResource(R.string.hunt_tile_apps), if (h.apps.isNotEmpty()) sea.warn else null, Modifier.weight(1f))
                Tile(newDomains, stringResource(R.string.hunt_tile_new), null, Modifier.weight(1f))
                Tile(h.domains.count { it.family != null }, stringResource(R.string.hunt_tile_known), if (h.domains.any { it.family != null }) sea.warn else null, Modifier.weight(1f))
            }
        }
        item { Eyebrow(stringResource(R.string.hunt_apps_title), modifier = Modifier.padding(top = 12.dp)) }
        when {
            !h.appsScanned -> item { GlassPane { Text(stringResource(R.string.hunt_apps_not_scanned), style = MaterialTheme.typography.bodyMedium) } }
            h.apps.isEmpty() -> item { GlassPane { Text(stringResource(R.string.hunt_apps_none), style = MaterialTheme.typography.bodyMedium) } }
            else -> items(h.apps, key = { "app:" + it.app.packageName }) { f -> AppFindingCard(f) }
        }

        item(key = "hunt:crashes") {
            Section(stringResource(R.string.hunt_crashes_title), stringResource(R.string.hunt_crashes_help),
                stringResource(R.string.hunt_crashes_none), CaptureFindings.crashGroups(h.crashes)) { g -> CrashRow(g) }
        }
        item(key = "hunt:boot") { BootCheckCard(vm) }

        if (!live && !state.dnsMonitor) {
            item {
                Text(stringResource(R.string.hunt_footer), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
            }
            return@TabList
        }
        item { Eyebrow(stringResource(R.string.hunt_domains_title), modifier = Modifier.padding(top = 12.dp)) }
        item {
            GlassPane(padding = 0.dp) {
                if (h.domains.isEmpty()) {
                    Text(stringResource(R.string.hunt_domains_none), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp))
                }
                h.domains.forEachIndexed { i, d ->
                    if (i > 0) HorizontalDivider(color = divider)
                    DomainRow(d, h.newSince)
                }
            }
        }

        item { Eyebrow(stringResource(R.string.hunt_uploads_title), modifier = Modifier.padding(top = 12.dp)) }
        item {
            GlassPane(padding = 0.dp) {
                if (h.uploads.isEmpty()) {
                    Text(stringResource(R.string.hunt_uploads_none), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(16.dp))
                }
                h.uploads.forEachIndexed { i, u ->
                    if (i > 0) HorizontalDivider(color = divider)
                    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp)) {
                        Text(u.packageName ?: "?", style = MaterialTheme.typography.bodyMedium, fontFamily = Mono)
                        Text(
                            stringResource(R.string.hunt_upload_line, mb(u.txBytes), mb(u.rxBytes)),
                            style = MaterialTheme.typography.bodySmall,
                            color = if (Hunt.sendsMoreThanReceives(u)) sea.warn else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
        item {
            Text(stringResource(R.string.hunt_footer), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
        }
        if (!captureFirst) {
            item { Eyebrow(stringResource(R.string.capture_title), modifier = Modifier.padding(top = 20.dp)) }
            captureItems(vm, cap)
        }
    }
}

/** A number with its label, in a small glass tile. */
@Composable
internal fun Tile(value: Int, label: String, accent: Color?, modifier: Modifier) {
    GlassPane(modifier, shape = MaterialTheme.shapes.medium, padding = 12.dp) {
        Text(java.text.NumberFormat.getIntegerInstance().format(value), style = MaterialTheme.typography.headlineMedium,
            color = accent ?: MaterialTheme.colorScheme.onSurface)
        Spacer(Modifier.height(2.dp))
        Text(label.uppercase(), style = MaterialTheme.typography.labelSmall, color = accent ?: MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun AppFindingCard(f: Hunt.AppFinding) {
    val sea = LocalSea.current
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            f.family?.let { Eyebrow(stringResource(R.string.hunt_known, it), color = sea.warn) }
            Text(f.app.label ?: f.app.packageName, style = MaterialTheme.typography.titleMedium)
            Text(f.app.packageName, style = MaterialTheme.typography.bodySmall, fontFamily = Mono,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(4.dp))
            for (r in f.reasons) {
                if (r == Hunt.Reason.KNOWN_STALKERWARE) continue
                val text = if (r == Hunt.Reason.SENSITIVE_PERMISSIONS) {
                    stringResource(R.string.hunt_reason_permissions, f.app.permissions.joinToString(", "))
                } else {
                    stringResource(reasonText(r))
                }
                Row {
                    Text("·", style = MaterialTheme.typography.bodySmall, color = sea.info, modifier = Modifier.width(14.dp))
                    Text(text, style = MaterialTheme.typography.bodySmall)
                }
            }
            f.app.installer?.let {
                Text(stringResource(R.string.hunt_installer, it), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun DomainRow(d: Hunt.DomainStat, newSince: Long) {
    val sea = LocalSea.current
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(d.domain, style = MaterialTheme.typography.bodyMedium, fontFamily = Mono,
                color = if (d.family != null) sea.warn else MaterialTheme.colorScheme.onSurface)
            Text(
                listOfNotNull(d.packageName ?: "?", pluralStringResource(R.plurals.hunt_domain_count, d.count, d.count),
                    d.family?.let { stringResource(R.string.hunt_known, it) }).joinToString(" · "),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (d.firstSeen >= newSince) {
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.hunt_domain_new_tag).uppercase(), style = MaterialTheme.typography.labelSmall,
                color = sea.info, modifier = Modifier.clip(RoundedCornerShape(50)).background(sea.beam.copy(alpha = 0.22f)).padding(horizontal = 8.dp, vertical = 3.dp))
        }
    }
}

private fun reasonText(r: Hunt.Reason) = when (r) {
    Hunt.Reason.KNOWN_STALKERWARE -> R.string.hunt_reason_known
    Hunt.Reason.HIDDEN_ICON -> R.string.hunt_reason_hidden
    Hunt.Reason.ACCESSIBILITY -> R.string.hunt_reason_accessibility
    Hunt.Reason.DEVICE_ADMIN -> R.string.hunt_reason_admin
    Hunt.Reason.NOTIFICATION_ACCESS -> R.string.hunt_reason_notifications
    Hunt.Reason.KEYBOARD -> R.string.hunt_reason_keyboard
    Hunt.Reason.NOT_FROM_STORE -> R.string.hunt_reason_not_store
    Hunt.Reason.SENSITIVE_PERMISSIONS -> R.string.hunt_reason_permissions
}

private fun mb(bytes: Long): String = "%.1f".format(bytes / 1_048_576.0)

/** Threat-intel feeds: MISP, OpenCTI (TAXII), STIX files, plain lists. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FeedsCard(vm: FareroViewModel, state: FareroUiState) {
    var editing by remember { mutableStateOf<FeedConfig?>(null) }
    var presetsOpen by remember { mutableStateOf(false) }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.feeds_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.feeds_help), style = MaterialTheme.typography.bodySmall)
            Text(
                stringResource(R.string.feeds_builtin, state.builtInIocs, state.builtInSources.ifBlank { "-" }),
                style = MaterialTheme.typography.bodyMedium,
            )
            for ((feed, status) in state.feeds) {
                HorizontalDivider()
                Text(feed.name, style = MaterialTheme.typography.bodyLarge)
                Text(stringResource(feedKindLabel(feed.kind)) + " · " + feed.url, style = MaterialTheme.typography.bodySmall)
                val line = when {
                    status.lastRunEpoch == null -> stringResource(R.string.feeds_never)
                    else -> stringResource(R.string.feeds_status, status.count, java.time.Instant.ofEpochSecond(status.lastRunEpoch).toString().take(16).replace('T', ' '))
                }
                Text(line, style = MaterialTheme.typography.bodySmall)
                status.error?.let { Text(stringResource(R.string.feeds_error, it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { editing = feed }) { Text(stringResource(R.string.feeds_edit)) }
                    TextButton(onClick = { vm.removeFeed(feed.id) }) { Text(stringResource(R.string.feeds_remove)) }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    editing = FeedConfig(id = java.util.UUID.randomUUID().toString(), name = "", kind = FeedKind.MISP_API, url = "https://")
                }) { Text(stringResource(R.string.feeds_add)) }
                OutlinedButton(onClick = { presetsOpen = true }) { Text(stringResource(R.string.feeds_add_known)) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (state.feeds.isNotEmpty()) {
                    TextButton(onClick = vm::updateFeeds) { Text(stringResource(R.string.feeds_update)) }
                }
            }
        }
    }
    editing?.let { f -> FeedDialog(f, onDismiss = { editing = null }, onSave = { vm.saveFeed(it); editing = null }) }
    if (presetsOpen) PresetsDialog(state, onDismiss = { presetsOpen = false }, onAdd = { vm.saveFeed(it) })
}

/** Known feeds that Farero cannot ship: one tap adds one, and the phone downloads it from its author. */
@Composable
private fun PresetsDialog(state: FareroUiState, onDismiss: () -> Unit, onAdd: (FeedConfig) -> Unit) {
    val context = LocalContext.current
    val presets = remember { io.github.x0x0segfault.farero.intel.FeedPresets.load(context) }
    val added = state.feeds.map { it.first.id }.toSet()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.feeds_known_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.feeds_known_help), style = MaterialTheme.typography.bodySmall)
                for (p in presets) {
                    HorizontalDivider()
                    Text(p.name, style = MaterialTheme.typography.bodyLarge)
                    Text(p.source, style = MaterialTheme.typography.bodySmall)
                    val id = io.github.x0x0segfault.farero.intel.FeedPresets.feedId(p)
                    TextButton(enabled = id !in added, onClick = { onAdd(io.github.x0x0segfault.farero.intel.FeedPresets.config(p)) }) {
                        Text(stringResource(if (id in added) R.string.feeds_known_added else R.string.feeds_known_add))
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.feeds_known_close)) } },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FeedDialog(initial: FeedConfig, onDismiss: () -> Unit, onSave: (FeedConfig) -> Unit) {
    var name by rememberSaveable { mutableStateOf(initial.name) }
    var kind by rememberSaveable { mutableStateOf(initial.kind) }
    var url by rememberSaveable { mutableStateOf(initial.url) }
    var token by rememberSaveable { mutableStateOf(initial.token.orEmpty()) }
    var plainType by rememberSaveable { mutableStateOf(initial.plainType ?: IocType.DOMAIN) }
    var ca by rememberSaveable { mutableStateOf(initial.pinnedCaPem.orEmpty()) }
    var useProxy by rememberSaveable { mutableStateOf(initial.useSinkProxy) }
    var onlyToIds by rememberSaveable { mutableStateOf(initial.onlyToIds) }
    fun build() = initial.copy(
        name = name.trim(), kind = kind, url = url.trim(), token = token.trim().ifBlank { null },
        plainType = if (kind == FeedKind.PLAIN_URL) plainType else null,
        pinnedCaPem = ca.trim().ifBlank { null }, useSinkProxy = useProxy, onlyToIds = onlyToIds,
    )
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.feeds_dialog_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FeedKind.entries.forEach { k ->
                        FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(stringResource(feedKindLabel(k))) })
                    }
                }
                Text(stringResource(feedKindHelp(kind)), style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(name, { name = it }, label = { Text(stringResource(R.string.feeds_name)) }, singleLine = true)
                OutlinedTextField(url, { url = it }, label = { Text(stringResource(R.string.feeds_url)) }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
                OutlinedTextField(token, { token = it }, label = { Text(stringResource(R.string.feeds_token)) }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation())
                if (kind == FeedKind.PLAIN_URL) {
                    Text(stringResource(R.string.feeds_plain_type), style = MaterialTheme.typography.bodySmall)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IocType.entries.forEach { t ->
                            FilterChip(selected = plainType == t, onClick = { plainType = t }, label = { Text(t.packType) })
                        }
                    }
                }
                if (kind == FeedKind.MISP_API || kind == FeedKind.MISP_FEED) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.feeds_to_ids), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                        Switch(checked = onlyToIds, onCheckedChange = { onlyToIds = it })
                    }
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.feeds_use_proxy), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                    Switch(checked = useProxy, onCheckedChange = { useProxy = it })
                }
                OutlinedTextField(ca, { ca = it }, label = { Text(stringResource(R.string.feeds_ca)) }, minLines = 2, maxLines = 4)
            }
        },
        confirmButton = { TextButton(enabled = build().isValid(), onClick = { onSave(build()) }) { Text(stringResource(R.string.feeds_save)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

private fun feedKindLabel(k: FeedKind) = when (k) {
    FeedKind.MISP_API -> R.string.feeds_kind_misp
    FeedKind.MISP_FEED -> R.string.feeds_kind_misp_feed
    FeedKind.TAXII -> R.string.feeds_kind_taxii
    FeedKind.STIX_URL -> R.string.feeds_kind_stix
    FeedKind.PLAIN_URL -> R.string.feeds_kind_plain
}

private fun feedKindHelp(k: FeedKind) = when (k) {
    FeedKind.MISP_API -> R.string.feeds_kind_misp_help
    FeedKind.MISP_FEED -> R.string.feeds_kind_misp_feed_help
    FeedKind.TAXII -> R.string.feeds_kind_taxii_help
    FeedKind.STIX_URL -> R.string.feeds_kind_stix_help
    FeedKind.PLAIN_URL -> R.string.feeds_kind_plain_help
}

/** What Farero did: reads, sends and downloads, so the person can check them. */
@Composable
internal fun ActivityCard(state: FareroUiState) {
    var all by rememberSaveable { mutableStateOf(false) }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(stringResource(R.string.activity_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.activity_help), style = MaterialTheme.typography.bodySmall)
            if (state.activity.isEmpty()) Text(stringResource(R.string.activity_none), style = MaterialTheme.typography.bodyMedium)
            val shown = if (all) state.activity else state.activity.take(8)
            for (e in shown) {
                val what = when (e.kind) {
                    io.github.x0x0segfault.farero.audit.Audit.Kind.SCAN -> stringResource(R.string.activity_scan, e.count ?: 0)
                    io.github.x0x0segfault.farero.audit.Audit.Kind.CRASH_RECORDS -> stringResource(R.string.activity_crashes, e.count ?: 0)
                    io.github.x0x0segfault.farero.audit.Audit.Kind.FORWARD -> stringResource(R.string.activity_forward, e.count ?: 0, e.to ?: "?")
                    io.github.x0x0segfault.farero.audit.Audit.Kind.FEED -> stringResource(R.string.activity_feed, e.count ?: 0, e.to ?: "?")
                    io.github.x0x0segfault.farero.audit.Audit.Kind.HUNT -> stringResource(R.string.activity_hunt, e.count ?: 0)
                    io.github.x0x0segfault.farero.audit.Audit.Kind.BACKUP -> stringResource(R.string.activity_backup)
                    io.github.x0x0segfault.farero.audit.Audit.Kind.REPORT -> stringResource(R.string.activity_report)
                    io.github.x0x0segfault.farero.audit.Audit.Kind.BOOT_CHECK -> stringResource(R.string.activity_boot_check)
                    io.github.x0x0segfault.farero.audit.Audit.Kind.DNS_MONITOR ->
                        stringResource(if (e.to == "started") R.string.activity_dns_started else R.string.activity_dns_stopped)
                    io.github.x0x0segfault.farero.audit.Audit.Kind.ACCESS_CHANGE -> (e.to ?: "").split(">").let {
                        stringResource(R.string.activity_access_change, accessName(it.getOrNull(0)), accessName(it.getOrNull(1)))
                    }
                }
                Text(
                    shortTime(e.time) + "  " + what + if (e.ok) "" else " · " + stringResource(R.string.activity_failed),
                    style = MaterialTheme.typography.bodySmall, fontFamily = Mono,
                    color = if (e.ok) MaterialTheme.colorScheme.onSurface else LocalSea.current.warn,
                )
            }
            if (state.activity.size > 8) {
                TextButton(onClick = { all = !all }) {
                    Text(if (all) stringResource(R.string.capture_show_less) else stringResource(R.string.capture_show_more, state.activity.size - 8))
                }
            }
        }
    }
}

/** The changes in this version (from the store changelog), shown once after an update. */
@Composable
internal fun WhatsNewDialog(vm: FareroViewModel, version: String) {
    val text = remember { vm.whatsNewText() }
    AlertDialog(
        onDismissRequest = vm::closeWhatsNew,
        title = { Text(stringResource(R.string.whats_new_title, version)) },
        text = { Column(Modifier.verticalScroll(rememberScrollState())) { Text(text, style = MaterialTheme.typography.bodyMedium) } },
        confirmButton = { TextButton(onClick = vm::closeWhatsNew) { Text(stringResource(R.string.feeds_known_close)) } },
    )
}

@Composable
private fun accessName(mode: String?): String = stringResource(when (mode) {
    "DEVICE_OWNER" -> R.string.access_mode_device_owner
    "DELEGATE" -> R.string.access_mode_delegate
    else -> R.string.access_mode_none
})

/** Settings: Farero checks itself (selfcheck/SelfCheck.kt). */
@Composable
private fun SelfCheckCard(state: FareroUiState) {
    val sea = LocalSea.current
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.selfcheck_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.selfcheck_help), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(when (state.signer) {
                io.github.x0x0segfault.farero.selfcheck.SelfCheck.Signer.RELEASE -> R.string.selfcheck_signer_release
                io.github.x0x0segfault.farero.selfcheck.SelfCheck.Signer.DEBUG_BUILD -> R.string.selfcheck_signer_debug
                io.github.x0x0segfault.farero.selfcheck.SelfCheck.Signer.OTHER -> R.string.selfcheck_signer_other
                io.github.x0x0segfault.farero.selfcheck.SelfCheck.Signer.UNKNOWN -> R.string.selfcheck_signer_unknown
            }), style = MaterialTheme.typography.bodyMedium,
                color = if (state.signer == io.github.x0x0segfault.farero.selfcheck.SelfCheck.Signer.OTHER) sea.warn else MaterialTheme.colorScheme.onSurface)
            Text(stringResource(R.string.selfcheck_access, accessName(state.accessMode)), style = MaterialTheme.typography.bodyMedium)
        }
    }
}

/** Settings: the local DNS monitor (dns/DnsVpnService), for phones with no device owner. */
@Composable
private fun DnsMonitorCard(vm: FareroViewModel, state: FareroUiState) {
    val context = LocalContext.current
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) vm.setDnsMonitor(true)
    }
    GlassPane {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.dns_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.dns_help), style = MaterialTheme.typography.bodySmall)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.dns_switch), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Switch(checked = state.dnsMonitor, onCheckedChange = { on ->
                    if (!on) vm.setDnsMonitor(false)
                    else {
                        val intent = android.net.VpnService.prepare(context)
                        if (intent == null) vm.setDnsMonitor(true) else {
                            LockGate.skipNextLock()
                            ask.launch(intent)
                        }
                    }
                })
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.dns_block), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Switch(checked = state.dnsBlock, enabled = state.dnsMonitor, onCheckedChange = vm::setDnsBlock)
            }
            Text(stringResource(if (state.networkLogAccess) R.string.dns_not_needed else R.string.dns_limits),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
