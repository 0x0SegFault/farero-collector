// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.ui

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
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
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
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.size
import androidx.compose.ui.Alignment
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.platform.LocalContext
import io.github.x0x0segfault.faro.R
import io.github.x0x0segfault.faro.net.ProxyConfig
import io.github.x0x0segfault.faro.net.ProxyType
import io.github.x0x0segfault.faro.net.SinkConfig
import io.github.x0x0segfault.faro.net.SinkType
import io.github.x0x0segfault.faro.wire.SinkFormat
import androidx.compose.ui.res.stringResource

@Composable
fun AppRoot(vm: FaroViewModel) {
    val state by vm.state.collectAsState()
    MaterialTheme {
        if (!state.consentGiven) {
            ConsentScreen(onAccept = vm::giveConsent)
        } else {
            HomeScreen(vm, state)
        }
    }
}

@Composable
private fun ConsentScreen(onAccept: () -> Unit) {
    val activity = LocalContext.current as? android.app.Activity
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        BrandHeader()
        Text(stringResource(R.string.consent_title), style = MaterialTheme.typography.headlineSmall)
        Text(stringResource(R.string.consent_body), style = MaterialTheme.typography.bodyMedium)
        Button(onClick = onAccept, Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.consent_accept))
        }
        // Declining collects nothing: the app simply closes.
        OutlinedButton(onClick = { activity?.finish() }, Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.consent_decline))
        }
    }
}

/** Lighthouse mark, app name and the FARO acronym. */
@Composable
fun BrandHeader() {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Image(
            painter = painterResource(R.drawable.ic_faro_logo),
            contentDescription = null,
            modifier = Modifier.size(56.dp),
        )
        Column {
            Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge)
            Text(stringResource(R.string.app_tagline), style = MaterialTheme.typography.bodySmall)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeScreen(vm: FaroViewModel, state: FaroUiState) {
    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.app_name)) }) }) { pad ->
        LazyColumn(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item { EnrollmentCard(state) }
            item { StatusCard(state) }
            item { SinkCard(vm, state) }
            item { VpnCard(vm, state) }
            item { LockCard(vm, state) }
            item { Text(stringResource(R.string.alerts_title), style = MaterialTheme.typography.titleMedium) }
            if (state.alerts.isEmpty()) {
                item { Text(stringResource(R.string.alerts_empty), style = MaterialTheme.typography.bodySmall) }
            } else {
                items(state.alerts) { a ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp)) {
                            Text("${a.level.uppercase()} · ${a.ruleId}", style = MaterialTheme.typography.bodyMedium)
                            Text("${a.tag} · ${a.timestamp}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            item { Text(stringResource(R.string.events_title), style = MaterialTheme.typography.titleMedium) }
            if (state.events.isEmpty()) {
                item { Text(stringResource(R.string.events_empty), style = MaterialTheme.typography.bodySmall) }
            } else {
                items(state.events) { e ->
                    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                        Text("${e.tag} · ${e.deliveryState.name.lowercase()}", style = MaterialTheme.typography.bodyMedium)
                        Text(e.timestamp, style = MaterialTheme.typography.bodySmall)
                        HorizontalDivider()
                    }
                }
            }
        }
    }
}

@Composable
private fun EnrollmentCard(state: FaroUiState) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.enrollment_title), style = MaterialTheme.typography.titleMedium)
            if (state.isDeviceOwner) {
                Text(stringResource(R.string.enrollment_yes), style = MaterialTheme.typography.bodyMedium)
            } else {
                Text(stringResource(R.string.enrollment_no), style = MaterialTheme.typography.bodyMedium)
                Text(stringResource(R.string.enrollment_hint), style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun StatusCard(state: FaroUiState) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(stringResource(R.string.status_title), style = MaterialTheme.typography.titleMedium)
            val total = state.total.toInt()
            val pending = state.pending.toInt()
            Text(
                pluralStringResource(R.plurals.status_events, total, total) + " · " +
                    pluralStringResource(R.plurals.status_waiting, pending, pending),
            )
            val forwarding = if (state.sinkConfigured) R.string.status_forwarding_on else R.string.status_forwarding_off
            Text(stringResource(forwarding), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.status_latency), style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun LockCard(vm: FaroViewModel, state: FaroUiState) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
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
private fun SinkCard(vm: FaroViewModel, state: FaroUiState) {
    var expanded by remember { mutableStateOf(false) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.sink_title), style = MaterialTheme.typography.titleMedium)
            Text(
                if (state.sinkConfigured) stringResource(R.string.sink_set) else stringResource(R.string.sink_none),
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(onClick = { expanded = !expanded }) {
                Text(stringResource(if (expanded) R.string.sink_hide else R.string.sink_edit))
            }
            if (expanded) SinkForm(vm, state, onDone = { expanded = false })
            if (state.sinkConfigured) {
                OutlinedButton(onClick = { vm.clearSink() }) { Text(stringResource(R.string.sink_clear)) }
            }
        }
    }
}

@Composable
private fun SinkForm(vm: FaroViewModel, state: FaroUiState, onDone: () -> Unit) {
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
            io.github.x0x0segfault.faro.LockGate.skipNextLock()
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

        state.message?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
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
private fun VpnCard(vm: FaroViewModel, state: FaroUiState) {
    var selected by remember(state.alwaysOnVpn) { mutableStateOf(state.alwaysOnVpn) }
    var lockdown by remember { mutableStateOf(true) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.vpn_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.vpn_help), style = MaterialTheme.typography.bodySmall)
            if (!state.isDeviceOwner) {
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
