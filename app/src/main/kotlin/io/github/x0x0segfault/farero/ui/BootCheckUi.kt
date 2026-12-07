// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.x0x0segfault.farero.LockGate
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.attest.KeyDescription

/** Hunt: boot check by key attestation (see attest/Attestation.kt). */
@Composable
internal fun BootCheckCard(vm: FareroViewModel) {
    val s by vm.bootCheck.collectAsState()
    val share by vm.bootShare.collectAsState()
    val context = LocalContext.current
    val shareTitle = stringResource(R.string.report_share_title)
    LaunchedEffect(share) {
        val uri = share ?: return@LaunchedEffect
        vm.bootShare.value = null
        val send = Intent(Intent.ACTION_SEND).setType("application/x-pem-file").putExtra(Intent.EXTRA_STREAM, uri)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        LockGate.skipNextLock() // the share menu stops this activity; do not re-lock
        context.startActivity(Intent.createChooser(send, shareTitle))
    }
    var code by rememberSaveable { mutableStateOf("") }
    val sea = LocalSea.current
    GlassPane(Modifier.padding(top = 12.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.boot_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.boot_help), style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(code, { code = it.take(64) }, label = { Text(stringResource(R.string.boot_code_label)) },
                singleLine = true, modifier = Modifier.fillMaxWidth())
            Button(enabled = !s.busy, onClick = { vm.runBootCheck(code) }) {
                Text(stringResource(if (s.busy) R.string.boot_running else R.string.boot_run))
            }
            val r = s.result ?: return@Column
            if (r.error != null) {
                Text(stringResource(R.string.boot_error, r.error), style = MaterialTheme.typography.bodyMedium, color = sea.warn)
                return@Column
            }
            Text(stringResource(if (r.looksGood) R.string.boot_ok else R.string.boot_bad),
                style = MaterialTheme.typography.bodyMedium, color = if (r.looksGood) MaterialTheme.colorScheme.onSurface else sea.warn)
            val rec = r.record
            val notGiven = stringResource(R.string.boot_not_given)
            Text(stringResource(R.string.boot_row_boot, stringResource(when (rec?.boot) {
                KeyDescription.Boot.VERIFIED -> R.string.boot_verified
                KeyDescription.Boot.SELF_SIGNED -> R.string.boot_self_signed
                KeyDescription.Boot.UNVERIFIED -> R.string.boot_unverified
                KeyDescription.Boot.FAILED -> R.string.boot_failed
                else -> R.string.boot_not_given
            })), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.boot_row_lock, when (rec?.locked) {
                true -> stringResource(R.string.boot_locked)
                false -> stringResource(R.string.boot_unlocked)
                null -> notGiven
            }), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.boot_row_chip, stringResource(when (rec?.level) {
                KeyDescription.Level.STRONGBOX -> R.string.boot_level_strongbox
                KeyDescription.Level.TEE -> R.string.boot_level_tee
                KeyDescription.Level.SOFTWARE -> R.string.boot_level_software
                else -> R.string.boot_not_given
            })), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.boot_row_root,
                stringResource(if (r.googleRoot && r.signaturesOk) R.string.boot_root_yes else R.string.boot_root_no)),
                style = MaterialTheme.typography.bodySmall)
            if (rec != null) {
                Text(stringResource(R.string.boot_row_patch, rec.patchText(rec.osPatch) ?: notGiven,
                    rec.patchText(rec.vendorPatch) ?: notGiven, rec.patchText(rec.bootPatch) ?: notGiven),
                    style = MaterialTheme.typography.bodySmall)
            }
            Text(stringResource(R.string.boot_row_code, r.challenge), style = MaterialTheme.typography.bodySmall, fontFamily = Mono)
            Text(stringResource(R.string.boot_note), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (r.pem.isNotEmpty()) OutlinedButton(onClick = { vm.shareBootCheck() }) { Text(stringResource(R.string.boot_share)) }
        }
    }
}
