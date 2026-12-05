// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.background
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Create
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.store.Backup

/** Lets the user choose where an encrypted backup goes before any picker opens. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BackupChoiceSheet(onApp: () -> Unit, onFile: () -> Unit, onDismiss: () -> Unit) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(
            Modifier.padding(horizontal = 20.dp).navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(stringResource(R.string.backup_where_title), style = MaterialTheme.typography.titleLarge)
            Text(
                stringResource(R.string.backup_where_intro), style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Choice(Icons.Outlined.Share, stringResource(R.string.backup_to_app), stringResource(R.string.backup_to_app_hint), onApp)
            Choice(Icons.Outlined.Create, stringResource(R.string.backup_to_file), stringResource(R.string.backup_to_file_hint), onFile)
            Spacer(Modifier.height(12.dp))
        }
    }
}

@Composable
private fun Choice(icon: ImageVector, title: String, hint: String, onClick: () -> Unit) {
    OutlinedCard(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier.size(40.dp).clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) { Icon(icon, null, Modifier.size(22.dp), tint = MaterialTheme.colorScheme.primary) }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.bodyLarge)
                Text(hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/**
 * Password for a new backup (with confirm field and an "include the event log" choice) or
 * for a restore. The password is handed over as a CharArray, so the caller can wipe it.
 */
@Composable
fun BackupPasswordDialog(
    restore: Boolean,
    onConfirm: (password: CharArray, includeEvents: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var includeEvents by remember { mutableStateOf(true) }
    val tooShort = !restore && password.length < Backup.MIN_PASSWORD
    val mismatch = !restore && confirm != password
    val canGo = password.isNotEmpty() && !tooShort && !mismatch

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(if (restore) R.string.restore_title else R.string.backup_password_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    stringResource(if (restore) R.string.restore_warning else R.string.backup_password_hint),
                    style = MaterialTheme.typography.bodyMedium,
                )
                OutlinedTextField(
                    password, { password = it }, singleLine = true,
                    label = { Text(stringResource(R.string.backup_password)) },
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(),
                )
                if (!restore) {
                    OutlinedTextField(
                        confirm, { confirm = it }, singleLine = true,
                        label = { Text(stringResource(R.string.backup_password_confirm)) },
                        visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth(),
                    )
                    if (password.isNotEmpty() && tooShort) {
                        Text(
                            pluralStringResource(R.plurals.backup_password_short, Backup.MIN_PASSWORD, Backup.MIN_PASSWORD),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                        )
                    } else if (confirm.isNotEmpty() && mismatch) {
                        Text(
                            stringResource(R.string.backup_password_mismatch),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = includeEvents, onCheckedChange = { includeEvents = it })
                        Text(stringResource(R.string.backup_include_events), style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = canGo, onClick = { onConfirm(password.toCharArray(), includeEvents) }) {
                Text(stringResource(if (restore) R.string.restore_go else R.string.backup_go))
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
