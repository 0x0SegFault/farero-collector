// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Send
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.x0x0segfault.farero.R

private const val PAGES = 5

/**
 * A short tour before consent: what Farero is, how it works, where the data stays, how it
 * reaches a SIEM, and a safety note for people who may be watched.
 * [replay]: opened again from Settings; the last button closes instead of continuing.
 */
@Composable
fun IntroScreen(onDone: () -> Unit, replay: Boolean = false) {
    var page by rememberSaveable { mutableIntStateOf(0) }
    val primary = MaterialTheme.colorScheme.primary
    val warn = MaterialTheme.colorScheme.tertiary
    Column(
        Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .safeDrawingPadding()
            .padding(20.dp),
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = onDone) {
                Text(stringResource(if (replay) R.string.intro_close else R.string.intro_skip))
            }
        }
        Column(
            Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            when (page) {
                0 -> {
                    Image(painterResource(R.drawable.ic_farero_logo), null, Modifier.size(112.dp))
                    Title(R.string.intro_what_title)
                    Text(
                        stringResource(R.string.app_tagline), style = MaterialTheme.typography.titleSmall,
                        color = primary, textAlign = TextAlign.Center,
                    )
                    Body(R.string.intro_what_text)
                }
                1 -> {
                    Badge(Icons.Outlined.Search, primary)
                    Title(R.string.intro_how_title)
                    Item(Icons.Outlined.Settings, primary, R.string.intro_how_owner)
                    Item(Icons.Outlined.Refresh, primary, R.string.intro_how_batches)
                    Item(Icons.Outlined.Warning, warn, R.string.intro_how_rules)
                }
                2 -> {
                    Badge(Icons.Outlined.Lock, primary)
                    Title(R.string.intro_data_title)
                    Item(Icons.Outlined.Lock, primary, R.string.intro_data_encrypted)
                    Item(Icons.Outlined.Home, primary, R.string.intro_data_stays)
                    Item(Icons.Outlined.Person, primary, R.string.intro_data_no_account)
                    Item(Icons.Outlined.CheckCircle, primary, R.string.intro_data_lock)
                }
                3 -> {
                    Badge(Icons.Outlined.Send, primary)
                    Title(R.string.intro_siem_title)
                    Body(R.string.intro_siem_text)
                    Item(Icons.Outlined.Lock, primary, R.string.intro_siem_tls)
                    Item(Icons.Outlined.Share, primary, R.string.intro_siem_routes)
                    Item(Icons.Outlined.CheckCircle, primary, R.string.intro_siem_backup)
                }
                else -> {
                    Badge(Icons.Outlined.Warning, warn)
                    Title(R.string.intro_safety_title)
                    Body(R.string.intro_safety_text)
                    Text(
                        stringResource(R.string.intro_safety_emergency), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center,
                    )
                }
            }
        }
        Row(Modifier.fillMaxWidth().padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Row(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                repeat(PAGES) { i ->
                    Box(
                        Modifier.size(8.dp).clip(CircleShape).background(
                            if (i == page) primary else MaterialTheme.colorScheme.outlineVariant,
                        ),
                    )
                }
            }
            if (page > 0) TextButton(onClick = { page-- }) { Text(stringResource(R.string.intro_previous)) }
            Spacer(Modifier.width(8.dp))
            Button(onClick = { if (page < PAGES - 1) page++ else onDone() }) {
                Text(
                    stringResource(
                        when {
                            page < PAGES - 1 -> R.string.intro_next
                            replay -> R.string.intro_close
                            else -> R.string.intro_start
                        },
                    ),
                )
            }
        }
    }
}

/** The tour as a full-screen dialog, opened again from Settings. */
@Composable
fun IntroDialog(onDismiss: () -> Unit) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize()) { IntroScreen(onDone = onDismiss, replay = true) }
    }
}

@Composable
private fun Badge(icon: ImageVector, tint: Color) {
    Box(
        Modifier.size(88.dp).clip(CircleShape).background(tint.copy(alpha = 0.14f)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, null, Modifier.size(46.dp), tint = tint)
    }
}

@Composable
private fun Title(id: Int) = Text(
    stringResource(id), style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center,
)

@Composable
private fun Body(id: Int) = Text(
    stringResource(id), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center,
    color = MaterialTheme.colorScheme.onSurfaceVariant,
)

@Composable
private fun Item(icon: ImageVector, tint: Color, id: Int) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier.size(40.dp).clip(CircleShape).background(tint.copy(alpha = 0.14f)),
            contentAlignment = Alignment.Center,
        ) { Icon(icon, null, Modifier.size(22.dp), tint = tint) }
        Spacer(Modifier.width(14.dp))
        Text(stringResource(id), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
    }
}
