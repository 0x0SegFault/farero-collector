// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.scale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import io.github.x0x0segfault.farero.R
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay

/**
 * Opening screen, once per app start: the badge comes up out of the sea, the light makes
 * one turn, the name appears, then it fades into the app. Tap to skip. With animations
 * off in Android it shows the still badge briefly.
 */
@Composable
fun Splash(onDone: () -> Unit) {
    val rise = remember { Animatable(0f) }
    val turn = remember { Animatable(0.75f) }
    val title = remember { Animatable(0f) }
    val fade = remember { Animatable(1f) }
    val animate = animationsOn()
    LaunchedEffect(Unit) {
        if (!animate) {
            rise.snapTo(1f); title.snapTo(1f); turn.snapTo(0f)
            delay(700)
            onDone()
            return@LaunchedEffect
        }
        listOf(
            async { rise.animateTo(1f, tween(550, easing = FastOutSlowInEasing)) },
            // From pointing away, through a flash at the viewer, to resting on the right.
            async { delay(200); turn.animateTo(2f, tween(1500, easing = LinearEasing)) },
            async { delay(750); title.animateTo(1f, tween(500)) },
        ).awaitAll()
        delay(250)
        fade.animateTo(0f, tween(350))
        onDone()
    }
    val turnState = remember { derivedStateOf { turn.value % 1f } }
    SeaBox(
        Modifier
            .alpha(fade.value)
            .clickable(onClickLabel = stringResource(R.string.splash_skip)) { onDone() },
    ) {
        Column(Modifier.align(Alignment.Center).padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            KeeperBadge(
                Modifier.size(232.dp).alpha(rise.value).scale(0.9f + 0.1f * rise.value),
                ringText = stringResource(R.string.app_tagline).uppercase(),
                turn = turnState,
            )
            Spacer(Modifier.height(28.dp))
            Text(
                stringResource(R.string.splash_name), Modifier.alpha(title.value),
                fontFamily = Serif, fontWeight = FontWeight.SemiBold, fontSize = 44.sp,
                letterSpacing = (0.1f + 0.12f * title.value).em,
                color = MaterialTheme.colorScheme.onBackground,
            )
        }
    }
}
