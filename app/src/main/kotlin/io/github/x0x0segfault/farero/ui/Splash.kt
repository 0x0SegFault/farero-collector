// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import io.github.x0x0segfault.farero.R

/**
 * The Farero lighthouse, drawn on a round night-sea badge with the same shapes as the
 * launcher icon (a 108-unit canvas). [light] 0..1 turns the lantern on; [beam] 0..1 grows
 * the beam and swings it from vertical into its rest position.
 */
@Composable
fun Lighthouse(modifier: Modifier, light: Float, beam: Float) {
    Canvas(modifier) {
        val s = size.minDimension / 108f
        val o = Offset((size.width - 108f * s) / 2f, (size.height - 108f * s) / 2f)
        fun p(x: Float, y: Float) = Offset(o.x + x * s, o.y + y * s)
        fun poly(vararg pts: Float) = Path().apply {
            moveTo(p(pts[0], pts[1]).x, p(pts[0], pts[1]).y)
            var i = 2
            while (i < pts.size) { lineTo(p(pts[i], pts[i + 1]).x, p(pts[i], pts[i + 1]).y); i += 2 }
            close()
        }
        val center = p(54f, 54f)
        val badge = Path().apply { addOval(androidx.compose.ui.geometry.Rect(center, 52f * s)) }

        clipPath(badge) {
            drawRect(FareroColors.Night)
            drawRect(FareroColors.Sea, topLeft = p(0f, 72f), size = androidx.compose.ui.geometry.Size(108f * s, 36f * s))
            drawBeams(lantern = p(54f, 35f), s = s, beam = beam)
        }

        drawPath(poly(42f, 80f, 66f, 80f, 66f, 86f, 42f, 86f), FareroColors.Stone)          // base
        drawPath(poly(48f, 80f, 51f, 41f, 57f, 41f, 60f, 80f), FareroColors.Tower)            // tower
        drawPath(poly(49.9f, 54f, 58.1f, 54f, 58.35f, 60f, 49.65f, 60f), FareroColors.Band)   // bands
        drawPath(poly(49.2f, 67f, 58.8f, 67f, 59f, 73f, 49f, 73f), FareroColors.Band)
        drawPath(poly(48.5f, 41f, 59.5f, 41f, 59.5f, 43.5f, 48.5f, 43.5f), FareroColors.Stone) // gallery
        drawPath(poly(50f, 31f, 58f, 31f, 58f, 41f, 50f, 41f), FareroColors.Lantern)           // lantern room
        // The light: a glow that grows as the lantern turns on.
        val lamp = p(54f, 36f)
        if (light > 0f) {
            drawCircle(
                Brush.radialGradient(
                    listOf(FareroColors.Beam.copy(alpha = 0.55f * light), Color.Transparent),
                    center = lamp, radius = 11f * s * light.coerceAtLeast(0.01f),
                ),
                radius = 11f * s * light.coerceAtLeast(0.01f), center = lamp,
            )
        }
        drawCircle(FareroColors.Beam.copy(alpha = 0.25f + 0.75f * light), radius = 3f * s, center = lamp)
        drawPath(poly(48.5f, 31f, 54f, 24f, 59.5f, 31f), FareroColors.Band)                    // roof
    }
}

/** Warm, light beam colour: bright at the lantern, fading to nothing. */
private val BeamLight = Color(0xFFFFD66B)

/** Two beam wedges from the lantern; [beam] grows them and swings them into place. */
private fun DrawScope.drawBeams(lantern: Offset, s: Float, beam: Float) {
    if (beam <= 0f) return
    val reach = 32f * s * beam
    val half = 13f * s * beam
    val swing = (1f - beam) * 90f // starts pointing up/down, ends left/right as in the icon
    rotate(swing, lantern) {
        for (dir in listOf(-1f, 1f)) {
            val tip = lantern.x + dir * reach
            val wedge = Path().apply {
                moveTo(lantern.x, lantern.y)
                lineTo(tip, lantern.y - half)
                lineTo(tip, lantern.y + half)
                close()
            }
            drawPath(
                wedge,
                Brush.horizontalGradient(
                    listOf(BeamLight.copy(alpha = 0.95f), BeamLight.copy(alpha = 0f)),
                    startX = lantern.x, endX = tip,
                ),
            )
        }
    }
}

/**
 * Opening screen, once per app start: the lantern turns on, the beam swings into place,
 * the name and the FARERO acronym appear, then it fades into the app. Tap to skip. With
 * animations off in Android it shows only briefly.
 */
@Composable
fun Splash(onDone: () -> Unit) {
    val light = remember { Animatable(0f) }
    val beam = remember { Animatable(0f) }
    val title = remember { Animatable(0f) }
    val fade = remember { Animatable(1f) }
    LaunchedEffect(Unit) {
        light.animateTo(1f, tween(500))
        beam.animateTo(1f, tween(900, easing = FastOutSlowInEasing))
        title.animateTo(1f, tween(450))
        kotlinx.coroutines.delay(400)
        fade.animateTo(0f, tween(350))
        onDone()
    }
    Box(
        Modifier
            .fillMaxSize()
            .alpha(fade.value)
            .background(MaterialTheme.colorScheme.background)
            .clickable(onClickLabel = stringResource(R.string.splash_skip)) { onDone() },
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(24.dp)) {
            Lighthouse(Modifier.size(156.dp), light = light.value, beam = beam.value)
            Spacer(Modifier.height(28.dp))
            Text(
                stringResource(R.string.splash_name), Modifier.alpha(title.value),
                fontWeight = FontWeight.Bold, fontSize = 46.sp,
                letterSpacing = (0.08f + 0.22f * title.value).em,
                color = MaterialTheme.colorScheme.onBackground,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                stringResource(R.string.app_tagline).uppercase(), Modifier.alpha(title.value),
                fontSize = 12.sp, letterSpacing = 0.08.em, textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
