// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.BlurredEdgeTreatment
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlin.math.PI
import kotlin.math.sin

/** Shared state of the sea: its size and the wave phase. Read only in draw code, so a wave step redraws but never recomposes. */
@Stable
class SeaState {
    var phase by mutableFloatStateOf(0f)
    var size by mutableStateOf(Size.Zero)
}

private val LocalSeaState = staticCompositionLocalOf { SeaState() }

/** True when Android animations are on. With "Remove animations" the sea and the beam stand still. */
@Composable
fun animationsOn(): Boolean {
    val resolver = LocalContext.current.contentResolver
    return remember { Settings.Global.getFloat(resolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) > 0f }
}

/**
 * The coast at day or night: a pale sky, the beam of a distant lighthouse with its range
 * rings, and three wave lines that drift slowly. Glass panes inside blur this same picture.
 */
@Composable
fun SeaBox(modifier: Modifier = Modifier, content: @Composable BoxScope.() -> Unit) {
    val sea = LocalSea.current
    val state = remember { SeaState() }
    if (animationsOn()) {
        LaunchedEffect(Unit) {
            // About 20 steps a second is smooth for a slow drift and costs little.
            // withFrameMillis waits while the screen is not drawn, so it stops in the background.
            while (true) {
                withFrameMillis { ms -> state.phase = (ms % WAVE_PERIOD_MS) / WAVE_PERIOD_MS.toFloat() }
                delay(50)
            }
        }
    }
    Box(
        modifier
            .fillMaxSize()
            .onGloballyPositioned { state.size = Size(it.size.width.toFloat(), it.size.height.toFloat()) }
            .drawBehind { drawSea(sea, state.phase, size) },
    ) {
        CompositionLocalProvider(LocalSeaState provides state) { content() }
    }
}

private const val WAVE_PERIOD_MS = 30_000L

/** Draws the whole sea for a screen of [screen] size. */
fun DrawScope.drawSea(sea: SeaColors, phase: Float, screen: Size) {
    if (screen.width <= 0f) return
    val w = screen.width
    val h = screen.height
    drawRect(Brush.verticalGradient(listOf(sea.skyTop, sea.skyBottom), startY = 0f, endY = h), size = screen)

    // A distant lighthouse at the top right, its beam reaching left across the sky.
    val lamp = Offset(w * 0.86f, h * 0.085f)
    val beam = Path().apply {
        moveTo(lamp.x, lamp.y)
        lineTo(-w * 0.1f, lamp.y - h * 0.07f)
        lineTo(-w * 0.1f, lamp.y + h * 0.13f)
        close()
    }
    drawPath(beam, Brush.horizontalGradient(listOf(sea.beam.copy(alpha = 0.55f), sea.beam.copy(alpha = 0f)), startX = lamp.x, endX = 0f))
    val hair = Stroke(width = 1.dp.toPx())
    for (r in listOf(0.16f, 0.3f, 0.46f)) drawCircle(sea.line.copy(alpha = 0.55f), radius = w * r, center = lamp, style = hair)

    // Line drawing of the tower.
    val u = w / 360f
    val tower = Path().apply {
        moveTo(lamp.x - 10 * u, lamp.y + 96 * u)
        lineTo(lamp.x + 10 * u, lamp.y + 96 * u)
        lineTo(lamp.x + 7 * u, lamp.y + 18 * u)
        lineTo(lamp.x - 7 * u, lamp.y + 18 * u)
        close()
    }
    drawPath(tower, sea.line, style = Stroke(width = 1.5.dp.toPx()))
    drawRect(sea.beam, topLeft = Offset(lamp.x - 8 * u, lamp.y - 2 * u), size = Size(16 * u, 20 * u))
    drawRect(sea.line, topLeft = Offset(lamp.x - 8 * u, lamp.y - 2 * u), size = Size(16 * u, 20 * u), style = Stroke(width = 1.5.dp.toPx()))

    // Waves: one wave line under the tower, two lower down. Each drifts at its own speed.
    val stroke = Stroke(width = 1.5.dp.toPx())
    val waves = listOf(lamp.y + 98 * u to 1f, h * 0.62f to -0.7f, h * 0.86f to 0.5f)
    for ((y, speed) in waves) drawWave(sea.line, y, w, amplitude = 4.dp.toPx(), length = 84.dp.toPx(), shift = phase * speed, stroke = stroke)
}

private fun DrawScope.drawWave(color: Color, y: Float, width: Float, amplitude: Float, length: Float, shift: Float, stroke: Stroke) {
    val path = Path()
    val step = 6f
    var x = -step
    val offset = shift * 2f * PI.toFloat()
    path.moveTo(x, y)
    while (x <= width + step) {
        path.lineTo(x, y + amplitude * sin(x / length * 2f * PI.toFloat() + offset * (length / 84f).coerceAtLeast(1f) * 4f))
        x += step
    }
    drawPath(path, color, style = stroke)
}

/**
 * A frosted glass pane. On Android 12 and later it blurs the sea behind it; on older
 * versions the blur is skipped and the pane is a plain pale pane, which looks almost the same.
 */
@Composable
fun GlassPane(
    modifier: Modifier = Modifier,
    shape: Shape = MaterialTheme.shapes.large,
    padding: Dp = 16.dp,
    fill: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    val sea = LocalSea.current
    val state = LocalSeaState.current
    var origin by remember { mutableStateOf(Offset.Zero) }
    Box(
        modifier
            .then(if (fill) Modifier.fillMaxWidth() else Modifier)
            .clip(shape)
            .onGloballyPositioned { origin = it.positionInRoot() },
    ) {
        Box(
            Modifier
                .matchParentSize()
                .blur(22.dp, BlurredEdgeTreatment.Rectangle)
                .drawBehind { translate(-origin.x, -origin.y) { drawSea(sea, state.phase, state.size) } },
        )
        Box(Modifier.matchParentSize().background(sea.glass).border(1.dp, sea.glassEdge, shape))
        Column(if (fill) Modifier.fillMaxWidth().padding(padding) else Modifier.padding(padding), content = content)
    }
}
