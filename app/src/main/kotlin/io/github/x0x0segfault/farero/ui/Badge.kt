// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import android.graphics.Paint
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.core.content.res.ResourcesCompat
import io.github.x0x0segfault.farero.R
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.pow
import kotlin.math.sin

/** What the lantern shows. The beam is the status: it turns only while Farero keeps watch. */
enum class Beacon { WATCHING, OFF, FLAG }

/** One turn of the light, in milliseconds. */
private const val TURN_MS = 6_000

/** The turn of the light, 0..1, repeating; standing still at a quarter (beam to the right) when animations are off. */
@Composable
fun rememberTurn(running: Boolean): State<Float> {
    if (!running || !animationsOn()) return remember { mutableFloatStateOf(0f) }
    val t = rememberInfiniteTransition(label = "beam")
    return t.animateFloat(0f, 1f, infiniteRepeatable(tween(TURN_MS, easing = LinearEasing), RepeatMode.Restart), label = "turn")
}

/**
 * The Keeper's Log badge: a lighthouse in a brass ring, the light turning. [ringText] adds
 * the outer ring with the words around it (splash and About); without it, the small badge.
 * [turn] overrides the turn (the splash drives its own).
 */
@Composable
fun KeeperBadge(
    modifier: Modifier,
    beacon: Beacon = Beacon.WATCHING,
    ringText: String? = null,
    description: String? = null,
    turn: State<Float>? = null,
) {
    val own = rememberTurn(running = turn == null && beacon != Beacon.OFF)
    val t = turn ?: own
    val context = LocalContext.current
    val mono = remember { ResourcesCompat.getFont(context, R.font.plex_mono_semibold) }
    val semantics = if (description != null) Modifier.semantics { contentDescription = description } else Modifier
    Canvas(modifier.then(semantics)) {
        val side = size.minDimension
        val c = Offset(size.width / 2f, size.height / 2f)
        if (ringText != null) {
            // Full badge on a 240-unit grid: the icon sits inside a ring of words.
            val g = side / 240f
            drawCircle(FareroColors.Navy, 118f * g, c)
            drawCircle(FareroColors.Brass, 110f * g, c, style = Stroke(2f * g))
            drawRingText(ringText, c, 90f * g, 10.5f * g, mono)
            drawKeeper(c, unit = g * 72f / 44f, t.value, beacon, framed = false)
        } else {
            drawKeeper(c, unit = side / 108f, t.value, beacon, framed = true)
        }
    }
}

/**
 * The icon on a 108-unit grid, centred on [c]. The beam turns with [turn]: its length
 * follows the cosine of the angle, it passes behind the tower on the far half of the turn,
 * and the lantern flashes when the beam points at the viewer.
 */
private fun DrawScope.drawKeeper(c: Offset, unit: Float, turn: Float, beacon: Beacon, framed: Boolean) {
    fun p(x: Float, y: Float) = Offset(c.x + (x - 54f) * unit, c.y + (y - 54f) * unit)
    fun poly(vararg v: Float) = Path().apply {
        moveTo(p(v[0], v[1]).x, p(v[0], v[1]).y)
        var i = 2
        while (i < v.size) { lineTo(p(v[i], v[i + 1]).x, p(v[i], v[i + 1]).y); i += 2 }
        close()
    }
    if (framed) drawCircle(FareroColors.Navy, 54f * unit, c)
    val inner = Path().apply { addOval(Rect(c, 44f * unit)) }
    val angle = turn * 2f * PI.toFloat()
    val reach = cos(angle)
    val front = sin(angle) >= 0f
    val glow = max(0f, sin(angle)).pow(4)
    val lamp = p(54f, 42f)
    val lampColor = when (beacon) {
        Beacon.OFF -> Color(0xFF3A4656)
        Beacon.FLAG -> Color(0xFFE06A5A)
        Beacon.WATCHING -> FareroColors.BeamLight
    }

    fun beam() {
        if (beacon == Beacon.OFF || kotlin.math.abs(reach) < 0.02f) return
        val tipX = lamp.x + 44f * unit * reach
        val wedge = Path().apply {
            moveTo(lamp.x, lamp.y)
            lineTo(tipX, lamp.y - 10f * unit)
            lineTo(tipX, lamp.y + 10f * unit)
            close()
        }
        val tint = if (beacon == Beacon.FLAG) Color(0xFFF3B7A8) else FareroColors.BeamLight
        drawPath(wedge, Brush.horizontalGradient(listOf(tint.copy(alpha = 0.95f), FareroColors.Brass.copy(alpha = 0f)), startX = lamp.x, endX = tipX))
    }

    clipPath(inner) {
        drawCircle(FareroColors.NavyLight, 44f * unit, c)
        if (!front) beam()
        drawPath(poly(47f, 80f, 61f, 80f, 58f, 47f, 50f, 47f), FareroColors.Paper)
        drawPath(poly(48.5f, 68f, 59.5f, 68f, 59f, 61f, 49f, 61f), FareroColors.Signal)
        drawPath(poly(49.3f, 57f, 58.7f, 57f, 58.4f, 52f, 49.6f, 52f), FareroColors.Signal)
        drawRect(FareroColors.Brass, topLeft = p(49f, 38f), size = androidx.compose.ui.geometry.Size(10f * unit, 9f * unit))
        val lit = if (beacon == Beacon.OFF) 0f else 0.35f + 0.65f * glow
        if (lit > 0f) drawCircle(Brush.radialGradient(listOf(lampColor.copy(alpha = lit), Color.Transparent), center = lamp, radius = 9f * unit), 9f * unit, lamp)
        drawCircle(lampColor, 2.6f * unit, lamp)
        drawPath(poly(47f, 38f, 61f, 38f, 54f, 31f), FareroColors.Paper)
        if (front) beam()
        // The sea at the foot of the tower.
        for ((y, a) in listOf(84f to 1f, 90f to 0.6f)) {
            val wave = Path().apply {
                moveTo(p(10f, y).x, p(10f, y).y)
                var x = 10f
                while (x < 98f) {
                    val mid = p(x + 4f, y - 2.6f)
                    val end = p(x + 8f, y)
                    quadraticTo(mid.x, mid.y, end.x, end.y)
                    x += 8f
                }
            }
            drawPath(wave, FareroColors.Brass.copy(alpha = a), style = Stroke(1.1f * unit))
        }
    }
    drawCircle(FareroColors.Brass, 44f * unit, c, style = Stroke(1.6f * unit))
}

/** The ring words, starting at the left and running over the top, spaced to close the circle. */
private fun DrawScope.drawRingText(text: String, c: Offset, radius: Float, size: Float, typeface: android.graphics.Typeface?) {
    val label = "$text · "
    val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = FareroColors.Paper.toArgb()
        textSize = size
        this.typeface = typeface
    }
    val circumference = 2f * PI.toFloat() * radius
    var natural = paint.measureText(label)
    if (natural > circumference * 0.98f) {
        paint.textSize = size * circumference * 0.98f / natural
        natural = paint.measureText(label)
    }
    // Spread the spare length over the letters, so the words meet themselves around the ring.
    paint.letterSpacing = ((circumference - natural) / label.length) / paint.textSize
    val path = android.graphics.Path().apply {
        addArc(c.x - radius, c.y - radius, c.x + radius, c.y + radius, 180f, 359.9f)
    }
    drawIntoCanvas { it.nativeCanvas.drawTextOnPath(label, path, 0f, paint.textSize * 0.35f, paint) }
}
