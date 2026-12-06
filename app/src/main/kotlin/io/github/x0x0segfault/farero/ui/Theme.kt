// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import io.github.x0x0segfault.farero.R

/** The Keeper's Log badge colours. */
object FareroColors {
    val Navy = Color(0xFF1E2A3A)
    val NavyLight = Color(0xFF24344A)
    val Brass = Color(0xFFC9A15A)
    val BrassDark = Color(0xFF8A6424)
    val Paper = Color(0xFFF3EADB)
    val Signal = Color(0xFFA8382C)
    val BeamLight = Color(0xFFF7E7BE)
}

/** Colours the scheme does not cover: the sea, its lines and the glass panes. */
@Immutable
data class SeaColors(
    val skyTop: Color,
    val skyBottom: Color,
    val line: Color,
    val beam: Color,
    val glass: Color,
    val glassEdge: Color,
    val shadow: Color,
    val warn: Color,
    val info: Color,
)

private val DaySea = SeaColors(
    skyTop = Color(0xFFF4F1EA),
    skyBottom = Color(0xFFE3EAF0),
    line = Color(0xFF9FB3C4),
    beam = Color(0xFFE9C77E),
    glass = Color(0x94FFFFFF),
    glassEdge = Color(0xF2FFFFFF),
    shadow = Color(0x141E2A3A),
    warn = Color(0xFF8E3024),
    info = Color(0xFF6E4F1A),
)

private val NightSea = SeaColors(
    skyTop = Color(0xFF0C1522),
    skyBottom = Color(0xFF15263A),
    line = Color(0xFF3B526B),
    beam = Color(0xFFC9A15A),
    glass = Color(0x8C1B2A3D),
    glassEdge = Color(0x1FFFFFFF),
    shadow = Color(0x33000000),
    warn = Color(0xFFF2998A),
    info = Color(0xFFE0B86A),
)

val LocalSea = staticCompositionLocalOf { DaySea }

private val Light = lightColorScheme(
    primary = FareroColors.Navy,
    onPrimary = Color(0xFFF5F2EC),
    primaryContainer = Color(0xFFDCE5EE),
    onPrimaryContainer = FareroColors.Navy,
    secondary = FareroColors.BrassDark,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFF3E3BF),
    onSecondaryContainer = Color(0xFF2B1E00),
    tertiary = FareroColors.Signal,
    onTertiary = Color.White,
    error = FareroColors.Signal,
    background = Color(0xFFEEF2F5),
    onBackground = FareroColors.Navy,
    surface = Color(0xFFF7F6F2),
    onSurface = FareroColors.Navy,
    surfaceVariant = Color(0xFFE6EAEE),
    onSurfaceVariant = Color(0xFF4E5B6B),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF9F8F5),
    surfaceContainer = Color(0xFFF5F3EE),
    surfaceContainerHigh = Color(0xFFF1EEE8),
    surfaceContainerHighest = Color(0xFFEBE8E1),
    outline = Color(0xFF8193A5),
    outlineVariant = Color(0xFFD3DCE3),
)

private val Dark = darkColorScheme(
    primary = Color(0xFFE0B86A),
    onPrimary = Color(0xFF1E1606),
    primaryContainer = Color(0xFF3A2E12),
    onPrimaryContainer = Color(0xFFF3E3BF),
    secondary = FareroColors.Brass,
    onSecondary = Color(0xFF1E1606),
    secondaryContainer = Color(0xFF2A3A50),
    onSecondaryContainer = Color(0xFFDCE5EE),
    tertiary = Color(0xFFF2998A),
    onTertiary = Color(0xFF3B0A04),
    error = Color(0xFFF2998A),
    background = Color(0xFF0E1724),
    onBackground = Color(0xFFE9E4DA),
    surface = Color(0xFF152131),
    onSurface = Color(0xFFE9E4DA),
    surfaceVariant = Color(0xFF1F2E42),
    onSurfaceVariant = Color(0xFFA8B4C2),
    surfaceContainerLowest = Color(0xFF0B131E),
    surfaceContainerLow = Color(0xFF131E2D),
    surfaceContainer = Color(0xFF172436),
    surfaceContainerHigh = Color(0xFF1C2A3E),
    surfaceContainerHighest = Color(0xFF223248),
    outline = Color(0xFF6E8096),
    outlineVariant = Color(0xFF2E3F55),
)

/** Fraunces for titles, IBM Plex Sans for text, IBM Plex Mono for labels and log data. All SIL OFL. */
val Serif = FontFamily(Font(R.font.fraunces_light, FontWeight.Light), Font(R.font.fraunces_semibold, FontWeight.SemiBold))
val Sans = FontFamily(Font(R.font.plex_sans_regular, FontWeight.Normal), Font(R.font.plex_sans_semibold, FontWeight.SemiBold))
val Mono = FontFamily(Font(R.font.plex_mono_regular, FontWeight.Normal), Font(R.font.plex_mono_semibold, FontWeight.SemiBold))

private val Type = Typography(
    displaySmall = TextStyle(fontFamily = Serif, fontWeight = FontWeight.Light, fontSize = 44.sp, lineHeight = 48.sp, letterSpacing = (-0.01).em),
    headlineLarge = TextStyle(fontFamily = Serif, fontWeight = FontWeight.Light, fontSize = 38.sp, lineHeight = 42.sp),
    headlineMedium = TextStyle(fontFamily = Serif, fontWeight = FontWeight.Light, fontSize = 32.sp, lineHeight = 36.sp),
    headlineSmall = TextStyle(fontFamily = Serif, fontWeight = FontWeight.Light, fontSize = 28.sp, lineHeight = 32.sp),
    titleLarge = TextStyle(fontFamily = Serif, fontWeight = FontWeight.SemiBold, fontSize = 22.sp, lineHeight = 28.sp),
    titleMedium = TextStyle(fontFamily = Serif, fontWeight = FontWeight.SemiBold, fontSize = 19.sp, lineHeight = 24.sp),
    titleSmall = TextStyle(fontFamily = Sans, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontFamily = Sans, fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontFamily = Sans, fontSize = 14.sp, lineHeight = 21.sp),
    bodySmall = TextStyle(fontFamily = Sans, fontSize = 13.sp, lineHeight = 19.sp),
    labelLarge = TextStyle(fontFamily = Sans, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 20.sp),
    labelMedium = TextStyle(fontFamily = Mono, fontWeight = FontWeight.SemiBold, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.06.em),
    labelSmall = TextStyle(fontFamily = Mono, fontWeight = FontWeight.SemiBold, fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.08.em),
)

private val Shape = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

/** Farero theme: day sea or night sea, following the system. No dynamic colour, so the brand stays. */
@Composable
fun FareroTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    CompositionLocalProvider(LocalSea provides if (dark) NightSea else DaySea) {
        MaterialTheme(colorScheme = if (dark) Dark else Light, typography = Type, shapes = Shape, content = content)
    }
}
