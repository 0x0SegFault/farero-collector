// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** The logo colours: night sea, lighthouse beam, tower band. */
object FareroColors {
    val Night = Color(0xFF0B2038)
    val Sea = Color(0xFF13304F)
    val Beam = Color(0xFFFFC24B)
    val Band = Color(0xFFD7263D)
    val Tower = Color(0xFFF5F5F0)
    val Stone = Color(0xFF5B6670)
    val Lantern = Color(0xFF2B3A4A)
}

private val Light = lightColorScheme(
    primary = Color(0xFF12355B),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD6E4F5),
    onPrimaryContainer = Color(0xFF0B2038),
    secondary = Color(0xFF7A5A00),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFFFE6B0),
    onSecondaryContainer = Color(0xFF2B1E00),
    tertiary = Color(0xFFB0182E),
    onTertiary = Color.White,
    background = Color(0xFFF8FAFD),
    surface = Color(0xFFF8FAFD),
)

private val Dark = darkColorScheme(
    primary = FareroColors.Beam,
    onPrimary = Color(0xFF2B1E00),
    primaryContainer = Color(0xFF3A3000),
    onPrimaryContainer = Color(0xFFFFE6B0),
    secondary = Color(0xFF9CC3E6),
    onSecondary = Color(0xFF0B2038),
    secondaryContainer = FareroColors.Sea,
    onSecondaryContainer = Color(0xFFD6E4F5),
    tertiary = Color(0xFFFF6B7D),
    onTertiary = Color(0xFF3B0008),
    background = FareroColors.Night,
    surface = FareroColors.Night,
    surfaceVariant = FareroColors.Sea,
    surfaceContainer = Color(0xFF102A47),
    surfaceContainerHigh = Color(0xFF15324F),
    surfaceContainerHighest = Color(0xFF1B3A5A),
)

/** Farero theme: follows the system light/dark setting. No dynamic colour, so the brand stays. */
@Composable
fun FareroTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)
}
