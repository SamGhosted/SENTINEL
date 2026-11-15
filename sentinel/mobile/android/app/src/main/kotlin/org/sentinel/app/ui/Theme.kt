package org.sentinel.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** Colours chosen for WCAG 2.2 AA contrast; urgency mode uses black/yellow (AAA). */
private val Light = lightColorScheme(
    primary = Color(0xFF0B4F8A), onPrimary = Color.White,
    error = Color(0xFFB00020), onError = Color.White,
    background = Color(0xFFFAFAFA), onBackground = Color(0xFF111111),
    surface = Color.White, onSurface = Color(0xFF111111),
)
private val Dark = darkColorScheme(
    primary = Color(0xFF9CC8FF), onPrimary = Color(0xFF002A4F),
    error = Color(0xFFFFB4AB), onError = Color(0xFF690005),
    background = Color(0xFF121212), onBackground = Color(0xFFEDEDED),
    surface = Color(0xFF1C1C1C), onSurface = Color(0xFFEDEDED),
)
val UrgencyBackground = Color.Black
val UrgencyAccent = Color(0xFFFFD600)

@Composable
fun SentinelTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)
}
