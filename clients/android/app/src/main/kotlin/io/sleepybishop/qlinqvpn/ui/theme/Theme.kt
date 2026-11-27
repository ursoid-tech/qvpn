package io.sleepybishop.qlinqvpn.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable

private val DarkPalette = darkColorScheme(
    primary = QlinqDarkCyan,
    secondary = QlinqCyan,
)

private val LightPalette = lightColorScheme(
    primary = QlinqCyan,
    secondary = QlinqTeal,
)

@Composable
fun QlinqVpnTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkPalette else LightPalette,
        typography = Typography,
        content = content,
    )
}
