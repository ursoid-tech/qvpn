package io.sleepybishop.qlinqvpn.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Midnight = Color(0xFF0B0F19)
private val Polaris = Color(0xFFF59E0B)
private val AmberInk = Color(0xFF925700)
private val Paper = Color(0xFFF5F4F0)

private val DarkPalette = darkColorScheme(
    primary = Polaris,
    onPrimary = Midnight,
    primaryContainer = Color(0xFF503600),
    onPrimaryContainer = Color(0xFFFFDDA3),
    secondary = Color(0xFFB7DBF1),
    onSecondary = Midnight,
    secondaryContainer = Color(0xFF263D4B),
    onSecondaryContainer = Color(0xFFD5EAF7),
    tertiary = Color(0xFFB1A79D),
    onTertiary = Midnight,
    tertiaryContainer = Color(0xFF433B33),
    onTertiaryContainer = Color(0xFFEDE0D5),
    background = Midnight,
    onBackground = Color.White,
    surface = Color(0xFF151C29),
    onSurface = Color.White,
    surfaceVariant = Color(0xFF252F3F),
    onSurfaceVariant = Color(0xFFADB5C5),
    outline = Color(0xFF718095),
    surfaceTint = Polaris,
    surfaceDim = Midnight,
    surfaceBright = Color(0xFF303B4B),
    surfaceContainerLowest = Color(0xFF080C14),
    surfaceContainerLow = Color(0xFF111825),
    surfaceContainer = Color(0xFF151C29),
    surfaceContainerHigh = Color(0xFF202A39),
    surfaceContainerHighest = Color(0xFF293445),
)

private val LightPalette = lightColorScheme(
    // Material primary also colors small text: use Amber Ink for contrast.
    primary = AmberInk,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFFFDDA3),
    onPrimaryContainer = Midnight,
    secondary = Color(0xFF365B70),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFD5EAF7),
    onSecondaryContainer = Midnight,
    tertiary = Color(0xFF62584F),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFEDE0D5),
    onTertiaryContainer = Midnight,
    background = Paper,
    onBackground = Midnight,
    surface = Color.White,
    onSurface = Midnight,
    surfaceVariant = Color(0xFFE8EBEF),
    onSurfaceVariant = Color(0xFF526070),
    outline = Color(0xFF737D8C),
    surfaceTint = AmberInk,
    surfaceDim = Color(0xFFDBDFE4),
    surfaceBright = Color.White,
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF5F6F8),
    surfaceContainer = Color(0xFFEFF1F4),
    surfaceContainerHigh = Color(0xFFE8EBEF),
    surfaceContainerHighest = Color(0xFFE1E5EA),
)

// Pass this to the Connect button's ButtonDefaults.buttonColors.
val UrsoidPrimaryAction = Polaris
val UrsoidOnPrimaryAction = Midnight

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
