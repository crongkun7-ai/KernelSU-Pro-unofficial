package me.weishu.kernelsu.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.core.view.WindowInsetsControllerCompat
import com.materialkolor.dynamiccolor.ColorSpec
import me.weishu.kernelsu.ui.webui.MonetColorsProvider
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.Colors
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeColorSpec
import top.yukonga.miuix.kmp.theme.ThemeController
import top.yukonga.miuix.kmp.theme.ThemePaletteStyle

@Composable
fun MiuixKernelSUTheme(
    appSettings: AppSettings,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val systemDarkTheme = isSystemInDarkTheme()
    val darkTheme = appSettings.colorMode.isDark || (appSettings.colorMode.isSystem && systemDarkTheme)
    val controller = rememberMiuixThemeController(appSettings, darkTheme)

    MiuixTheme(
        controller = controller,
        content = {
            LaunchedEffect(darkTheme) {
                val window = (context as? Activity)?.window ?: return@LaunchedEffect
                WindowInsetsControllerCompat(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !darkTheme
                    isAppearanceLightNavigationBars = !darkTheme
                }
            }
            val colors = MiuixTheme.colorScheme
            // KernelSU Pro: global purple-blue glass over user background; no stock gray/black surfaces.
            MiuixTheme(colors = colors.withProGlass()) {
                MonetColorsProvider.UpdateCss()
                content()
            }
        }
    )
}

@Composable
internal fun rememberMiuixThemeController(appSettings: AppSettings, darkTheme: Boolean): ThemeController {
    val context = LocalContext.current
    val seed = when {
        appSettings.keyColor != 0 -> Color(appSettings.keyColor)
        appSettings.colorMode.isMonet ->
            (if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)).primary
        else -> null
    }
    return remember(appSettings, darkTheme, seed) {
        ThemeController(
            colorSchemeMode = when (appSettings.colorMode) {
                ColorMode.SYSTEM -> ColorSchemeMode.System
                ColorMode.LIGHT -> ColorSchemeMode.Light
                ColorMode.DARK -> ColorSchemeMode.Dark
                ColorMode.MONET_SYSTEM -> ColorSchemeMode.MonetSystem
                ColorMode.MONET_LIGHT -> ColorSchemeMode.MonetLight
                ColorMode.MONET_DARK, ColorMode.DARK_AMOLED -> ColorSchemeMode.MonetDark
            },
            keyColor = seed,
            isDark = darkTheme,
            paletteStyle = ThemePaletteStyle.valueOf(appSettings.paletteStyle.name),
            colorSpec = if (appSettings.colorSpec.effectiveFor(appSettings.paletteStyle) == ColorSpec.SpecVersion.SPEC_2025) {
                ThemeColorSpec.Spec2025
            } else {
                ThemeColorSpec.Spec2021
            },
        )
    }
}

internal fun Colors.withPureBlackBackground(): Colors = copy(background = Color.Black, surface = Color.Black)

/** Pro glass palette: transparent page background (user image shows through),
 *  translucent purple containers for cards/bars/dialogs/buttons, white text. */
internal fun Colors.withProGlass(): Colors = copy(
    primary = Color(0xFF7C4DFF),
    onPrimary = Color.White,
    primaryVariant = Color(0xFF5E35B1),
    onPrimaryVariant = Color.White,
    primaryContainer = Color(0xCC4A2A8F),
    onPrimaryContainer = Color.White,
    secondary = Color(0xFF3D6BFF),
    onSecondary = Color.White,
    secondaryContainer = Color(0xD92A1650),
    onSecondaryContainer = Color.White,
    secondaryContainerVariant = Color(0xA64A2A8F),
    onSecondaryContainerVariant = Color.White,
    tertiaryContainer = Color(0xD92A1650),
    onTertiaryContainer = Color.White,
    tertiaryContainerVariant = Color(0xA64A2A8F),
    background = Color.Transparent,
    onBackground = Color.White,
    onBackgroundVariant = Color(0xFFD8CCFF),
    surface = Color.Transparent,
    onSurface = Color.White,
    surfaceVariant = Color(0xA64A2A8F),
    onSurfaceSecondary = Color(0xFFD8CCFF),
    onSurfaceVariantSummary = Color(0xFFD8CCFF),
    onSurfaceVariantActions = Color(0xFFB39DDB),
    surfaceContainer = Color(0xD92A1650),
    onSurfaceContainer = Color.White,
    onSurfaceContainerVariant = Color(0xFFD8CCFF),
    surfaceContainerHigh = Color(0xE62A1650),
    onSurfaceContainerHigh = Color.White,
    surfaceContainerHighest = Color(0xF2241047),
    onSurfaceContainerHighest = Color.White,
    outline = Color(0x80D1C4E9),
    dividerLine = Color(0x40B39DDB),
    disabledPrimary = Color(0x667C4DFF),
    disabledOnPrimary = Color(0xB3FFFFFF),
    disabledPrimaryButton = Color(0x664A2A8F),
    disabledOnPrimaryButton = Color(0xB3FFFFFF),
    disabledSecondary = Color(0xA64A2A8F),
    disabledOnSecondary = Color(0xB3FFFFFF),
    disabledSecondaryVariant = Color(0xA64A2A8F),
    disabledOnSecondaryVariant = Color(0xB3FFFFFF),
    disabledOnSurface = Color(0x8CFFFFFF),
    sliderBackground = Color(0x665E35B1),
)
