package com.verishield.app.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.verishield.app.model.RiskLevel

/**
 * Apple HIG calm, high-contrast elderly-first semantic color palette.
 */
object AppleHigPalette {
    // Light mode surfaces
    val SystemGray6Light = Color(0xFFF2F2F7)
    val CardWhiteLight = Color(0xFFFFFFFF)
    val ElevatedSecondaryLight = Color(0xFFF9F9FB)
    val HairlineLight = Color(0xFFE5E5EA)
    val LabelPrimaryLight = Color(0xFF1C1C1E)
    val LabelSecondaryLight = Color(0xFF52525B)

    // Dark mode surfaces
    val SystemBackgroundDark = Color(0xFF000000)
    val CardSurfaceDark = Color(0xFF1C1C1E)
    val ElevatedSecondaryDark = Color(0xFF2C2C2E)
    val HairlineDark = Color(0xFF38383A)
    val LabelPrimaryDark = Color(0xFFFFFFFF)
    val LabelSecondaryDark = Color(0xFFAEAEB2)

    // Apple semantic accent colors (always paired with distinct icons/shapes)
    val AppleGreen = Color(0xFF34C759)
    val AppleGreenDarkText = Color(0xFF166534)
    val AppleGreenTintLight = Color(0xFFE9F9EE)
    val AppleGreenTintDark = Color(0xFF13331F)

    val AppleAmber = Color(0xFFFF9500)
    val AppleAmberDarkText = Color(0xFF92400E)
    val AppleAmberTintLight = Color(0xFFFFF4E5)
    val AppleAmberTintDark = Color(0xFF38260E)

    val AppleRed = Color(0xFFFF3B30)
    val AppleRedDarkText = Color(0xFF991B1B)
    val AppleRedTintLight = Color(0xFFFFECEB)
    val AppleRedTintDark = Color(0xFF3A1514)

    val AppleBlue = Color(0xFF007AFF)
    val AppleBlueDarkText = Color(0xFF004EA8)
    val AppleBlueTintLight = Color(0xFFEBF5FF)
    val AppleBlueTintDark = Color(0xFF102A47)
}

data class HigExtendedColors(
    val groupedBackground: Color,
    val cardBackground: Color,
    val secondaryCardBackground: Color,
    val hairlineBorder: Color,
    val labelPrimary: Color,
    val labelSecondary: Color,
    val greenAccent: Color,
    val greenContainer: Color,
    val greenOnContainer: Color,
    val amberAccent: Color,
    val amberContainer: Color,
    val amberOnContainer: Color,
    val redAccent: Color,
    val redContainer: Color,
    val redOnContainer: Color,
    val blueAccent: Color,
    val blueContainer: Color,
    val blueOnContainer: Color,
)

private val LightHigExtendedColors = HigExtendedColors(
    groupedBackground = AppleHigPalette.SystemGray6Light,
    cardBackground = AppleHigPalette.CardWhiteLight,
    secondaryCardBackground = AppleHigPalette.ElevatedSecondaryLight,
    hairlineBorder = AppleHigPalette.HairlineLight,
    labelPrimary = AppleHigPalette.LabelPrimaryLight,
    labelSecondary = AppleHigPalette.LabelSecondaryLight,
    greenAccent = AppleHigPalette.AppleGreen,
    greenContainer = AppleHigPalette.AppleGreenTintLight,
    greenOnContainer = AppleHigPalette.AppleGreenDarkText,
    amberAccent = AppleHigPalette.AppleAmber,
    amberContainer = AppleHigPalette.AppleAmberTintLight,
    amberOnContainer = AppleHigPalette.AppleAmberDarkText,
    redAccent = AppleHigPalette.AppleRed,
    redContainer = AppleHigPalette.AppleRedTintLight,
    redOnContainer = AppleHigPalette.AppleRedDarkText,
    blueAccent = AppleHigPalette.AppleBlue,
    blueContainer = AppleHigPalette.AppleBlueTintLight,
    blueOnContainer = AppleHigPalette.AppleBlueDarkText,
)

private val DarkHigExtendedColors = HigExtendedColors(
    groupedBackground = AppleHigPalette.SystemBackgroundDark,
    cardBackground = AppleHigPalette.CardSurfaceDark,
    secondaryCardBackground = AppleHigPalette.ElevatedSecondaryDark,
    hairlineBorder = AppleHigPalette.HairlineDark,
    labelPrimary = AppleHigPalette.LabelPrimaryDark,
    labelSecondary = AppleHigPalette.LabelSecondaryDark,
    greenAccent = AppleHigPalette.AppleGreen,
    greenContainer = AppleHigPalette.AppleGreenTintDark,
    greenOnContainer = Color(0xFF86EFAC),
    amberAccent = AppleHigPalette.AppleAmber,
    amberContainer = AppleHigPalette.AppleAmberTintDark,
    amberOnContainer = Color(0xFFFCD34D),
    redAccent = AppleHigPalette.AppleRed,
    redContainer = AppleHigPalette.AppleRedTintDark,
    redOnContainer = Color(0xFFFCA5A5),
    blueAccent = AppleHigPalette.AppleBlue,
    blueContainer = AppleHigPalette.AppleBlueTintDark,
    blueOnContainer = Color(0xFF93C5FD),
)

val LocalHigColors = staticCompositionLocalOf { LightHigExtendedColors }

private val LightMaterialColors = lightColorScheme(
    primary = AppleHigPalette.AppleBlue,
    onPrimary = Color.White,
    secondary = AppleHigPalette.AppleGreen,
    onSecondary = Color.White,
    tertiary = AppleHigPalette.AppleAmber,
    onTertiary = Color.White,
    error = AppleHigPalette.AppleRed,
    onError = Color.White,
    background = AppleHigPalette.SystemGray6Light,
    onBackground = AppleHigPalette.LabelPrimaryLight,
    surface = AppleHigPalette.CardWhiteLight,
    onSurface = AppleHigPalette.LabelPrimaryLight,
    surfaceVariant = AppleHigPalette.ElevatedSecondaryLight,
    onSurfaceVariant = AppleHigPalette.LabelSecondaryLight,
    outline = AppleHigPalette.HairlineLight,
)

private val DarkMaterialColors = darkColorScheme(
    primary = AppleHigPalette.AppleBlue,
    onPrimary = Color.White,
    secondary = AppleHigPalette.AppleGreen,
    onSecondary = Color.Black,
    tertiary = AppleHigPalette.AppleAmber,
    onTertiary = Color.Black,
    error = AppleHigPalette.AppleRed,
    onError = Color.White,
    background = AppleHigPalette.SystemBackgroundDark,
    onBackground = AppleHigPalette.LabelPrimaryDark,
    surface = AppleHigPalette.CardSurfaceDark,
    onSurface = AppleHigPalette.LabelPrimaryDark,
    surfaceVariant = AppleHigPalette.ElevatedSecondaryDark,
    onSurfaceVariant = AppleHigPalette.LabelSecondaryDark,
    outline = AppleHigPalette.HairlineDark,
)

/**
 * Generous elderly-first sp typography scale engineered to remain crisp and uncluttered up to 200% font scale.
 */
val AppleHigTypography = Typography(
    headlineLarge = TextStyle(
        fontSize = 28.sp,
        lineHeight = 34.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = (-0.3).sp,
    ),
    headlineMedium = TextStyle(
        fontSize = 23.sp,
        lineHeight = 29.sp,
        fontWeight = FontWeight.Bold,
    ),
    titleLarge = TextStyle(
        fontSize = 20.sp,
        lineHeight = 26.sp,
        fontWeight = FontWeight.SemiBold,
    ),
    titleMedium = TextStyle(
        fontSize = 18.sp,
        lineHeight = 24.sp,
        fontWeight = FontWeight.SemiBold,
    ),
    bodyLarge = TextStyle(
        fontSize = 17.sp,
        lineHeight = 24.sp,
        fontWeight = FontWeight.Normal,
    ),
    bodyMedium = TextStyle(
        fontSize = 15.sp,
        lineHeight = 21.sp,
        fontWeight = FontWeight.Normal,
    ),
    labelLarge = TextStyle(
        fontSize = 16.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold,
    ),
    labelMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.Medium,
    ),
)

/**
 * Minimum touch target enforced across all interactive controls per elderly-first Apple HIG rules.
 */
val HIG_MIN_TOUCH_TARGET: Dp = 56.dp

@Composable
fun VeriShieldAppleHigTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    isRtlOverride: Boolean? = null,
    content: @Composable () -> Unit,
) {
    val extended = if (darkTheme) DarkHigExtendedColors else LightHigExtendedColors
    val materialScheme = if (darkTheme) DarkMaterialColors else LightMaterialColors
    val currentDir = LocalLayoutDirection.current
    val resolvedDir = when (isRtlOverride) {
        true -> LayoutDirection.Rtl
        false -> LayoutDirection.Ltr
        null -> currentDir
    }

    CompositionLocalProvider(
        LocalHigColors provides extended,
        LocalLayoutDirection provides resolvedDir,
    ) {
        MaterialTheme(
            colorScheme = materialScheme,
            typography = AppleHigTypography,
            content = content,
        )
    }
}

@Composable
fun HigCard(
    modifier: Modifier = Modifier,
    containerColor: Color = LocalHigColors.current.cardBackground,
    borderColor: Color = LocalHigColors.current.hairlineBorder,
    contentPadding: PaddingValues = PaddingValues(18.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
        shadowElevation = 0.dp,
    ) {
        Column(
            modifier = Modifier.padding(contentPadding),
            content = content,
        )
    }
}

@Composable
fun HigPillBadge(
    text: String,
    icon: ImageVector,
    containerColor: Color,
    contentColor: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        color = containerColor,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = contentColor,
                modifier = Modifier.size(16.dp),
            )
            Text(
                text = text,
                style = MaterialTheme.typography.labelMedium,
                color = contentColor,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
fun HigPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    containerColor: Color = LocalHigColors.current.blueAccent,
    contentColor: Color = Color.White,
    enabled: Boolean = true,
) {
    val haptic = LocalHapticFeedback.current
    Button(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            onClick()
        },
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minWidth = HIG_MIN_TOUCH_TARGET, minHeight = HIG_MIN_TOUCH_TARGET),
        shape = RoundedCornerShape(16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = containerColor,
            contentColor = contentColor,
        ),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 14.dp),
    ) {
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(22.dp),
            )
            Spacer(modifier = Modifier.width(10.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
fun HigSecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
) {
    val colors = LocalHigColors.current
    val haptic = LocalHapticFeedback.current
    OutlinedButton(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        enabled = enabled,
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minWidth = HIG_MIN_TOUCH_TARGET, minHeight = HIG_MIN_TOUCH_TARGET),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, colors.hairlineBorder),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = colors.secondaryCardBackground,
            contentColor = colors.labelPrimary,
        ),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 14.dp),
    ) {
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
            )
            Spacer(modifier = Modifier.width(10.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
fun HigSectionHeader(
    title: String,
    subtitle: String? = null,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleLarge,
            color = colors.labelPrimary,
        )
        if (!subtitle.isNullOrBlank()) {
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = colors.labelSecondary,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}

@Composable
fun RiskLevelBadge(riskLevel: RiskLevel, modifier: Modifier = Modifier) {
    val colors = LocalHigColors.current
    val (label, icon, bg, fg) = when (riskLevel) {
        RiskLevel.SAFE -> Quad("Safe", Icons.Rounded.CheckCircle, colors.greenContainer, colors.greenOnContainer)
        RiskLevel.CAUTION -> Quad("Caution", Icons.Rounded.Info, colors.amberContainer, colors.amberOnContainer)
        RiskLevel.LIKELY_AI -> Quad("Likely AI", Icons.Rounded.Warning, colors.amberContainer, colors.amberOnContainer)
        RiskLevel.VERIFIED_AI -> Quad("Verified AI", Icons.Rounded.Warning, colors.redContainer, colors.redOnContainer)
        RiskLevel.HIGH_RISK_SCAM -> Quad("High-Risk Scam", Icons.Rounded.GppBad, colors.redContainer, colors.redOnContainer)
    }
    HigPillBadge(
        text = label,
        icon = icon,
        containerColor = bg,
        contentColor = fg,
        modifier = modifier,
    )
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
