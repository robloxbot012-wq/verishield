package com.verishield.app.ui.home

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.OfflineBolt
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.ScreenSearchDesktop
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.verishield.app.R
import com.verishield.app.auth.AuthUiState
import com.verishield.app.data.VeriShieldAppState
import com.verishield.app.model.GuardKind
import com.verishield.app.model.ProtectionActivityItem
import com.verishield.app.ui.theme.HIG_MIN_TOUCH_TARGET
import com.verishield.app.ui.theme.HigCard
import com.verishield.app.ui.theme.HigPillBadge
import com.verishield.app.ui.theme.HigPrimaryButton
import com.verishield.app.ui.theme.HigSectionHeader
import com.verishield.app.ui.theme.LocalHigColors
import com.verishield.app.ui.theme.RiskLevelBadge
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShieldHomeScreen(
    appState: VeriShieldAppState,
    authState: AuthUiState,
    onOpenSettings: () -> Unit,
    onToggleGuard: (GuardKind) -> Unit,
    onCallTrustedFamily: () -> Unit,
    onOpenQuickCheck: () -> Unit,
    onOpenPartnerSetup: () -> Unit,
) {
    val colors = LocalHigColors.current
    val haptic = LocalHapticFeedback.current

    Scaffold(
        containerColor = colors.groupedBackground,
        topBar = {
            CenterAlignedTopAppBar(
                colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                    containerColor = colors.groupedBackground,
                    titleContentColor = colors.labelPrimary,
                ),
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.VerifiedUser,
                            contentDescription = null,
                            tint = colors.greenAccent,
                            modifier = Modifier.size(26.dp),
                        )
                        Text(
                            text = stringResource(R.string.app_name),
                            style = MaterialTheme.typography.titleLarge,
                            color = colors.labelPrimary,
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onOpenSettings()
                        },
                        modifier = Modifier.defaultMinSize(HIG_MIN_TOUCH_TARGET, HIG_MIN_TOUCH_TARGET),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Settings,
                            contentDescription = stringResource(R.string.settings_title),
                            tint = colors.blueAccent,
                            modifier = Modifier.size(28.dp),
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentPadding = PaddingValues(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            // 1. Hero Live Protection Card
            item(key = "hero_card") {
                HeroLiveProtectionCard(
                    appState = appState,
                    authState = authState,
                    onToggleGuard = onToggleGuard,
                    onAccountChipClick = onOpenSettings,
                )
            }

            // 2. Today's Protection Summary (3-card tactile row)
            item(key = "today_summary") {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    HigSectionHeader(
                        title = stringResource(R.string.summary_today_title),
                        modifier = Modifier.semantics { heading() },
                    )
                    TodaySummaryRow(
                        aiFlagged = appState.todayStats.aiFlagged,
                        linksBlocked = appState.todayStats.linksBlocked,
                        callsScreened = appState.todayStats.callsScreened,
                    )
                }
            }

            // 3. Quick Family & Partner Bar
            item(key = "family_partner_bar") {
                QuickFamilyAndPartnerBar(
                    appState = appState,
                    onCallTrustedFamily = onCallTrustedFamily,
                    onOpenQuickCheck = onOpenQuickCheck,
                    onOpenPartnerSetup = onOpenPartnerSetup,
                )
            }

            // 4. Recent Protection Activity Feed
            item(key = "activity_header") {
                HigSectionHeader(
                    title = stringResource(R.string.recent_activity_title),
                    subtitle = "Tap any item for plain-language forensic details",
                    modifier = Modifier.semantics { heading() },
                )
            }

            items(appState.recentActivity, key = { it.id }) { item ->
                ActivityEventCard(item = item)
            }

            item(key = "bottom_spacer") {
                Spacer(modifier = Modifier.height(20.dp))
            }
        }
    }
}

@Composable
private fun HeroLiveProtectionCard(
    appState: VeriShieldAppState,
    authState: AuthUiState,
    onToggleGuard: (GuardKind) -> Unit,
    onAccountChipClick: () -> Unit,
) {
    val colors = LocalHigColors.current
    val pulse = rememberInfiniteTransition(label = "shield_pulse")
    val ringScale by pulse.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.07f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2200),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "ring_scale",
    )

    val isProtected = appState.isAllCoreProtectionActive

    HigCard(
        borderColor = if (isProtected) colors.greenAccent.copy(alpha = 0.45f) else colors.amberAccent,
        contentPadding = PaddingValues(20.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Box(
                modifier = Modifier.size(72.dp),
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    modifier = Modifier
                        .size(72.dp)
                        .scale(if (isProtected) ringScale else 1f)
                        .clip(CircleShape)
                        .background(
                            if (isProtected) colors.greenContainer else colors.amberContainer,
                        ),
                )
                Box(
                    modifier = Modifier
                        .size(54.dp)
                        .clip(CircleShape)
                        .background(
                            if (isProtected) colors.greenAccent else colors.amberAccent,
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = if (isProtected) Icons.Rounded.VerifiedUser else Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(30.dp),
                    )
                }
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = stringResource(R.string.shield_active_title),
                    style = MaterialTheme.typography.headlineMedium,
                    color = colors.labelPrimary,
                )
                HigPillBadge(
                    text = stringResource(R.string.shield_offline_badge),
                    icon = Icons.Rounded.OfflineBolt,
                    containerColor = colors.greenContainer,
                    contentColor = colors.greenOnContainer,
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Signed-in Google Account chip (or calm Guest Offline chip)
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
                .clickable(onClick = onAccountChipClick),
            shape = RoundedCornerShape(14.dp),
            color = colors.secondaryCardBackground,
            border = BorderStroke(1.dp, colors.hairlineBorder),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.AccountCircle,
                    contentDescription = null,
                    tint = if (authState.isSignedIn) colors.blueAccent else colors.labelSecondary,
                    modifier = Modifier.size(24.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                    val session = authState.session
                    if (session != null) {
                        Text(
                            text = session.displayName,
                            style = MaterialTheme.typography.labelLarge,
                            color = colors.labelPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "${session.email ?: "Google Account"} · Offline Cached",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.greenOnContainer,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    } else {
                        Text(
                            text = "Guest Offline Mode · Zero Account Needed",
                            style = MaterialTheme.typography.labelLarge,
                            color = colors.labelPrimary,
                        )
                        Text(
                            text = "Optional Google Sign-In available in Settings",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.labelSecondary,
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // 4 Glanceable Live Guard Status Pills (Screen Shield, Link Guard, Call Shield, Voice Guard)
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                LiveGuardPill(
                    label = stringResource(R.string.guard_screen_shield),
                    icon = Icons.Rounded.ScreenSearchDesktop,
                    active = appState.guards[GuardKind.SCREEN_SHIELD]?.isActive == true,
                    onClick = { onToggleGuard(GuardKind.SCREEN_SHIELD) },
                    modifier = Modifier.weight(1f),
                )
                LiveGuardPill(
                    label = stringResource(R.string.guard_link_guard),
                    icon = Icons.Rounded.LinkOff,
                    active = appState.guards[GuardKind.LINK_GUARD]?.isActive == true,
                    onClick = { onToggleGuard(GuardKind.LINK_GUARD) },
                    modifier = Modifier.weight(1f),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                LiveGuardPill(
                    label = stringResource(R.string.guard_call_shield),
                    icon = Icons.Rounded.Call,
                    active = appState.guards[GuardKind.CALL_SHIELD]?.isActive == true,
                    onClick = { onToggleGuard(GuardKind.CALL_SHIELD) },
                    modifier = Modifier.weight(1f),
                )
                LiveGuardPill(
                    label = stringResource(R.string.guard_voice_guard),
                    icon = Icons.Rounded.GraphicEq,
                    active = appState.guards[GuardKind.VOICE_GUARD]?.isActive == true,
                    onClick = { onToggleGuard(GuardKind.VOICE_GUARD) },
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun LiveGuardPill(
    label: String,
    icon: ImageVector,
    active: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    val haptic = LocalHapticFeedback.current
    Surface(
        modifier = modifier
            .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
            .clickable {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            },
        shape = RoundedCornerShape(16.dp),
        color = if (active) colors.greenContainer else colors.secondaryCardBackground,
        border = BorderStroke(
            width = 1.dp,
            color = if (active) colors.greenAccent.copy(alpha = 0.5f) else colors.hairlineBorder,
        ),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (active) colors.greenOnContainer else colors.labelSecondary,
                modifier = Modifier.size(20.dp),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.labelPrimary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = if (active) "On" else "Paused",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (active) colors.greenOnContainer else colors.labelSecondary,
                )
            }
        }
    }
}

@Composable
private fun TodaySummaryRow(
    aiFlagged: Int,
    linksBlocked: Int,
    callsScreened: Int,
) {
    val colors = LocalHigColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        SummaryMetricTile(
            count = aiFlagged,
            label = stringResource(R.string.summary_ai_flagged),
            icon = Icons.Rounded.Warning,
            accentColor = colors.amberAccent,
            badgeBg = colors.amberContainer,
            modifier = Modifier.weight(1f),
        )
        SummaryMetricTile(
            count = linksBlocked,
            label = stringResource(R.string.summary_links_blocked),
            icon = Icons.Rounded.LinkOff,
            accentColor = colors.redAccent,
            badgeBg = colors.redContainer,
            modifier = Modifier.weight(1f),
        )
        SummaryMetricTile(
            count = callsScreened,
            label = stringResource(R.string.summary_calls_screened),
            icon = Icons.Rounded.Call,
            accentColor = colors.blueAccent,
            badgeBg = colors.blueContainer,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun SummaryMetricTile(
    count: Int,
    label: String,
    icon: ImageVector,
    accentColor: Color,
    badgeBg: Color,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(20.dp),
        color = colors.cardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(badgeBg),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accentColor,
                    modifier = Modifier.size(20.dp),
                )
            }
            Text(
                text = count.toString(),
                style = MaterialTheme.typography.headlineLarge,
                color = colors.labelPrimary,
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = colors.labelSecondary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun QuickFamilyAndPartnerBar(
    appState: VeriShieldAppState,
    onCallTrustedFamily: () -> Unit,
    onOpenQuickCheck: () -> Unit,
    onOpenPartnerSetup: () -> Unit,
) {
    val colors = LocalHigColors.current
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        // Oversized Call Trusted Family Button (>= 60dp)
        HigPrimaryButton(
            text = "${stringResource(R.string.action_call_family)} · ${appState.trustedFamilyContact.displayName}",
            icon = Icons.Rounded.Call,
            containerColor = colors.greenAccent,
            contentColor = Color.White,
            modifier = Modifier.defaultMinSize(minHeight = 62.dp),
            onClick = onCallTrustedFamily,
        )

        // Quick Offline Check tactile card
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
                .clickable(onClick = onOpenQuickCheck),
            shape = RoundedCornerShape(20.dp),
            color = colors.cardBackground,
            border = BorderStroke(1.dp, colors.blueAccent.copy(alpha = 0.35f)),
        ) {
            Row(
                modifier = Modifier.padding(18.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(colors.blueContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        tint = colors.blueAccent,
                        modifier = Modifier.size(26.dp),
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.action_quick_check),
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.labelPrimary,
                    )
                    Text(
                        text = "Inspect any link, photo, phone number, or voice sample 100% offline",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.labelSecondary,
                    )
                }
            }
        }

        // Partner Protection Badge (Offline Bank / Telco / Senior Center QR verification)
        val partner = appState.partnerPass?.takeIf { it.verified }
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
                .clickable(onClick = onOpenPartnerSetup),
            shape = RoundedCornerShape(20.dp),
            color = if (partner != null) colors.greenContainer else colors.cardBackground,
            border = BorderStroke(
                1.dp,
                if (partner != null) colors.greenAccent.copy(alpha = 0.5f) else colors.hairlineBorder,
            ),
        ) {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Icon(
                    imageVector = if (partner != null) Icons.Rounded.CheckCircle else Icons.Rounded.QrCode2,
                    contentDescription = null,
                    tint = if (partner != null) colors.greenOnContainer else colors.blueAccent,
                    modifier = Modifier.size(28.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (partner != null) {
                            "${stringResource(R.string.partner_badge_prefix)}: ${partner.partnerName}"
                        } else {
                            stringResource(R.string.settings_partner_code)
                        },
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.labelPrimary,
                    )
                    Text(
                        text = if (partner != null) {
                            "Offline Ed25519 verified · ${partner.region} (${partner.feedChannel})"
                        } else {
                            "Optional free Bank, Telco, or Senior Center QR badge · 100% offline"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (partner != null) colors.greenOnContainer else colors.labelSecondary,
                    )
                }
            }
        }
    }
}

@Composable
private fun ActivityEventCard(item: ProtectionActivityItem) {
    val colors = LocalHigColors.current
    var expanded by remember(item.id) { mutableStateOf(false) }
    val timeText = remember(item.timestampEpochMs) {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(item.timestampEpochMs))
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
            .clickable { expanded = !expanded },
        shape = RoundedCornerShape(20.dp),
        color = colors.cardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                RiskLevelBadge(item.riskLevel)
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = timeText,
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.labelSecondary,
                    )
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = if (expanded) "Collapse" else "Expand",
                        tint = colors.labelSecondary,
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = item.headline,
                style = MaterialTheme.typography.titleMedium,
                color = colors.labelPrimary,
            )

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = item.sourceLabel,
                style = MaterialTheme.typography.bodyMedium,
                color = colors.labelSecondary,
            )

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 12.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(colors.secondaryCardBackground)
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = item.plainSummary,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.labelPrimary,
                    )
                    Text(
                        text = "Confidence: ${(item.confidence * 100).toInt()}% · Action: ${item.action.wireValue}",
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = colors.blueOnContainer,
                    )
                    item.forensicSignals.forEach { sig ->
                        Text(
                            text = "• ${sig.detail}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.labelSecondary,
                        )
                    }
                }
            }
        }
    }
}
