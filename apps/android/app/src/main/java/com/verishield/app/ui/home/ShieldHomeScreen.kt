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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.OfflineBolt
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.unit.sp
import com.verishield.app.R
import com.verishield.app.auth.AuthUiState
import com.verishield.app.data.VeriShieldAppState
import com.verishield.app.model.GuardKind
import com.verishield.app.model.ProtectionActivityItem
import com.verishield.app.ui.theme.HIG_MIN_TOUCH_TARGET
import com.verishield.app.ui.theme.HigCard
import com.verishield.app.ui.theme.HigPillBadge
import com.verishield.app.ui.theme.HigSectionHeader
import com.verishield.app.ui.theme.LocalHigColors
import com.verishield.app.ui.theme.RiskLevelBadge
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val LIVE_GUARD_TILE_HEIGHT = 88.dp
private val TODAY_SUMMARY_TILE_HEIGHT = 116.dp

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShieldHomeScreen(
    appState: VeriShieldAppState,
    authState: AuthUiState,
    onOpenSettings: () -> Unit,
    onToggleGuard: (GuardKind) -> Unit,
    onOpenPartnerSetup: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.groupedBackground),
    ) {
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
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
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

            // 2. Today's Protection Summary (3 uniform fixed-height boxes)
            item(key = "today_summary") {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    HigSectionHeader(
                        title = stringResource(R.string.summary_today_title),
                        modifier = Modifier.semantics { heading() },
                    )
                    TodaySummaryRow(
                        aiFlagged = appState.todayStats.aiFlagged,
                        linksBlocked = appState.todayStats.linksBlocked + appState.todayStats.phishingBlocked,
                        callsScreened = appState.todayStats.callsScreened,
                    )
                }
            }

            // 3. Partner Protection Badge
            item(key = "partner_bar") {
                PartnerProtectionCard(
                    appState = appState,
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
    val webGuardActive = appState.guards[GuardKind.LINK_GUARD]?.isActive == true
    val emailAppsActive = appState.guards[GuardKind.SCREEN_SHIELD]?.isActive == true
    val callShieldActive = appState.guards[GuardKind.CALL_SHIELD]?.isActive == true
    val voiceGuardActive = appState.voiceGuardEnabled && (appState.guards[GuardKind.VOICE_GUARD]?.isActive != false)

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

        // 4 Uniform Fixed-Size Live Guard Tiles (2×2 grid, exact 88.dp height & equal weight(1f) width)
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                LiveGuardPill(
                    title = "Web & Browsers",
                    subtitle = "Chrome, Edge, Bing, Safari",
                    icon = Icons.Rounded.Language,
                    active = webGuardActive,
                    onClick = { onToggleGuard(GuardKind.LINK_GUARD) },
                    modifier = Modifier
                        .weight(1f)
                        .height(LIVE_GUARD_TILE_HEIGHT),
                )
                LiveGuardPill(
                    title = "Email & Apps",
                    subtitle = "Gmail, Mail & All Apps",
                    icon = Icons.Rounded.Email,
                    active = emailAppsActive,
                    onClick = { onToggleGuard(GuardKind.SCREEN_SHIELD) },
                    modifier = Modifier
                        .weight(1f)
                        .height(LIVE_GUARD_TILE_HEIGHT),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                LiveGuardPill(
                    title = stringResource(R.string.guard_call_shield),
                    subtitle = "Pre-Ring Offline",
                    icon = Icons.Rounded.Call,
                    active = callShieldActive,
                    onClick = { onToggleGuard(GuardKind.CALL_SHIELD) },
                    modifier = Modifier
                        .weight(1f)
                        .height(LIVE_GUARD_TILE_HEIGHT),
                )
                LiveGuardPill(
                    title = stringResource(R.string.guard_voice_guard),
                    subtitle = if (voiceGuardActive) "Active Offline" else "Paused",
                    icon = Icons.Rounded.GraphicEq,
                    active = voiceGuardActive,
                    onClick = { onToggleGuard(GuardKind.VOICE_GUARD) },
                    modifier = Modifier
                        .weight(1f)
                        .height(LIVE_GUARD_TILE_HEIGHT),
                )
            }
        }
    }
}

@Composable
private fun LiveGuardPill(
    title: String,
    subtitle: String,
    icon: ImageVector,
    active: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    val haptic = LocalHapticFeedback.current
    Surface(
        modifier = modifier
            .height(LIVE_GUARD_TILE_HEIGHT)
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
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 12.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (active) colors.greenOnContainer else colors.labelSecondary,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = if (active) "Active" else "Paused",
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontSize = 11.sp,
                        lineHeight = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    color = if (active) colors.greenOnContainer else colors.labelSecondary,
                    maxLines = 1,
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelLarge.copy(
                        fontSize = 14.sp,
                        lineHeight = 17.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    color = colors.labelPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium.copy(
                        fontSize = 11.sp,
                        lineHeight = 14.sp,
                    ),
                    color = if (active) colors.greenOnContainer.copy(alpha = 0.9f) else colors.labelSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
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
            modifier = Modifier
                .weight(1f)
                .height(TODAY_SUMMARY_TILE_HEIGHT),
        )
        SummaryMetricTile(
            count = linksBlocked,
            label = stringResource(R.string.summary_links_blocked),
            icon = Icons.Rounded.LinkOff,
            accentColor = colors.redAccent,
            badgeBg = colors.redContainer,
            modifier = Modifier
                .weight(1f)
                .height(TODAY_SUMMARY_TILE_HEIGHT),
        )
        SummaryMetricTile(
            count = callsScreened,
            label = stringResource(R.string.summary_calls_screened),
            icon = Icons.Rounded.Call,
            accentColor = colors.blueAccent,
            badgeBg = colors.blueContainer,
            modifier = Modifier
                .weight(1f)
                .height(TODAY_SUMMARY_TILE_HEIGHT),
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
        modifier = modifier.height(TODAY_SUMMARY_TILE_HEIGHT),
        shape = RoundedCornerShape(20.dp),
        color = colors.cardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(CircleShape)
                    .background(badgeBg),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accentColor,
                    modifier = Modifier.size(18.dp),
                )
            }
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = count.toString(),
                    style = MaterialTheme.typography.headlineLarge.copy(
                        fontSize = 24.sp,
                        lineHeight = 28.sp,
                    ),
                    color = colors.labelPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontSize = 12.sp,
                        lineHeight = 15.sp,
                    ),
                    color = colors.labelSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun PartnerProtectionCard(
    appState: VeriShieldAppState,
    onOpenPartnerSetup: () -> Unit,
) {
    val colors = LocalHigColors.current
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
