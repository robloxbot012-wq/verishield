package com.verishield.app.ui.stats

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
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Assessment
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.Forum
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.PlayCircle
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.verishield.app.R
import com.verishield.app.data.VeriShieldAppState
import com.verishield.app.model.AppSourceStat
import com.verishield.app.model.DailyActivityBar
import com.verishield.app.model.StatisticsSnapshot
import com.verishield.app.model.StatsTimeframe
import com.verishield.app.ui.theme.HIG_MIN_TOUCH_TARGET
import com.verishield.app.ui.theme.HigCard
import com.verishield.app.ui.theme.HigExtendedColors
import com.verishield.app.ui.theme.HigSectionHeader
import com.verishield.app.ui.theme.LocalHigColors
import java.text.NumberFormat
import java.util.Locale

private val HERO_STAT_BOX_HEIGHT = 136.dp

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StatisticsScreen(
    appState: VeriShieldAppState,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    var selectedTimeframe by rememberSaveable { mutableStateOf(StatsTimeframe.TODAY) }
    val snapshot = appState.snapshotFor(selectedTimeframe)
    val dynamicSources = appState.sourceBreakdownFor(selectedTimeframe)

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
                        imageVector = Icons.Rounded.Assessment,
                        contentDescription = null,
                        tint = colors.blueAccent,
                        modifier = Modifier.size(26.dp),
                    )
                    Text(
                        text = stringResource(R.string.tab_statistics),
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
            // 1. Timeframe Selector (Today / This Week / All-Time)
            item(key = "timeframe_selector") {
                TimeframeSegmentedControl(
                    selected = selectedTimeframe,
                    onSelect = { selectedTimeframe = it },
                )
            }

            // 2. Hero Metrics Grid (4 strictly identical 136.dp × equal-width 2×2 boxes)
            item(key = "hero_metrics") {
                HeroStatisticsGrid(
                    timeframe = selectedTimeframe,
                    snapshot = snapshot,
                )
            }

            // 3. 7-Day Protection Activity Bar Chart
            item(key = "seven_day_chart") {
                SevenDayActivityChartCard(bars = appState.weeklyActivity)
            }

            // 4. 100% Dynamic Protection by Source Breakdown
            item(key = "app_source_header") {
                HigSectionHeader(
                    title = "Protection by Source",
                    subtitle = "Automatically grouped by whichever browser, email, social, or call app threats appeared in",
                    modifier = Modifier.semantics { heading() },
                )
            }

            item(key = "app_source_cards") {
                DynamicSourceBreakdownSection(sources = dynamicSources)
            }

            item(key = "stats_bottom_spacer") {
                Spacer(modifier = Modifier.height(20.dp))
            }
        }
    }
}

@Composable
private fun TimeframeSegmentedControl(
    selected: StatsTimeframe,
    onSelect: (StatsTimeframe) -> Unit,
) {
    val colors = LocalHigColors.current
    val haptic = LocalHapticFeedback.current

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = colors.cardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            StatsTimeframe.entries.forEach { timeframe ->
                val isSelected = timeframe == selected
                Surface(
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
                        .clickable {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onSelect(timeframe)
                        },
                    shape = RoundedCornerShape(14.dp),
                    color = if (isSelected) colors.blueAccent else Color.Transparent,
                ) {
                    Box(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 12.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = timeframe.label,
                            style = MaterialTheme.typography.labelLarge,
                            color = if (isSelected) Color.White else colors.labelPrimary,
                            textAlign = TextAlign.Center,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun HeroStatisticsGrid(
    timeframe: StatsTimeframe,
    snapshot: StatisticsSnapshot,
) {
    val colors = LocalHigColors.current
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        HigSectionHeader(
            title = "Blocked · ${timeframe.label}",
            subtitle = "${snapshot.totalThreatsIntercepted} total threats stopped locally on your phone",
            modifier = Modifier.semantics { heading() },
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            HeroStatTile(
                count = snapshot.aiContentFlagged,
                label = stringResource(R.string.summary_ai_flagged),
                icon = Icons.Rounded.Warning,
                accentColor = colors.amberAccent,
                badgeBg = colors.amberContainer,
                modifier = Modifier
                    .weight(1f)
                    .height(HERO_STAT_BOX_HEIGHT),
            )
            HeroStatTile(
                count = snapshot.phishingSitesBlocked,
                label = stringResource(R.string.stats_phishing_blocked),
                icon = Icons.Rounded.GppBad,
                accentColor = colors.redAccent,
                badgeBg = colors.redContainer,
                modifier = Modifier
                    .weight(1f)
                    .height(HERO_STAT_BOX_HEIGHT),
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            HeroStatTile(
                count = snapshot.aiAdLinksBlocked,
                label = "AI Ad Links Blocked",
                icon = Icons.Rounded.LinkOff,
                accentColor = colors.blueAccent,
                badgeBg = colors.blueContainer,
                modifier = Modifier
                    .weight(1f)
                    .height(HERO_STAT_BOX_HEIGHT),
            )
            HeroStatTile(
                count = snapshot.scamCallsAndVoicesBlocked,
                label = "Scam Calls Blocked",
                icon = Icons.Rounded.Call,
                accentColor = colors.greenAccent,
                badgeBg = colors.greenContainer,
                modifier = Modifier
                    .weight(1f)
                    .height(HERO_STAT_BOX_HEIGHT),
            )
        }
    }
}

@Composable
private fun HeroStatTile(
    count: Int,
    label: String,
    icon: ImageVector,
    accentColor: Color,
    badgeBg: Color,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    Surface(
        modifier = modifier.height(HERO_STAT_BOX_HEIGHT),
        shape = RoundedCornerShape(22.dp),
        color = colors.cardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(14.dp),
            verticalArrangement = Arrangement.SpaceBetween,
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
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = NumberFormat.getIntegerInstance(Locale.US).format(count),
                    style = MaterialTheme.typography.headlineLarge.copy(
                        fontSize = 26.sp,
                        lineHeight = 30.sp,
                    ),
                    color = colors.labelPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelLarge.copy(
                        fontSize = 14.sp,
                        lineHeight = 17.sp,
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
private fun SevenDayActivityChartCard(bars: List<DailyActivityBar>) {
    val colors = LocalHigColors.current
    val maxTotal = (bars.maxOfOrNull { it.total } ?: 1).coerceAtLeast(1)

    HigCard {
        HigSectionHeader(
            title = "7-Day Protection Activity",
            subtitle = "Daily AI ads, phishing sites & scam calls stopped offline",
            modifier = Modifier.semantics { heading() },
        )

        Spacer(modifier = Modifier.height(16.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(176.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Bottom,
        ) {
            bars.forEach { bar ->
                val ratio = (bar.total.toFloat() / maxTotal.toFloat()).coerceIn(0.12f, 1f)
                val isToday = bar.dayLabel == "Today"
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Bottom,
                ) {
                    Text(
                        text = bar.total.toString(),
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontSize = 13.sp,
                            fontWeight = if (isToday) FontWeight.Bold else FontWeight.SemiBold,
                        ),
                        color = if (isToday) colors.blueAccent else colors.labelPrimary,
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Box(
                        modifier = Modifier
                            .width(26.dp)
                            .weight(1f),
                        contentAlignment = Alignment.BottomCenter,
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .fillMaxHeight(fraction = ratio)
                                .clip(RoundedCornerShape(topStart = 10.dp, topEnd = 10.dp, bottomStart = 4.dp, bottomEnd = 4.dp))
                                .background(
                                    if (isToday) colors.blueAccent else colors.blueAccent.copy(alpha = 0.55f),
                                ),
                        ) {
                            // Semantic phishing highlight cap at top of bar when phishing was blocked
                            if (bar.phishingBlocked > 0 && bar.total > 0) {
                                val phishingFraction = (bar.phishingBlocked.toFloat() / bar.total.toFloat())
                                    .coerceIn(0.22f, 0.55f)
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .fillMaxHeight(fraction = phishingFraction)
                                        .align(Alignment.TopCenter)
                                        .background(colors.redAccent),
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = bar.dayLabel,
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontSize = 13.sp,
                            fontWeight = if (isToday) FontWeight.Bold else FontWeight.Medium,
                        ),
                        color = if (isToday) colors.labelPrimary else colors.labelSecondary,
                        maxLines = 1,
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ChartLegendItem(color = colors.redAccent, label = "Phishing Sites")
            ChartLegendItem(color = colors.blueAccent, label = "AI Content, Ads & Calls")
        }
    }
}

@Composable
private fun ChartLegendItem(color: Color, label: String) {
    val colors = LocalHigColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(
            modifier = Modifier
                .size(12.dp)
                .clip(CircleShape)
                .background(color),
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium.copy(fontSize = 13.sp),
            color = colors.labelSecondary,
        )
    }
}

@Composable
private fun DynamicSourceBreakdownSection(sources: List<AppSourceStat>) {
    val colors = LocalHigColors.current
    if (sources.isEmpty()) {
        HigCard {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(colors.greenContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.VerifiedUser,
                        contentDescription = null,
                        tint = colors.greenAccent,
                        modifier = Modifier.size(24.dp),
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "No Threats Recorded Yet",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.labelPrimary,
                    )
                    Text(
                        text = "VeriShield automatically groups threats by whichever app they occur in — Chrome, Edge, Bing, Gmail, Outlook, YouTube, Instagram, Phone Calls, or any installed app.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.labelSecondary,
                    )
                }
            }
        }
        return
    }

    val maxSourceTotal = sources.maxOfOrNull { it.totalBlocked }?.coerceAtLeast(1) ?: 1
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        sources.forEach { stat ->
            DynamicAppSourceCard(stat = stat, maxTotal = maxSourceTotal)
        }
    }
}

private data class SourceVisualStyle(
    val icon: ImageVector,
    val accent: Color,
    val tint: Color,
)

private fun resolveSourceVisual(sourceName: String, colors: HigExtendedColors): SourceVisualStyle {
    val lower = sourceName.lowercase(Locale.US)
    return when {
        listOf("phone", "call", "voice", "dialer").any { lower.contains(it) } ->
            SourceVisualStyle(Icons.Rounded.Call, colors.greenAccent, colors.greenContainer)

        listOf("gmail", "outlook", "mail", "yahoo", "proton", "thunderbird", "spark").any { lower.contains(it) } ->
            SourceVisualStyle(Icons.Rounded.Email, colors.blueAccent, colors.blueContainer)

        listOf("chrome", "edge", "bing", "safari", "firefox", "brave", "opera", "duckduckgo", "internet", "vivaldi", "browser", "web")
            .any { lower.contains(it) } ->
            SourceVisualStyle(Icons.Rounded.Language, colors.blueAccent, colors.blueContainer)

        listOf("youtube", "tiktok", "vimeo", "video").any { lower.contains(it) } ->
            SourceVisualStyle(Icons.Rounded.PlayCircle, colors.redAccent, colors.redContainer)

        listOf("instagram", "whatsapp", "telegram", "line", "wechat", "facebook", "messenger", "reddit", "linkedin")
            .any { lower.contains(it) } ->
            SourceVisualStyle(Icons.Rounded.Forum, colors.amberAccent, colors.amberContainer)

        else ->
            SourceVisualStyle(Icons.Rounded.Apps, colors.blueAccent, colors.blueContainer)
    }
}

@Composable
private fun DynamicAppSourceCard(
    stat: AppSourceStat,
    maxTotal: Int,
) {
    val colors = LocalHigColors.current
    val visual = resolveSourceVisual(stat.sourceName, colors)

    val detailParts = buildList {
        if (stat.phishingBlocked > 0) add("${stat.phishingBlocked} phishing")
        if (stat.aiFlagged > 0) add("${stat.aiFlagged} AI flagged")
        if (stat.aiAdLinksBlocked > 0) add("${stat.aiAdLinksBlocked} AI ads")
        if (stat.scamCallsBlocked > 0) add("${stat.scamCallsBlocked} scam calls & voices")
    }
    val detailText = if (detailParts.isEmpty()) "Protected offline" else detailParts.joinToString(" · ")
    val barFraction = (stat.totalBlocked.toFloat() / maxTotal.toFloat()).coerceIn(0.08f, 1f)

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = colors.cardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(visual.tint),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = visual.icon,
                        contentDescription = null,
                        tint = visual.accent,
                        modifier = Modifier.size(24.dp),
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stat.sourceName,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.labelPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = detailText,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.labelSecondary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text(
                    text = stat.totalBlocked.toString(),
                    style = MaterialTheme.typography.headlineMedium,
                    color = colors.labelPrimary,
                )
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(8.dp)
                    .clip(RoundedCornerShape(999.dp))
                    .background(colors.secondaryCardBackground),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(fraction = barFraction)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(999.dp))
                        .background(visual.accent),
                )
            }
        }
    }
}
