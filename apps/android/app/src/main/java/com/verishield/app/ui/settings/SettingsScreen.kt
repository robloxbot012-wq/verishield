package com.verishield.app.ui.settings

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Assessment
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.OfflineBolt
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Translate
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.verishield.app.R
import com.verishield.app.auth.AuthUiState
import com.verishield.app.data.VeriShieldAppState
import com.verishield.app.model.DeviceCapabilities
import com.verishield.app.model.DeviceTier
import com.verishield.app.model.EngineSelectionMode
import com.verishield.app.model.LanguageOption
import com.verishield.app.model.StatsTimeframe
import com.verishield.app.ui.theme.HIG_MIN_TOUCH_TARGET
import com.verishield.app.ui.theme.HigCard
import com.verishield.app.ui.theme.HigPillBadge
import com.verishield.app.ui.theme.HigPrimaryButton
import com.verishield.app.ui.theme.HigSecondaryButton
import com.verishield.app.ui.theme.HigSectionHeader
import com.verishield.app.ui.theme.LocalHigColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    appState: VeriShieldAppState,
    authState: AuthUiState,
    currentLanguage: LanguageOption?,
    totalLanguageCount: Int,
    impactSummaryJson: String,
    partnerFeedback: String?,
    onContinueWithGoogle: () -> Unit,
    onSignOut: () -> Unit,
    onOpenLanguagePicker: () -> Unit,
    onVerifyPartnerCode: (String) -> Unit,
    onVerifySamplePartnerQr: () -> Unit,
    onClearPartnerPass: () -> Unit,
    onSelectEngineMode: (EngineSelectionMode) -> Unit,
    onToggleTelemetryOptIn: (Boolean) -> Unit,
    onRequestScreenShieldPermission: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    val context = LocalContext.current
    var partnerInput by remember { mutableStateOf("") }
    var showImpactJson by remember { mutableStateOf(false) }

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
                        imageVector = Icons.Rounded.Settings,
                        contentDescription = null,
                        tint = colors.blueAccent,
                        modifier = Modifier.size(26.dp),
                    )
                    Text(
                        text = stringResource(R.string.settings_title),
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
            // 1. Google Account Sign-In Card (Active Phase 1 + Phase 2 note)
            item(key = "google_account") {
                GoogleAccountSectionCard(
                    authState = authState,
                    onContinueWithGoogle = onContinueWithGoogle,
                    onSignOut = onSignOut,
                )
            }

            // 2. 125-Language Offline Picker
            item(key = "language_picker") {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
                        .clickable(onClick = onOpenLanguagePicker),
                    shape = RoundedCornerShape(22.dp),
                    color = colors.cardBackground,
                    border = BorderStroke(1.dp, colors.hairlineBorder),
                ) {
                    Row(
                        modifier = Modifier.padding(18.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(46.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(colors.blueContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Translate,
                                contentDescription = null,
                                tint = colors.blueAccent,
                            )
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.settings_language),
                                style = MaterialTheme.typography.titleMedium,
                                color = colors.labelPrimary,
                            )
                            Text(
                                text = "${currentLanguage?.nameNative ?: "English"} · $totalLanguageCount offline languages",
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.labelSecondary,
                            )
                        }
                        Icon(
                            imageVector = Icons.Rounded.ChevronRight,
                            contentDescription = null,
                            tint = colors.labelSecondary,
                        )
                    }
                }
            }

            // 3. AI Protection Engine: Auto-Detected Specs + Auto Mode vs. Manual Mode + Integrated Llama 3.2 1B
            item(key = "device_tier") {
                AiEngineModeCard(
                    appState = appState,
                    onSelectEngineMode = onSelectEngineMode,
                )
            }

            // 4. Offline Partner Protection Code / QR Activation
            item(key = "partner_activation") {
                HigCard {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.QrCode2, contentDescription = null, tint = colors.blueAccent)
                        Text(
                            text = stringResource(R.string.settings_partner_code),
                            style = MaterialTheme.typography.titleLarge,
                            color = colors.labelPrimary,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Activate an ad-free Bank, Telco, or Senior Center certificate (VS-PARTNER-V1...) completely offline with Ed25519 verification.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.labelSecondary,
                    )

                    val activePartner = appState.partnerPass?.takeIf { it.verified }
                    if (activePartner != null) {
                        Spacer(Modifier.height(12.dp))
                        HigPillBadge(
                            text = "${stringResource(R.string.partner_badge_prefix)}: ${activePartner.partnerName}",
                            icon = Icons.Rounded.CheckCircle,
                            containerColor = colors.greenContainer,
                            contentColor = colors.greenOnContainer,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Channel: ${activePartner.feedChannel} · Region: ${activePartner.region}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.labelSecondary,
                        )
                        Spacer(Modifier.height(10.dp))
                        HigSecondaryButton(
                            text = "Remove Partner Badge",
                            onClick = onClearPartnerPass,
                        )
                    } else {
                        Spacer(Modifier.height(12.dp))
                        OutlinedTextField(
                            value = partnerInput,
                            onValueChange = { partnerInput = it },
                            label = { Text("VS-PARTNER-V1.<payload>.<signature>") },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                        )
                        Spacer(Modifier.height(10.dp))
                        HigPrimaryButton(
                            text = "Verify Partner Code Offline",
                            icon = Icons.Rounded.QrCode2,
                            enabled = partnerInput.isNotBlank(),
                            onClick = { onVerifyPartnerCode(partnerInput) },
                        )
                        Spacer(Modifier.height(8.dp))
                        HigSecondaryButton(
                            text = "Verify Sample HK Bank / Senior Center QR",
                            onClick = onVerifySamplePartnerQr,
                        )
                    }

                    if (!partnerFeedback.isNullOrBlank()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = partnerFeedback,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.blueOnContainer,
                        )
                    }
                }
            }

            // 5. Opt-In Anonymous Scam Protection Sharing (Default OFF) & Zero-PII Protection Impact Summary
            item(key = "telemetry_and_impact") {
                val allTime = appState.snapshotFor(StatsTimeframe.ALL_TIME)
                HigCard {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                            Text(
                                text = stringResource(R.string.settings_telemetry),
                                style = MaterialTheme.typography.titleMedium,
                                color = colors.labelPrimary,
                            )
                            Text(
                                text = "Default OFF. Shares only daily-salted SHA-256 scam indicators — ZERO phone numbers, URLs, photos, audio, or personal data.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.labelSecondary,
                            )
                        }
                        Switch(
                            checked = appState.optInTelemetryEnabled,
                            onCheckedChange = onToggleTelemetryOptIn,
                        )
                    }

                    Spacer(Modifier.height(16.dp))

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.Assessment, contentDescription = null, tint = colors.blueAccent)
                        Text(
                            text = stringResource(R.string.settings_impact),
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.labelPrimary,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Anonymized zero-PII protection report · ${allTime.totalThreatsIntercepted} total threats stopped locally on device.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.labelSecondary,
                    )
                    Spacer(Modifier.height(10.dp))
                    HigSecondaryButton(
                        text = if (showImpactJson) "Hide Impact Export Preview" else "Preview Zero-PII Impact Export",
                        onClick = { showImpactJson = !showImpactJson },
                    )
                    if (showImpactJson) {
                        Spacer(Modifier.height(10.dp))
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.secondaryCardBackground,
                            border = BorderStroke(1.dp, colors.hairlineBorder),
                        ) {
                            Text(
                                text = impactSummaryJson,
                                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                color = colors.labelPrimary,
                                modifier = Modifier.padding(12.dp),
                            )
                        }
                    }
                }
            }

            // 6. Permissions & Background Shield Setup Checklist
            item(key = "permissions_checklist") {
                PermissionsChecklistCard(
                    context = context,
                    onRequestScreenShieldPermission = onRequestScreenShieldPermission,
                )
            }

            item(key = "settings_bottom_spacer") {
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}

@Composable
private fun AiEngineModeCard(
    appState: VeriShieldAppState,
    onSelectEngineMode: (EngineSelectionMode) -> Unit,
) {
    val colors = LocalHigColors.current
    val haptic = LocalHapticFeedback.current
    val caps = appState.deviceCapabilities
    val activeTier = appState.activeDeviceTier
    val model = appState.offlineModelStatus
    val isManualMode = caps.engineMode.isManual

    HigCard {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(Icons.Rounded.Memory, contentDescription = null, tint = colors.blueAccent)
            Text(
                text = stringResource(R.string.settings_device_tier),
                style = MaterialTheme.typography.titleLarge,
                color = colors.labelPrimary,
            )
        }

        Spacer(Modifier.height(10.dp))

        HigPillBadge(
            text = if (activeTier == DeviceTier.ENHANCED) {
                "Active: Tier 2 · ${model.displayName}"
            } else {
                "Active: Tier 1 · Universal Rust DSP"
            },
            icon = Icons.Rounded.OfflineBolt,
            containerColor = if (activeTier == DeviceTier.ENHANCED) colors.blueContainer else colors.greenContainer,
            contentColor = if (activeTier == DeviceTier.ENHANCED) colors.blueOnContainer else colors.greenOnContainer,
        )

        Spacer(Modifier.height(12.dp))

        // Auto-Detected Device Hardware Specifications Card
        DetectedDeviceSpecsPanel(caps = caps, engineLabel = model.engineLabel)

        Spacer(Modifier.height(14.dp))

        // Auto Mode vs. Manual Mode Selector
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            EngineModeSegmentButton(
                title = stringResource(R.string.engine_mode_auto),
                icon = Icons.Rounded.AutoAwesome,
                selected = !isManualMode,
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelectEngineMode(EngineSelectionMode.AUTO)
                },
                modifier = Modifier.weight(1f),
            )
            EngineModeSegmentButton(
                title = "Manual Mode",
                icon = Icons.Rounded.Tune,
                selected = isManualMode,
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    val target = if (caps.engineMode == EngineSelectionMode.MANUAL_TIER_2) {
                        EngineSelectionMode.MANUAL_TIER_2
                    } else {
                        EngineSelectionMode.MANUAL_TIER_1
                    }
                    onSelectEngineMode(target)
                },
                modifier = Modifier.weight(1f),
            )
        }

        Spacer(Modifier.height(12.dp))

        if (!isManualMode) {
            val recommendedName = if (caps.recommendedTierInAutoMode == DeviceTier.ENHANCED) {
                "Tier 2 · ${model.displayName}"
            } else {
                "Tier 1 · Universal Rust DSP"
            }
            Text(
                text = "Auto Mode automatically selects $recommendedName for your phone's ${caps.formattedRamGb()} RAM and ${caps.cpuCores} CPU cores.",
                style = MaterialTheme.typography.bodyMedium,
                color = colors.labelSecondary,
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ManualTierOptionRow(
                    title = "Tier 1 · Universal Rust DSP",
                    subtitle = "Ultra-lightweight (<15 ms), runs smoothly on every Android phone with minimal memory.",
                    selected = caps.engineMode == EngineSelectionMode.MANUAL_TIER_1,
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSelectEngineMode(EngineSelectionMode.MANUAL_TIER_1)
                    },
                )
                ManualTierOptionRow(
                    title = "Tier 2 · ${model.displayName}",
                    subtitle = "Maximum semantic scam accuracy via our integrated ${model.engineLabel}.",
                    selected = caps.engineMode == EngineSelectionMode.MANUAL_TIER_2,
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSelectEngineMode(EngineSelectionMode.MANUAL_TIER_2)
                    },
                )
            }

            // Prominent Apple HIG Advisory Warning Card when Manual Mode -> Tier 2 is selected
            if (caps.shouldShowManualTier2Warning) {
                Spacer(Modifier.height(12.dp))
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = colors.amberContainer,
                    border = BorderStroke(1.5.dp, colors.amberAccent),
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = colors.amberOnContainer,
                            modifier = Modifier.size(24.dp),
                        )
                        Text(
                            text = stringResource(R.string.engine_tier2_manual_warning),
                            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                            color = colors.amberOnContainer,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        // Single Auto-Loaded Integrated Model Card (Llama 3.2 1B · Proprietary Rust Engine)
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.secondaryCardBackground,
            border = BorderStroke(1.dp, colors.greenAccent.copy(alpha = 0.45f)),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = model.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.labelPrimary,
                    )
                    HigPillBadge(
                        text = "Auto-Loaded",
                        icon = Icons.Rounded.CheckCircle,
                        containerColor = colors.greenContainer,
                        contentColor = colors.greenOnContainer,
                    )
                }
                Text(
                    text = "${model.engineLabel} · SHA-256 Verified (${model.sizeMb} MB)",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.greenOnContainer,
                )
                Text(
                    text = "Integrated automatically inside VeriShield and executed 100% offline by our proprietary Rust engine. Zero downloads or manual file selection required.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.labelSecondary,
                )
            }
        }
    }
}

@Composable
private fun DetectedDeviceSpecsPanel(
    caps: DeviceCapabilities,
    engineLabel: String,
) {
    val colors = LocalHigColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.secondaryCardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Auto-Detected Device Specs",
                style = MaterialTheme.typography.labelLarge,
                color = colors.labelPrimary,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                SpecItem(label = "Total RAM", value = caps.formattedRamGb())
                SpecItem(label = "CPU Cores", value = "${caps.cpuCores} Cores")
                SpecItem(
                    label = "NPU / FP16",
                    value = if (caps.hasNpuOrFp16) "Available" else "CPU Only",
                )
            }
            Text(
                text = "$engineLabel · Active 100% Offline",
                style = MaterialTheme.typography.labelMedium,
                color = colors.greenOnContainer,
            )
        }
    }
}

@Composable
private fun SpecItem(label: String, value: String) {
    val colors = LocalHigColors.current
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = colors.labelSecondary,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelLarge,
            color = colors.labelPrimary,
        )
    }
}

@Composable
private fun EngineModeSegmentButton(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalHigColors.current
    Surface(
        modifier = modifier
            .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        color = if (selected) colors.blueContainer else colors.secondaryCardBackground,
        border = BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) colors.blueAccent else colors.hairlineBorder,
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
                tint = if (selected) colors.blueAccent else colors.labelSecondary,
                modifier = Modifier.size(20.dp),
            )
            Text(
                text = title,
                style = MaterialTheme.typography.labelLarge,
                color = if (selected) colors.blueOnContainer else colors.labelPrimary,
                maxLines = 2,
            )
        }
    }
}

@Composable
private fun ManualTierOptionRow(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val colors = LocalHigColors.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        color = if (selected) colors.blueContainer.copy(alpha = 0.65f) else colors.secondaryCardBackground,
        border = BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) colors.blueAccent else colors.hairlineBorder,
        ),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            RadioButton(
                selected = selected,
                onClick = onClick,
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.labelPrimary,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.labelSecondary,
                )
            }
        }
    }
}

@Composable
private fun GoogleAccountSectionCard(
    authState: AuthUiState,
    onContinueWithGoogle: () -> Unit,
    onSignOut: () -> Unit,
) {
    val colors = LocalHigColors.current
    val session = authState.session

    HigCard {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .clip(CircleShape)
                    .background(if (session != null) colors.blueAccent else colors.blueContainer),
                contentAlignment = Alignment.Center,
            ) {
                if (session != null) {
                    Text(
                        text = session.displayName.take(1).uppercase(),
                        style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                        color = Color.White,
                    )
                } else {
                    Icon(
                        imageVector = Icons.Rounded.AccountCircle,
                        contentDescription = null,
                        tint = colors.blueAccent,
                        modifier = Modifier.size(30.dp),
                    )
                }
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = session?.displayName ?: "Google Account (Optional)",
                    style = MaterialTheme.typography.titleLarge,
                    color = colors.labelPrimary,
                )
                Text(
                    text = session?.email ?: "All scam shields work 100% offline without signing in.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.labelSecondary,
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        if (session != null) {
            HigPillBadge(
                text = "Offline Cached · Encrypted in Android Keystore",
                icon = Icons.Rounded.Lock,
                containerColor = colors.greenContainer,
                contentColor = colors.greenOnContainer,
            )
            Spacer(Modifier.height(12.dp))
            HigSecondaryButton(
                text = "Sign Out (Keep Offline Protection Active)",
                icon = Icons.AutoMirrored.Rounded.Logout,
                onClick = onSignOut,
            )
        } else {
            HigPrimaryButton(
                text = if (authState.isSigningIn) "Connecting…" else stringResource(R.string.settings_google_signin),
                icon = Icons.Rounded.AccountCircle,
                enabled = !authState.isSigningIn,
                onClick = onContinueWithGoogle,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = "More providers coming soon: Apple ID, Facebook, X",
                style = MaterialTheme.typography.labelMedium,
                color = colors.labelSecondary,
            )
        }

        if (!authState.statusNotice.isNullOrBlank()) {
            Spacer(Modifier.height(10.dp))
            Text(
                text = authState.statusNotice,
                style = MaterialTheme.typography.bodyMedium,
                color = colors.blueOnContainer,
            )
        }
    }
}

@Composable
private fun PermissionsChecklistCard(
    context: Context,
    onRequestScreenShieldPermission: () -> Unit,
) {
    val overlayGranted = remember { Settings.canDrawOverlays(context) }

    HigCard {
        HigSectionHeader(
            title = "Background Shield Setup Checklist",
            subtitle = "Grant each Android system shield once for hands-free automatic protection",
        )
        Spacer(Modifier.height(12.dp))
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            ChecklistRow(
                title = "Web, Email & All-App Link Shield",
                subtitle = "Enable Accessibility Service across Chrome, Edge, Bing, Gmail, Outlook, YouTube, Instagram & all apps",
                granted = false,
                onClick = { openSystemIntent(context, Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
            )
            ChecklistRow(
                title = "Full-Screen Warning Overlay",
                subtitle = if (overlayGranted) "Enabled for AI & Scam Website modals" else "Allow Display Over Other Apps",
                granted = overlayGranted,
                onClick = {
                    openSystemIntent(
                        context,
                        Intent(
                            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                            Uri.parse("package:${context.packageName}"),
                        ),
                    )
                },
            )
            ChecklistRow(
                title = stringResource(R.string.guard_call_shield),
                subtitle = "Set VeriShield as your offline Caller ID & Spam app",
                granted = false,
                onClick = { openSystemIntent(context, Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)) },
            )
            ChecklistRow(
                title = "Optional Visual Frame Shield",
                subtitle = "Optional MediaProjection screening for visual AI ads across apps",
                granted = false,
                onClick = onRequestScreenShieldPermission,
            )
        }
    }
}

@Composable
private fun ChecklistRow(
    title: String,
    subtitle: String,
    granted: Boolean,
    onClick: () -> Unit,
) {
    val colors = LocalHigColors.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = HIG_MIN_TOUCH_TARGET)
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = colors.secondaryCardBackground,
        border = BorderStroke(1.dp, colors.hairlineBorder),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(
                imageVector = if (granted) Icons.Rounded.CheckCircle else Icons.Rounded.Security,
                contentDescription = null,
                tint = if (granted) colors.greenAccent else colors.blueAccent,
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.labelPrimary,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.labelSecondary,
                )
            }
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = colors.labelSecondary,
            )
        }
    }
}

private fun openSystemIntent(context: Context, intent: Intent) {
    runCatching {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }
}
