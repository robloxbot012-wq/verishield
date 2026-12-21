package com.verishield.app.ui.home

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.ImageSearch
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.verishield.app.R
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.model.RiskLevel
import com.verishield.app.services.BlockingModalState
import com.verishield.app.ui.theme.HIG_MIN_TOUCH_TARGET
import com.verishield.app.ui.theme.HigCard
import com.verishield.app.ui.theme.HigPillBadge
import com.verishield.app.ui.theme.HigPrimaryButton
import com.verishield.app.ui.theme.HigSecondaryButton
import com.verishield.app.ui.theme.LocalHigColors
import com.verishield.app.ui.theme.RiskLevelBadge
import java.nio.charset.StandardCharsets
import kotlin.math.PI
import kotlin.math.sin

data class QuickCheckOutcome(
    val riskLevel: RiskLevel,
    val title: String,
    val detail: String,
    val confidencePercent: Int,
    val shouldPreviewBlockingModal: Boolean = false,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QuickCheckSheet(
    onDismiss: () -> Unit,
    onResultLogged: (headline: String, detail: String, riskLevel: RiskLevel, confidence: Double, isLinkBlock: Boolean) -> Unit,
    onTriggerBlockingModal: (BlockingModalState) -> Unit,
) {
    val colors = LocalHigColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var selectedTab by remember { mutableIntStateOf(0) }

    var linkInput by remember { mutableStateOf("https://hsbc-bonus-verify.xyz/claim") }
    var adTextInput by remember { mutableStateOf("Guaranteed return! Claim your prize now.") }
    var callerInput by remember { mutableStateOf("+852 3900 1234") }
    var outcome by remember { mutableStateOf<QuickCheckOutcome?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.groupedBackground,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stringResource(R.string.action_quick_check),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.labelPrimary,
                    )
                    Text(
                        text = stringResource(R.string.shield_offline_badge),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.greenOnContainer,
                    )
                }
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.defaultMinSize(HIG_MIN_TOUCH_TARGET, HIG_MIN_TOUCH_TARGET),
                ) {
                    Icon(Icons.Rounded.Close, contentDescription = "Close", tint = colors.labelPrimary)
                }
            }

            TabRow(
                selectedTabIndex = selectedTab,
                containerColor = colors.cardBackground,
                contentColor = colors.blueAccent,
                modifier = Modifier.clip(RoundedCornerShape(16.dp)),
            ) {
                Tab(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0; outcome = null },
                    text = { Text("Link") },
                    icon = { Icon(Icons.Rounded.Link, contentDescription = null) },
                )
                Tab(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1; outcome = null },
                    text = { Text("Photo") },
                    icon = { Icon(Icons.Rounded.ImageSearch, contentDescription = null) },
                )
                Tab(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2; outcome = null },
                    text = { Text("Call / Voice") },
                    icon = { Icon(Icons.Rounded.GraphicEq, contentDescription = null) },
                )
            }

            when (selectedTab) {
                0 -> {
                    HigCard {
                        Text(
                            text = "Paste any ad link or message to inspect offline",
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.labelPrimary,
                        )
                        Spacer(Modifier.height(12.dp))
                        OutlinedTextField(
                            value = linkInput,
                            onValueChange = { linkInput = it },
                            label = { Text("Website or Ad URL") },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                        )
                        Spacer(Modifier.height(10.dp))
                        OutlinedTextField(
                            value = adTextInput,
                            onValueChange = { adTextInput = it },
                            label = { Text("Advertisement text (optional)") },
                            modifier = Modifier.fillMaxWidth(),
                            minLines = 2,
                        )
                        Spacer(Modifier.height(14.dp))
                        HigPrimaryButton(
                            text = "Inspect Link Offline",
                            icon = Icons.Rounded.Shield,
                            onClick = {
                                val decision = VeriShieldNativeBridge.evaluateAdLink(
                                    url = linkInput,
                                    text = adTextInput,
                                    isAdContainer = true,
                                    imageFlagged = adTextInput.contains("AI", ignoreCase = true),
                                )
                                outcome = QuickCheckOutcome(
                                    riskLevel = decision.riskLevel,
                                    title = if (decision.shouldBlock) "Stage-2 Scam Link Blocked" else "Link Looks Safe",
                                    detail = decision.plainReason,
                                    confidencePercent = (decision.confidence * 100).toInt(),
                                    shouldPreviewBlockingModal = decision.shouldBlock,
                                )
                                onResultLogged(
                                    if (decision.shouldBlock) "Quick check blocked suspicious link" else "Quick check verified link",
                                    decision.plainReason,
                                    decision.riskLevel,
                                    decision.confidence,
                                    decision.shouldBlock,
                                )
                                if (decision.shouldBlock) {
                                    onTriggerBlockingModal(
                                        BlockingModalState(
                                            targetUrl = linkInput,
                                            riskLevel = decision.riskLevel,
                                            confidence = decision.confidence,
                                            modalTitleKey = decision.modalTitleKey,
                                            modalBodyKey = decision.modalBodyKey,
                                            plainReason = decision.plainReason,
                                            triggeredAtEpochMs = System.currentTimeMillis(),
                                        ),
                                    )
                                }
                            },
                        )
                    }
                }

                1 -> {
                    HigCard {
                        Text(
                            text = "Offline AI Image & C2PA Forensic Check",
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.labelPrimary,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Test VeriShield's offline C2PA and synthetic artifact analyzer without sending any photo off your device.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.labelSecondary,
                        )
                        Spacer(Modifier.height(14.dp))
                        HigPrimaryButton(
                            text = "Analyze Sample AI Ad Image (C2PA)",
                            icon = Icons.Rounded.Warning,
                            containerColor = colors.amberAccent,
                            onClick = {
                                val syntheticBytes = "JFIF c2pa.ai_generated digitalSourceType/trainedAlgorithmicMedia Midjourney"
                                    .toByteArray(StandardCharsets.UTF_8)
                                val verdict = VeriShieldNativeBridge.analyzeImageBytes(syntheticBytes)
                                outcome = QuickCheckOutcome(
                                    riskLevel = verdict.riskLevel,
                                    title = "AI Image Provenance Detected",
                                    detail = verdict.plainReason,
                                    confidencePercent = (verdict.confidence * 100).toInt(),
                                )
                                onResultLogged(
                                    "Quick check flagged C2PA AI image",
                                    verdict.plainReason,
                                    verdict.riskLevel,
                                    verdict.confidence,
                                    false,
                                )
                            },
                        )
                        Spacer(Modifier.height(10.dp))
                        HigSecondaryButton(
                            text = "Analyze Sample Natural Camera Photo",
                            icon = Icons.Rounded.ImageSearch,
                            onClick = {
                                val naturalBytes = ByteArray(1024) { idx -> ((idx * 37 + 13) % 251).toByte() }
                                val verdict = VeriShieldNativeBridge.analyzeImageBytes(naturalBytes)
                                outcome = QuickCheckOutcome(
                                    riskLevel = verdict.riskLevel,
                                    title = "Natural Photo Checked Offline",
                                    detail = verdict.plainReason,
                                    confidencePercent = (verdict.confidence * 100).toInt(),
                                )
                            },
                        )
                    }
                }

                2 -> {
                    HigCard {
                        Text(
                            text = "Offline Caller & AI Voice Check",
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.labelPrimary,
                        )
                        Spacer(Modifier.height(12.dp))
                        OutlinedTextField(
                            value = callerInput,
                            onValueChange = { callerInput = it },
                            label = { Text("Phone Number to Screen") },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                        )
                        Spacer(Modifier.height(12.dp))
                        HigPrimaryButton(
                            text = "Screen Caller Offline",
                            icon = Icons.Rounded.Call,
                            onClick = {
                                val verdict = VeriShieldNativeBridge.screenCall(
                                    callerNumber = callerInput,
                                    userNumber = "+85291234567",
                                    recentBurstCount = 1,
                                    isInContacts = false,
                                )
                                outcome = QuickCheckOutcome(
                                    riskLevel = verdict.riskLevel,
                                    title = if (verdict.shouldBlockOrWarn) "Suspected Scam Caller" else "Caller Appears Safe",
                                    detail = verdict.reasons.joinToString(" • "),
                                    confidencePercent = (verdict.confidence * 100).toInt(),
                                )
                            },
                        )
                        Spacer(Modifier.height(10.dp))
                        HigSecondaryButton(
                            text = "Test Synthetic AI Voice Sample (16 kHz PCM)",
                            icon = Icons.Rounded.GraphicEq,
                            onClick = {
                                // Constant-amplitude 220 Hz vocoder tone simulating robotic AI voice envelope
                                val samples = ShortArray(16_000) { i ->
                                    (sin(2.0 * PI * 220.0 * i / 16_000.0) * 14_000.0).toInt().toShort()
                                }
                                val verdict = VeriShieldNativeBridge.analyzeVoicePcm(samples, 16_000)
                                outcome = QuickCheckOutcome(
                                    riskLevel = verdict.riskLevel,
                                    title = if (verdict.isSyntheticOrScam) "AI Voice Pattern Detected" else "Voice Appears Natural",
                                    detail = verdict.plainReason,
                                    confidencePercent = (verdict.confidence * 100).toInt(),
                                )
                            },
                        )
                    }
                }
            }

            outcome?.let { res ->
                HigCard(
                    borderColor = if (res.riskLevel.isFlagged) colors.redAccent else colors.greenAccent,
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RiskLevelBadge(res.riskLevel)
                        Text(
                            text = "${res.confidencePercent}% confidence",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.labelSecondary,
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = res.title,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.labelPrimary,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = res.detail,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.labelSecondary,
                    )
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }
}

/**
 * In-app Apple HIG Stage-2 full-screen blocking modal matching [BlockingOverlayController]
 * so users can experience and act on the exact warning dialog safely inside the app as well.
 */
@Composable
fun Stage2BlockingModalDialog(
    modalState: BlockingModalState,
    onTakeMeBack: () -> Unit,
    onAcknowledgeAndContinue: () -> Unit,
) {
    val colors = LocalHigColors.current
    Dialog(
        onDismissRequest = onTakeMeBack,
        properties = DialogProperties(
            dismissOnBackPress = true,
            dismissOnClickOutside = false,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            contentAlignment = Alignment.Center,
        ) {
            Surface(
                shape = RoundedCornerShape(28.dp),
                color = colors.cardBackground,
                border = BorderStroke(2.dp, colors.redAccent),
                shadowElevation = 12.dp,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 28.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(76.dp)
                            .clip(CircleShape)
                            .background(colors.redAccent),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(42.dp),
                        )
                    }

                    Spacer(Modifier.height(18.dp))

                    Text(
                        text = stringResource(R.string.modal_ai_warning_title),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.labelPrimary,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(Modifier.height(12.dp))

                    Text(
                        text = stringResource(R.string.modal_ai_warning_body),
                        style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Medium),
                        color = colors.labelPrimary,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(Modifier.height(16.dp))

                    HigPillBadge(
                        text = modalState.plainReason,
                        icon = Icons.Rounded.Shield,
                        containerColor = colors.amberContainer,
                        contentColor = colors.amberOnContainer,
                    )

                    Spacer(Modifier.height(24.dp))

                    HigPrimaryButton(
                        text = stringResource(R.string.modal_take_me_back),
                        containerColor = colors.blueAccent,
                        onClick = onTakeMeBack,
                    )

                    Spacer(Modifier.height(12.dp))

                    HigSecondaryButton(
                        text = stringResource(R.string.modal_acknowledge_continue),
                        onClick = onAcknowledgeAndContinue,
                    )
                }
            }
        }
    }
}
