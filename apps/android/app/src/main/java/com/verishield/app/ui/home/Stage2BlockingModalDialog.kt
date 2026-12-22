package com.verishield.app.ui.home

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.verishield.app.services.BlockingModalState
import com.verishield.app.ui.theme.HigPillBadge
import com.verishield.app.ui.theme.HigPrimaryButton
import com.verishield.app.ui.theme.HigSecondaryButton
import com.verishield.app.ui.theme.LocalHigColors

/**
 * In-app Apple HIG Stage-2 full-screen blocking modal matching [com.verishield.app.services.BlockingOverlayController].
 *
 * Renders separate localized warnings for:
 * - **AI-Generated Content** (`R.string.modal_ai_warning_title` + `R.string.modal_ai_warning_body`)
 * - **Phishing / Scam Websites** (`R.string.modal_phishing_warning_title` + `R.string.modal_phishing_warning_body`)
 *
 * Both use the oversized `"Take Me Back"` primary button and `"Acknowledge & Continue"` secondary button.
 */
@Composable
fun Stage2BlockingModalDialog(
    modalState: BlockingModalState,
    onTakeMeBack: () -> Unit,
    onAcknowledgeAndContinue: () -> Unit,
) {
    val colors = LocalHigColors.current
    val isPhishing = modalState.isPhishingWarning
    val titleRes = if (isPhishing) R.string.modal_phishing_warning_title else R.string.modal_ai_warning_title
    val bodyRes = if (isPhishing) R.string.modal_phishing_warning_body else R.string.modal_ai_warning_body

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
                            imageVector = if (isPhishing) Icons.Rounded.GppBad else Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(42.dp),
                        )
                    }

                    Spacer(Modifier.height(18.dp))

                    Text(
                        text = stringResource(titleRes),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.labelPrimary,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(Modifier.height(12.dp))

                    Text(
                        text = stringResource(bodyRes),
                        style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Medium),
                        color = colors.labelPrimary,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(Modifier.height(16.dp))

                    HigPillBadge(
                        text = "${modalState.sourceApp.displayName} · ${modalState.plainReason}",
                        icon = Icons.Rounded.Shield,
                        containerColor = if (isPhishing) colors.redContainer else colors.amberContainer,
                        contentColor = if (isPhishing) colors.redOnContainer else colors.amberOnContainer,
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
