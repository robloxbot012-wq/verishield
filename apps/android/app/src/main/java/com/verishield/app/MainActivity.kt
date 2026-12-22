package com.verishield.app

import android.app.Activity
import android.content.Context
import android.media.projection.MediaProjectionManager
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Assessment
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.verishield.app.services.NotificationHelper
import com.verishield.app.services.ScreenMonitorService
import com.verishield.app.ui.home.ShieldHomeScreen
import com.verishield.app.ui.home.Stage2BlockingModalDialog
import com.verishield.app.ui.settings.LanguagePickerSheet
import com.verishield.app.ui.settings.SettingsScreen
import com.verishield.app.ui.stats.StatisticsScreen
import com.verishield.app.ui.theme.LocalHigColors
import com.verishield.app.ui.theme.VeriShieldAppleHigTheme

/**
 * Main entry point extending [AppCompatActivity] so `AppCompatDelegate.setApplicationLocales`
 * switches seamlessly across all 125 bundled offline languages with full RTL mirroring.
 */
class MainActivity : AppCompatActivity() {

    private val viewModel: VeriShieldViewModel by viewModels()

    private val screenCaptureLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val data = result.data
        if (result.resultCode == Activity.RESULT_OK && data != null) {
            val intent = ScreenMonitorService.createStartIntent(this, result.resultCode, data)
            ContextCompat.startForegroundService(this, intent)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        NotificationHelper.ensureChannels(this)

        setContent {
            VeriShieldRoot(
                viewModel = viewModel,
                onContinueWithGoogle = { viewModel.signInWithGoogle(this) },
                onSignOut = { viewModel.signOut(this) },
                onRequestScreenShield = { launchScreenShieldConsent() },
            )
        }
    }

    private fun launchScreenShieldConsent() {
        val manager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
            ?: return
        screenCaptureLauncher.launch(manager.createScreenCaptureIntent())
    }
}

private enum class AppTab {
    SHIELD,
    STATISTICS,
    SETTINGS,
}

@Composable
private fun VeriShieldRoot(
    viewModel: VeriShieldViewModel,
    onContinueWithGoogle: () -> Unit,
    onSignOut: () -> Unit,
    onRequestScreenShield: () -> Unit,
) {
    val appState by viewModel.appState.collectAsStateWithLifecycle()
    val authState by viewModel.authState.collectAsStateWithLifecycle()
    val activeModal by viewModel.activeModal.collectAsStateWithLifecycle()
    val partnerFeedback by viewModel.partnerFeedback.collectAsStateWithLifecycle()

    var currentTab by rememberSaveable { mutableStateOf(AppTab.SHIELD) }
    var showLanguagePicker by remember { mutableStateOf(false) }

    val activeLanguage = remember(appState.selectedLanguageCode) {
        viewModel.currentLanguageOption()
    }

    VeriShieldAppleHigTheme(
        isRtlOverride = activeLanguage?.rtl,
    ) {
        val colors = LocalHigColors.current
        val haptic = LocalHapticFeedback.current

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = colors.groupedBackground,
            bottomBar = {
                NavigationBar(
                    containerColor = colors.cardBackground,
                    tonalElevation = 0.dp,
                ) {
                    NavigationBarItem(
                        selected = currentTab == AppTab.SHIELD,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            currentTab = AppTab.SHIELD
                        },
                        icon = {
                            Icon(
                                imageVector = Icons.Rounded.VerifiedUser,
                                contentDescription = null,
                            )
                        },
                        label = {
                            Text(
                                text = "Shield",
                                style = MaterialTheme.typography.labelMedium,
                            )
                        },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = colors.blueAccent,
                            selectedTextColor = colors.blueAccent,
                            indicatorColor = colors.blueContainer,
                            unselectedIconColor = colors.labelSecondary,
                            unselectedTextColor = colors.labelSecondary,
                        ),
                    )
                    NavigationBarItem(
                        selected = currentTab == AppTab.STATISTICS,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            currentTab = AppTab.STATISTICS
                        },
                        icon = {
                            Icon(
                                imageVector = Icons.Rounded.Assessment,
                                contentDescription = null,
                            )
                        },
                        label = {
                            Text(
                                text = stringResource(R.string.tab_statistics),
                                style = MaterialTheme.typography.labelMedium,
                            )
                        },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = colors.blueAccent,
                            selectedTextColor = colors.blueAccent,
                            indicatorColor = colors.blueContainer,
                            unselectedIconColor = colors.labelSecondary,
                            unselectedTextColor = colors.labelSecondary,
                        ),
                    )
                    NavigationBarItem(
                        selected = currentTab == AppTab.SETTINGS,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            currentTab = AppTab.SETTINGS
                        },
                        icon = {
                            Icon(
                                imageVector = Icons.Rounded.Settings,
                                contentDescription = null,
                            )
                        },
                        label = {
                            Text(
                                text = stringResource(R.string.settings_title),
                                style = MaterialTheme.typography.labelMedium,
                            )
                        },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = colors.blueAccent,
                            selectedTextColor = colors.blueAccent,
                            indicatorColor = colors.blueContainer,
                            unselectedIconColor = colors.labelSecondary,
                            unselectedTextColor = colors.labelSecondary,
                        ),
                    )
                }
            },
        ) { innerPadding ->
            when (currentTab) {
                AppTab.SHIELD -> {
                    ShieldHomeScreen(
                        appState = appState,
                        authState = authState,
                        onOpenSettings = { currentTab = AppTab.SETTINGS },
                        onToggleGuard = viewModel::toggleGuard,
                        onOpenPartnerSetup = { currentTab = AppTab.SETTINGS },
                        modifier = Modifier.padding(innerPadding),
                    )
                }

                AppTab.STATISTICS -> {
                    StatisticsScreen(
                        appState = appState,
                        modifier = Modifier.padding(innerPadding),
                    )
                }

                AppTab.SETTINGS -> {
                    SettingsScreen(
                        appState = appState,
                        authState = authState,
                        currentLanguage = activeLanguage,
                        totalLanguageCount = viewModel.languageRepository.languages.size,
                        impactSummaryJson = viewModel.buildImpactSummaryJson(),
                        partnerFeedback = partnerFeedback,
                        onContinueWithGoogle = onContinueWithGoogle,
                        onSignOut = onSignOut,
                        onOpenLanguagePicker = { showLanguagePicker = true },
                        onVerifyPartnerCode = viewModel::verifyPartnerCode,
                        onVerifySamplePartnerQr = viewModel::verifySampleHkPartnerQr,
                        onClearPartnerPass = viewModel::clearPartnerPass,
                        onSelectEngineMode = viewModel::setEngineMode,
                        onVerifyOfflineModel = viewModel::verifyOfflineModelPack,
                        onToggleTelemetryOptIn = viewModel::setTelemetryOptIn,
                        onRequestScreenShieldPermission = onRequestScreenShield,
                        modifier = Modifier.padding(innerPadding),
                    )
                }
            }
        }

        if (showLanguagePicker) {
            LanguagePickerSheet(
                repository = viewModel.languageRepository,
                selectedCode = appState.selectedLanguageCode,
                onSelectLanguage = { lang ->
                    viewModel.selectLanguage(lang)
                    showLanguagePicker = false
                },
                onDismiss = { showLanguagePicker = false },
            )
        }

        activeModal?.let { modal ->
            Stage2BlockingModalDialog(
                modalState = modal,
                onTakeMeBack = viewModel::resolveModalTakeMeBack,
                onAcknowledgeAndContinue = viewModel::resolveModalAcknowledge,
            )
        }
    }
}
