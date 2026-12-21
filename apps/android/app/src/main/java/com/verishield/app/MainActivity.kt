package com.verishield.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.verishield.app.services.NotificationHelper
import com.verishield.app.services.ScreenMonitorService
import com.verishield.app.ui.home.QuickCheckSheet
import com.verishield.app.ui.home.ShieldHomeScreen
import com.verishield.app.ui.home.Stage2BlockingModalDialog
import com.verishield.app.ui.settings.LanguagePickerSheet
import com.verishield.app.ui.settings.SettingsScreen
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
                onCallTrustedFamily = { phone ->
                    val dialIntent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:$phone"))
                    runCatching { startActivity(dialIntent) }
                },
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

private enum class AppScreen {
    HOME,
    SETTINGS,
}

@Composable
private fun VeriShieldRoot(
    viewModel: VeriShieldViewModel,
    onCallTrustedFamily: (String) -> Unit,
    onContinueWithGoogle: () -> Unit,
    onSignOut: () -> Unit,
    onRequestScreenShield: () -> Unit,
) {
    val appState by viewModel.appState.collectAsStateWithLifecycle()
    val authState by viewModel.authState.collectAsStateWithLifecycle()
    val activeModal by viewModel.activeModal.collectAsStateWithLifecycle()
    val partnerFeedback by viewModel.partnerFeedback.collectAsStateWithLifecycle()

    var currentScreen by rememberSaveable { mutableStateOf(AppScreen.HOME) }
    var showQuickCheck by remember { mutableStateOf(false) }
    var showLanguagePicker by remember { mutableStateOf(false) }

    val activeLanguage = remember(appState.selectedLanguageCode) {
        viewModel.currentLanguageOption()
    }

    VeriShieldAppleHigTheme(
        isRtlOverride = activeLanguage?.rtl,
    ) {
        when (currentScreen) {
            AppScreen.HOME -> {
                ShieldHomeScreen(
                    appState = appState,
                    authState = authState,
                    onOpenSettings = { currentScreen = AppScreen.SETTINGS },
                    onToggleGuard = viewModel::toggleGuard,
                    onCallTrustedFamily = {
                        onCallTrustedFamily(appState.trustedFamilyContact.phoneNumber)
                    },
                    onOpenQuickCheck = { showQuickCheck = true },
                    onOpenPartnerSetup = { currentScreen = AppScreen.SETTINGS },
                )
            }

            AppScreen.SETTINGS -> {
                SettingsScreen(
                    appState = appState,
                    authState = authState,
                    currentLanguage = activeLanguage,
                    totalLanguageCount = viewModel.languageRepository.languages.size,
                    impactSummaryJson = viewModel.buildImpactSummaryJson(),
                    partnerFeedback = partnerFeedback,
                    onBack = { currentScreen = AppScreen.HOME },
                    onContinueWithGoogle = onContinueWithGoogle,
                    onSignOut = onSignOut,
                    onOpenLanguagePicker = { showLanguagePicker = true },
                    onVerifyPartnerCode = viewModel::verifyPartnerCode,
                    onVerifySamplePartnerQr = viewModel::verifySampleHkPartnerQr,
                    onClearPartnerPass = viewModel::clearPartnerPass,
                    onToggleTier2OptIn = viewModel::setTier2OptIn,
                    onVerifyOfflineModel = viewModel::verifyOfflineModelPack,
                    onToggleTelemetryOptIn = viewModel::setTelemetryOptIn,
                    onRequestScreenShieldPermission = onRequestScreenShield,
                )
            }
        }

        if (showQuickCheck) {
            QuickCheckSheet(
                onDismiss = { showQuickCheck = false },
                onResultLogged = viewModel::logQuickCheckResult,
                onTriggerBlockingModal = { modal ->
                    showQuickCheck = false
                    viewModel.triggerInAppBlockingModal(modal)
                },
            )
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
