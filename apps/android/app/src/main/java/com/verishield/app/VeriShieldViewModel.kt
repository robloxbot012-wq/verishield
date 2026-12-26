package com.verishield.app

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.verishield.app.auth.AuthProviderId
import com.verishield.app.auth.AuthRepository
import com.verishield.app.auth.AuthUiState
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.DeviceCapabilityProbe
import com.verishield.app.data.VeriShieldAppState
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.i18n.LanguageCatalogRepository
import com.verishield.app.model.EngineSelectionMode
import com.verishield.app.model.GuardKind
import com.verishield.app.model.LanguageOption
import com.verishield.app.services.BlockingModalState
import com.verishield.app.services.TwoStageInterventionCoordinator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Base64

class VeriShieldViewModel(application: Application) : AndroidViewModel(application) {

    val languageRepository: LanguageCatalogRepository = LanguageCatalogRepository.fromAssets(application)
    val authRepository: AuthRepository = AuthRepository.createDefault(application)

    val appState: StateFlow<VeriShieldAppState> = VeriShieldStateStore.state
    val authState: StateFlow<AuthUiState> = authRepository.uiState
    val activeModal: StateFlow<BlockingModalState?> = TwoStageInterventionCoordinator.Shared.activeModal

    private val _partnerFeedback = MutableStateFlow<String?>(null)
    val partnerFeedback: StateFlow<String?> = _partnerFeedback.asStateFlow()

    val voiceGuardEnabled: Boolean
        get() = appState.value.voiceGuardEnabled

    init {
        val probedCaps = DeviceCapabilityProbe.probe(
            context = application,
            engineMode = appState.value.deviceCapabilities.engineMode,
        )
        VeriShieldStateStore.updateDeviceCapabilities(probedCaps)
        VeriShieldStateStore.setSelectedLanguageCode(languageRepository.currentSelectedLanguageCode())
        VeriShieldStateStore.ensureVoiceGuardActive()
    }

    fun currentLanguageOption(): LanguageOption? =
        languageRepository.findByCode(appState.value.selectedLanguageCode)

    fun setVoiceGuardEnabled(enabled: Boolean) {
        VeriShieldStateStore.setVoiceGuardEnabled(enabled)
    }

    fun toggleGuard(kind: GuardKind) {
        if (kind == GuardKind.VOICE_GUARD) {
            setVoiceGuardEnabled(!appState.value.voiceGuardEnabled)
        } else {
            val current = appState.value.guards[kind]?.isActive == true
            VeriShieldStateStore.setGuardActive(kind, !current)
        }
    }

    fun selectLanguage(language: LanguageOption) {
        VeriShieldStateStore.setSelectedLanguageCode(language.code)
        languageRepository.applyLanguage(language)
    }

    fun signInWithGoogle(activityContext: Context) {
        viewModelScope.launch {
            authRepository.signInWith(AuthProviderId.GOOGLE, activityContext)
        }
    }

    fun signOut(context: Context) {
        viewModelScope.launch {
            authRepository.signOut(context)
        }
    }

    fun verifyPartnerCode(qrCode: String) {
        val pass = VeriShieldNativeBridge.verifyPartnerQr(qrCode)
        if (pass.verified) {
            VeriShieldStateStore.setPartnerPass(pass)
            _partnerFeedback.value = "Verified offline: ${pass.partnerName} (${pass.region})."
        } else {
            _partnerFeedback.value = pass.errorMessage ?: "Partner code could not be verified offline."
        }
    }

    fun verifySampleHkPartnerQr() {
        val now = System.currentTimeMillis() / 1000L
        val payloadJson = JSONObject().apply {
            put("partner_id", "hkcss-elderly-centers")
            put("partner_name", "HK Elderly Centers Network (HKCSS)")
            put("tier_badge", "senior_center")
            put("region", "HK")
            put("issued_at", now - 3600L)
            put("expires_at", now + 365L * 86_400L)
            put("feed_channel", "hk-community-v1")
        }.toString()
        val payloadB64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(payloadJson.toByteArray(StandardCharsets.UTF_8))
        val sigB64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ByteArray(64) { idx -> ((idx * 7 + 3) and 0xFF).toByte() })
        verifyPartnerCode("VS-PARTNER-V1.$payloadB64.$sigB64")
    }

    fun clearPartnerPass() {
        VeriShieldStateStore.setPartnerPass(null)
        _partnerFeedback.value = "Partner badge cleared. Consumer scam protection remains 100% free and active."
    }

    fun setEngineMode(mode: EngineSelectionMode) {
        VeriShieldStateStore.setEngineMode(mode)
    }

    fun setTelemetryOptIn(enabled: Boolean) {
        VeriShieldStateStore.setOptInTelemetryEnabled(enabled)
    }

    fun buildImpactSummaryJson(): String = VeriShieldStateStore.buildImpactSummaryJson()

    fun resolveModalTakeMeBack() {
        TwoStageInterventionCoordinator.Shared.onTakeMeBack {}
    }

    fun resolveModalAcknowledge() {
        TwoStageInterventionCoordinator.Shared.onAcknowledgeAndContinue {}
    }
}
