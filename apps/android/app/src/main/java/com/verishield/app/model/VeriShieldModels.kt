package com.verishield.app.model

/**
 * Canonical risk levels aligned 1:1 with docs/CONTRACT.md and Rust `verishield-core`.
 */
enum class RiskLevel(val wireValue: String) {
    SAFE("safe"),
    CAUTION("caution"),
    LIKELY_AI("likely_ai"),
    VERIFIED_AI("verified_ai"),
    HIGH_RISK_SCAM("high_risk_scam");

    val isFlagged: Boolean
        get() = this == LIKELY_AI || this == VERIFIED_AI || this == HIGH_RISK_SCAM

    companion object {
        fun fromWire(value: String?): RiskLevel =
            entries.firstOrNull { it.wireValue.equals(value, ignoreCase = true) } ?: SAFE
    }
}

/**
 * Two-stage automatic background intervention actions (visual + haptic only; zero TTS).
 */
enum class InterventionAction(val wireValue: String) {
    NONE("none"),
    NOTIFY_AI_DETECTED("notify_ai_detected"),
    BLOCK_LINK_WITH_MODAL("block_link_with_modal");

    companion object {
        fun fromWire(value: String?): InterventionAction =
            entries.firstOrNull { it.wireValue.equals(value, ignoreCase = true) } ?: NONE
    }
}

/**
 * Offline on-device inference tier strictly gated by hardware, battery, and opt-in.
 */
enum class DeviceTier(val wireValue: String) {
    STANDARD("standard"),
    ENHANCED("enhanced");

    companion object {
        fun fromWire(value: String?): DeviceTier =
            entries.firstOrNull { it.wireValue.equals(value, ignoreCase = true) } ?: STANDARD
    }
}

/**
 * Hardware and runtime capabilities used for Tier-1 Standard vs Tier-2 Enhanced gating.
 */
data class DeviceCapabilities(
    val ramMb: Int = 4096,
    val cpuCores: Int = 4,
    val hasNpuOrFp16: Boolean = false,
    val batteryPercent: Int = 100,
    val lowPowerMode: Boolean = false,
    val userOptedInTier2: Boolean = false,
) {
    fun classifyTier(): DeviceTier = classifyDeviceTier(this)

    companion object {
        const val MIN_ENHANCED_RAM_MB = 6144
        const val MIN_ENHANCED_BATTERY_PERCENT = 15

        fun classifyDeviceTier(caps: DeviceCapabilities): DeviceTier {
            return if (
                caps.ramMb >= MIN_ENHANCED_RAM_MB &&
                caps.hasNpuOrFp16 &&
                caps.batteryPercent >= MIN_ENHANCED_BATTERY_PERCENT &&
                !caps.lowPowerMode &&
                caps.userOptedInTier2
            ) {
                DeviceTier.ENHANCED
            } else {
                DeviceTier.STANDARD
            }
        }
    }
}

data class DetectionSignal(
    val name: String,
    val category: String,
    val score: Double,
    val weight: Double,
    val detail: String,
)

data class MediaVerdict(
    val isAiOrScam: Boolean,
    val riskLevel: RiskLevel,
    val action: InterventionAction,
    val confidence: Double,
    val signals: List<DetectionSignal>,
    val plainReason: String,
    val elapsedMs: Double,
)

data class LinkInterceptDecision(
    val shouldBlock: Boolean,
    val riskLevel: RiskLevel,
    val action: InterventionAction,
    val confidence: Double,
    val signals: List<DetectionSignal>,
    val modalTitleKey: String = "modal_ai_warning_title",
    val modalBodyKey: String = "modal_ai_warning_body",
    val plainReason: String,
    val elapsedMs: Double,
)

data class CallScreenVerdict(
    val shouldBlockOrWarn: Boolean,
    val riskLevel: RiskLevel,
    val action: InterventionAction,
    val confidence: Double,
    val reasons: List<String>,
    val elapsedMs: Double,
)

data class VoiceVerdict(
    val isSyntheticOrScam: Boolean,
    val riskLevel: RiskLevel,
    val action: InterventionAction,
    val confidence: Double,
    val tierUsed: DeviceTier,
    val signals: List<DetectionSignal>,
    val plainReason: String,
    val elapsedMs: Double,
)

data class SemanticVerdict(
    val isScamIntent: Boolean,
    val riskLevel: RiskLevel,
    val confidence: Double,
    val matchedTactics: List<String>,
    val tierUsed: DeviceTier,
    val fellBackToTier1: Boolean,
    val elapsedMs: Double,
)

data class PartnerPass(
    val partnerId: String,
    val partnerName: String,
    val tierBadge: String,
    val region: String,
    val issuedAt: Long,
    val expiresAt: Long,
    val feedChannel: String,
    val verified: Boolean,
    val errorMessage: String? = null,
) {
    fun isActiveAt(nowEpochSec: Long): Boolean =
        verified && nowEpochSec >= issuedAt && nowEpochSec < expiresAt
}

data class LocalizedModalStrings(
    val langCode: String,
    val rtl: Boolean,
    val notifAiDetectedTitle: String,
    val notifAiDetectedBody: String,
    val notifVoiceScamTitle: String,
    val notifVoiceScamBody: String,
    val modalAiWarningTitle: String,
    val modalAiWarningBody: String,
    val modalTakeMeBack: String,
    val modalAcknowledgeContinue: String,
)

data class LanguageOption(
    val code: String,
    val androidQualifier: String,
    val nameEn: String,
    val nameNative: String,
    val rtl: Boolean,
    val alerts: LocalizedModalStrings? = null,
)

enum class GuardKind {
    SCREEN_SHIELD,
    LINK_GUARD,
    CALL_SHIELD,
    VOICE_GUARD,
}

data class GuardStatus(
    val kind: GuardKind,
    val isActive: Boolean,
    val statusDetail: String,
)

data class DailyProtectionStats(
    val aiFlagged: Int = 0,
    val linksBlocked: Int = 0,
    val callsScreened: Int = 0,
    val scamCallsBlocked: Int = 0,
    val estimatedHkdSaved: Long = 0L,
)

data class ProtectionActivityItem(
    val id: String,
    val timestampEpochMs: Long,
    val guardKind: GuardKind,
    val riskLevel: RiskLevel,
    val action: InterventionAction,
    val headline: String,
    val plainSummary: String,
    val sourceLabel: String,
    val confidence: Double,
    val forensicSignals: List<DetectionSignal> = emptyList(),
)

data class TrustedFamilyContact(
    val displayName: String = "Family Support",
    val phoneNumber: String = "+852 2111 0000",
)

data class OfflineModelStatus(
    val modelFileName: String = "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf",
    val isInstalled: Boolean = false,
    val sha256Verified: Boolean = false,
    val sizeMb: Int = 940,
)
