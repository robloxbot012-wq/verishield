package com.verishield.app.model

import java.util.Locale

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
    BLOCK_LINK_WITH_MODAL("block_link_with_modal"),
    BLOCK_PHISHING_WITH_MODAL("block_phishing_with_modal");

    val isBlockingModal: Boolean
        get() = this == BLOCK_LINK_WITH_MODAL || this == BLOCK_PHISHING_WITH_MODAL

    companion object {
        fun fromWire(value: String?): InterventionAction =
            entries.firstOrNull { it.wireValue.equals(value, ignoreCase = true) } ?: NONE
    }
}

/**
 * Offline on-device inference tier strictly gated by hardware, battery, and user engine mode.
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
 * Engine selection mode exposed in Settings:
 * - [AUTO] (default): automatically selects Tier 1 Universal Rust DSP or Tier 2 Flagship Light LLM
 *   based on detected device hardware (RAM, CPU cores, NPU/FP16) and battery state.
 * - [MANUAL_TIER_1]: forces Tier 1 Universal Rust DSP.
 * - [MANUAL_TIER_2]: forces Tier 2 Flagship Light LLM and displays the prominent memory advisory warning.
 */
enum class EngineSelectionMode(val wireValue: String) {
    AUTO("auto"),
    MANUAL_TIER_1("manual_tier_1"),
    MANUAL_TIER_2("manual_tier_2");

    val isManual: Boolean
        get() = this != AUTO
}

/**
 * Hardware and runtime capabilities used for Auto vs Manual Tier-1 / Tier-2 engine selection.
 */
data class DeviceCapabilities(
    val ramMb: Int = 4096,
    val cpuCores: Int = 4,
    val hasNpuOrFp16: Boolean = false,
    val batteryPercent: Int = 100,
    val lowPowerMode: Boolean = false,
    val engineMode: EngineSelectionMode = EngineSelectionMode.AUTO,
) {
    val totalRamGb: Double
        get() = ramMb / 1024.0

    fun formattedRamGb(): String = String.format(Locale.US, "%.1f GB", totalRamGb)

    val meetsTier2HardwareRequirements: Boolean
        get() = ramMb >= MIN_ENHANCED_RAM_MB &&
            hasNpuOrFp16 &&
            batteryPercent >= MIN_ENHANCED_BATTERY_PERCENT &&
            !lowPowerMode

    val recommendedTierInAutoMode: DeviceTier
        get() = if (meetsTier2HardwareRequirements) DeviceTier.ENHANCED else DeviceTier.STANDARD

    val shouldShowManualTier2Warning: Boolean
        get() = engineMode == EngineSelectionMode.MANUAL_TIER_2

    fun classifyTier(): DeviceTier = classifyDeviceTier(this)

    companion object {
        const val MIN_ENHANCED_RAM_MB = 6144
        const val MIN_ENHANCED_BATTERY_PERCENT = 15

        fun classifyDeviceTier(caps: DeviceCapabilities): DeviceTier {
            return when (caps.engineMode) {
                EngineSelectionMode.AUTO -> {
                    if (caps.meetsTier2HardwareRequirements) {
                        DeviceTier.ENHANCED
                    } else {
                        DeviceTier.STANDARD
                    }
                }
                EngineSelectionMode.MANUAL_TIER_1 -> DeviceTier.STANDARD
                EngineSelectionMode.MANUAL_TIER_2 -> DeviceTier.ENHANCED
            }
        }
    }
}

/**
 * Monitored Android app & communication sources for cross-app AI ad & phishing protection
 * and Statistics Screen per-source breakdown.
 */
enum class MonitoredAppSource(val displayName: String) {
    YOUTUBE("YouTube"),
    INSTAGRAM("Instagram"),
    SMS_MESSAGES("SMS Messages"),
    EMAIL("Email"),
    WEB_BROWSER("Web Browser"),
    PHONE_CALLS("Phone Calls");

    companion object {
        private val YOUTUBE_PACKAGES = setOf("com.google.android.youtube")
        private val INSTAGRAM_PACKAGES = setOf("com.instagram.android")
        private val SMS_PACKAGES = setOf(
            "com.google.android.apps.messaging",
            "com.samsung.android.messaging",
            "com.android.mms",
            "com.whatsapp",
            "com.whatsapp.w4b",
        )
        private val EMAIL_PACKAGES = setOf(
            "com.google.android.gm",
            "com.microsoft.office.outlook",
            "com.yahoo.mobile.client.android.mail",
            "com.samsung.android.email.provider",
        )
        private val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.microsoft.emmx",
            "com.sec.android.app.sbrowser",
            "com.opera.browser",
            "com.brave.browser",
            "com.duckduckgo.mobile.android",
        )

        fun fromPackageName(packageName: String): MonitoredAppSource = when {
            packageName in YOUTUBE_PACKAGES -> YOUTUBE
            packageName in INSTAGRAM_PACKAGES -> INSTAGRAM
            packageName in SMS_PACKAGES -> SMS_MESSAGES
            packageName in EMAIL_PACKAGES -> EMAIL
            packageName in BROWSER_PACKAGES -> WEB_BROWSER
            else -> WEB_BROWSER
        }
    }
}

enum class StatsTimeframe(val label: String) {
    TODAY("Today"),
    THIS_WEEK("This Week"),
    ALL_TIME("All-Time"),
}

data class StatisticsSnapshot(
    val aiContentFlagged: Int,
    val phishingSitesBlocked: Int,
    val aiAdLinksBlocked: Int,
    val scamCallsAndVoicesBlocked: Int,
    val estimatedHkdSaved: Long,
) {
    val totalThreatsIntercepted: Int
        get() = aiContentFlagged + phishingSitesBlocked + aiAdLinksBlocked + scamCallsAndVoicesBlocked
}

data class AppSourceStat(
    val source: MonitoredAppSource,
    val aiFlagged: Int = 0,
    val phishingBlocked: Int = 0,
    val aiAdLinksBlocked: Int = 0,
    val scamCallsBlocked: Int = 0,
) {
    val totalBlocked: Int
        get() = aiFlagged + phishingBlocked + aiAdLinksBlocked + scamCallsBlocked
}

data class DailyActivityBar(
    val dayLabel: String,
    val aiFlagged: Int,
    val phishingBlocked: Int,
    val aiLinksBlocked: Int,
    val scamCallsBlocked: Int,
) {
    val total: Int
        get() = aiFlagged + phishingBlocked + aiLinksBlocked + scamCallsBlocked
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
) {
    val isPhishingWebsite: Boolean
        get() = action == InterventionAction.BLOCK_PHISHING_WITH_MODAL ||
            modalTitleKey == "modal_phishing_warning_title"
}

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
    val modalPhishingWarningTitle: String = "Scam Website Warning",
    val modalPhishingWarningBody: String = "This is a scam website. It might steal your personal information or money.",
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
    val strings: Map<String, String> = emptyMap(),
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
    val phishingBlocked: Int = 0,
    val linksBlocked: Int = 0,
    val callsScreened: Int = 0,
    val scamCallsBlocked: Int = 0,
    val clonedVoicesBlocked: Int = 0,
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

data class OfflineModelStatus(
    val modelFileName: String = "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf",
    val isInstalled: Boolean = false,
    val sha256Verified: Boolean = false,
    val sizeMb: Int = 940,
)
