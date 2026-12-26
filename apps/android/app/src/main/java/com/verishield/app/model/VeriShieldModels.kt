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
 * Dynamic, general app-name resolver for universal cross-app protection and StatisticsScreen
 * per-source grouping. On-device [android.content.pm.PackageManager.getApplicationLabel] is
 * queried first; this pure-Kotlin resolver provides clean fallback display names for well-known
 * browsers, email clients, social apps, and any arbitrary package name.
 */
object AppSourceResolver {
    const val PHONE_CALLS: String = "Phone Calls"
    const val UNKNOWN_APP: String = "Other App"

    private val KNOWN_PACKAGE_LABELS: Map<String, String> = mapOf(
        // Web Browsers
        "com.android.chrome" to "Chrome",
        "com.chrome.beta" to "Chrome",
        "com.chrome.dev" to "Chrome",
        "com.microsoft.emmx" to "Microsoft Edge",
        "com.microsoft.bing" to "Bing",
        "org.mozilla.firefox" to "Firefox",
        "com.brave.browser" to "Brave",
        "com.duckduckgo.mobile.android" to "DuckDuckGo",
        "com.sec.android.app.sbrowser" to "Samsung Internet",
        "com.opera.browser" to "Opera",
        "com.opera.mini.native" to "Opera Mini",
        "com.vivaldi.browser" to "Vivaldi",
        // Email Clients
        "com.google.android.gm" to "Gmail",
        "com.microsoft.office.outlook" to "Outlook",
        "com.yahoo.mobile.client.android.mail" to "Yahoo Mail",
        "com.samsung.android.email.provider" to "Samsung Email",
        "ch.protonmail.android" to "Proton Mail",
        "com.readdle.spark" to "Spark Mail",
        "com.fsck.k9" to "K-9 Mail",
        "net.thunderbird.android" to "Thunderbird",
        // Social, Video & Chat Apps
        "com.google.android.youtube" to "YouTube",
        "com.instagram.android" to "Instagram",
        "com.whatsapp" to "WhatsApp",
        "com.whatsapp.w4b" to "WhatsApp Business",
        "org.telegram.messenger" to "Telegram",
        "jp.naver.line.android" to "LINE",
        "com.tencent.mm" to "WeChat",
        "com.facebook.katana" to "Facebook",
        "com.facebook.orca" to "Messenger",
        "com.twitter.android" to "X",
        "com.zhiliaoapp.musically" to "TikTok",
        "com.ss.android.ugc.trill" to "TikTok",
        "com.reddit.frontpage" to "Reddit",
        "com.linkedin.android" to "LinkedIn",
    )

    fun resolveDisplayName(packageName: String, systemAppLabel: String? = null): String {
        val trimmedLabel = systemAppLabel?.trim().orEmpty()
        if (trimmedLabel.isNotEmpty() && !trimmedLabel.contains('.')) {
            return trimmedLabel
        }
        val normalizedPkg = packageName.trim().lowercase(Locale.US)
        if (normalizedPkg.isEmpty()) return UNKNOWN_APP
        KNOWN_PACKAGE_LABELS[normalizedPkg]?.let { return it }

        val segments = normalizedPkg.split('.').filter {
            it.isNotBlank() && it !in setOf("com", "org", "net", "io", "app", "android", "mobile", "client", "provider")
        }
        val rawName = segments.lastOrNull() ?: normalizedPkg.substringAfterLast('.')
        return rawName
            .split('_', '-')
            .filter { it.isNotBlank() }
            .joinToString(" ") { part ->
                part.replaceFirstChar { ch -> ch.titlecase(Locale.US) }
            }
            .ifBlank { UNKNOWN_APP }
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
) {
    val totalThreatsIntercepted: Int
        get() = aiContentFlagged + phishingSitesBlocked + aiAdLinksBlocked + scamCallsAndVoicesBlocked
}

data class AppSourceStat(
    val sourceName: String,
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
    val sourceAppName: String = AppSourceResolver.UNKNOWN_APP,
    val confidence: Double,
    val forensicSignals: List<DetectionSignal> = emptyList(),
)

/**
 * Single integrated Tier-2 offline model (`Llama 3.2 1B (Q4_K_M)`) automatically loaded
 * and run by VeriShield's proprietary Rust engine (`VeriShieldCore`) with zero user model
 * picker or manual file sideloading.
 */
data class OfflineModelStatus(
    val modelId: String = INTEGRATED_MODEL_ID,
    val displayName: String = INTEGRATED_MODEL_DISPLAY_NAME,
    val modelFileName: String = INTEGRATED_MODEL_FILE_NAME,
    val engineLabel: String = PROPRIETARY_RUST_ENGINE_LABEL,
    val isAutoLoaded: Boolean = true,
    val isInstalled: Boolean = true,
    val sha256Verified: Boolean = true,
    val sizeMb: Int = INTEGRATED_MODEL_SIZE_MB,
) {
    companion object {
        const val INTEGRATED_MODEL_ID = "Llama-3.2-1B-Instruct-Q4_K_M"
        const val INTEGRATED_MODEL_DISPLAY_NAME = "Llama 3.2 1B (Q4_K_M)"
        const val INTEGRATED_MODEL_FILE_NAME = "llama-3.2-1b-instruct-q4_k_m.gguf"
        const val PROPRIETARY_RUST_ENGINE_LABEL = "Proprietary Rust Engine"
        const val INTEGRATED_MODEL_SIZE_MB = 808
    }
}
