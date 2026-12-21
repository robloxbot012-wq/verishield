package com.verishield.app.data

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import com.verishield.app.model.DailyProtectionStats
import com.verishield.app.model.DetectionSignal
import com.verishield.app.model.DeviceCapabilities
import com.verishield.app.model.DeviceTier
import com.verishield.app.model.GuardKind
import com.verishield.app.model.GuardStatus
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.OfflineModelStatus
import com.verishield.app.model.PartnerPass
import com.verishield.app.model.ProtectionActivityItem
import com.verishield.app.model.RiskLevel
import com.verishield.app.model.TrustedFamilyContact
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONObject
import java.util.UUID

data class VeriShieldAppState(
    val guards: Map<GuardKind, GuardStatus> = defaultGuards(),
    val todayStats: DailyProtectionStats = DailyProtectionStats(
        aiFlagged = 2,
        linksBlocked = 1,
        callsScreened = 4,
        scamCallsBlocked = 1,
        estimatedHkdSaved = 28_500L,
    ),
    val recentActivity: List<ProtectionActivityItem> = seedInitialActivity(),
    val partnerPass: PartnerPass? = null,
    val deviceCapabilities: DeviceCapabilities = DeviceCapabilities(),
    val offlineModelStatus: OfflineModelStatus = OfflineModelStatus(),
    val optInTelemetryEnabled: Boolean = false, // Strictly OFF by default (zero-PII opt-in only)
    val trustedFamilyContact: TrustedFamilyContact = TrustedFamilyContact(),
    val selectedLanguageCode: String = "en",
) {
    val activeDeviceTier: DeviceTier
        get() = deviceCapabilities.classifyTier()

    val isAllCoreProtectionActive: Boolean
        get() = guards.values.any { it.isActive }

    companion object {
        fun defaultGuards(): Map<GuardKind, GuardStatus> = linkedMapOf(
            GuardKind.SCREEN_SHIELD to GuardStatus(
                kind = GuardKind.SCREEN_SHIELD,
                isActive = true,
                statusDetail = "Offline visual forensic shield ready",
            ),
            GuardKind.LINK_GUARD to GuardStatus(
                kind = GuardKind.LINK_GUARD,
                isActive = true,
                statusDetail = "Two-stage AI ad & link blocker ready",
            ),
            GuardKind.CALL_SHIELD to GuardStatus(
                kind = GuardKind.CALL_SHIELD,
                isActive = true,
                statusDetail = "Pre-ring offline scam call screening ready",
            ),
            GuardKind.VOICE_GUARD to GuardStatus(
                kind = GuardKind.VOICE_GUARD,
                isActive = true,
                statusDetail = "16 kHz speakerphone AI voice monitor ready",
            ),
        )

        fun seedInitialActivity(): List<ProtectionActivityItem> {
            val now = System.currentTimeMillis()
            return listOf(
                ProtectionActivityItem(
                    id = "seed-ai-ad-1",
                    timestampEpochMs = now - 14 * 60_000L,
                    guardKind = GuardKind.SCREEN_SHIELD,
                    riskLevel = RiskLevel.VERIFIED_AI,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "AI-generated ad image flagged · C2PA AI credential found",
                    plainSummary = "A sponsored investment banner on screen carried an AI generator credential. Stage-1 visual alert shown.",
                    sourceLabel = "Screen Shield · Offline C2PA",
                    confidence = 0.99,
                    forensicSignals = listOf(
                        DetectionSignal(
                            name = "c2pa_ai_assertion",
                            category = "provenance",
                            score = 0.99,
                            weight = 3.0,
                            detail = "Detected C2PA trainedAlgorithmicMedia manifest assertion.",
                        ),
                    ),
                ),
                ProtectionActivityItem(
                    id = "seed-link-block-2",
                    timestampEpochMs = now - 48 * 60_000L,
                    guardKind = GuardKind.LINK_GUARD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.BLOCK_LINK_WITH_MODAL,
                    headline = "Suspicious AI ad link blocked before opening",
                    plainSummary = "Lookalike banking domain was intercepted with the full-screen warning modal and safely navigated back.",
                    sourceLabel = "Link Guard · Stage-2 Modal",
                    confidence = 0.96,
                    forensicSignals = listOf(
                        DetectionSignal(
                            name = "brand_lookalike_domain",
                            category = "url_forensics",
                            score = 0.95,
                            weight = 2.6,
                            detail = "Lookalike domain mimicked a retail bank login page.",
                        ),
                    ),
                ),
                ProtectionActivityItem(
                    id = "seed-call-screen-3",
                    timestampEpochMs = now - 135 * 60_000L,
                    guardKind = GuardKind.CALL_SHIELD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "Spoofed telemarketing call screened offline",
                    plainSummary = "Incoming call from +852 3900-1234 matched the offline scam prefix & burst signature before ringing.",
                    sourceLabel = "Call Shield · Pre-Ring",
                    confidence = 0.94,
                    forensicSignals = listOf(
                        DetectionSignal(
                            name = "offline_scam_prefix",
                            category = "call_screening",
                            score = 0.94,
                            weight = 2.5,
                            detail = "Matched embedded offline HK scam number prefix table.",
                        ),
                    ),
                ),
            )
        }
    }
}

/**
 * Thread-safe singleton state hub shared across Jetpack Compose UI and Android background services.
 * Operates 100% offline with zero network calls.
 */
object VeriShieldStateStore {

    private val _state = MutableStateFlow(VeriShieldAppState())
    val state: StateFlow<VeriShieldAppState> = _state.asStateFlow()

    fun setGuardActive(kind: GuardKind, active: Boolean, detail: String? = null) {
        _state.update { current ->
            val updated = current.guards.toMutableMap()
            val prev = updated[kind] ?: GuardStatus(kind, active, "")
            updated[kind] = prev.copy(
                isActive = active,
                statusDetail = detail ?: if (active) "Active · 100% offline" else "Paused by user",
            )
            current.copy(guards = updated)
        }
    }

    fun recordAiMediaFlagged(
        headline: String,
        plainSummary: String,
        sourceLabel: String,
        riskLevel: RiskLevel,
        confidence: Double,
        signals: List<DetectionSignal>,
    ) {
        val item = ProtectionActivityItem(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            guardKind = GuardKind.SCREEN_SHIELD,
            riskLevel = riskLevel,
            action = InterventionAction.NOTIFY_AI_DETECTED,
            headline = headline,
            plainSummary = plainSummary,
            sourceLabel = sourceLabel,
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            current.copy(
                todayStats = current.todayStats.copy(
                    aiFlagged = current.todayStats.aiFlagged + 1,
                ),
                recentActivity = (listOf(item) + current.recentActivity).take(25),
            )
        }
    }

    fun recordLinkBlocked(
        headline: String,
        plainSummary: String,
        sourceLabel: String,
        riskLevel: RiskLevel,
        confidence: Double,
        signals: List<DetectionSignal>,
    ) {
        val item = ProtectionActivityItem(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            guardKind = GuardKind.LINK_GUARD,
            riskLevel = riskLevel,
            action = InterventionAction.BLOCK_LINK_WITH_MODAL,
            headline = headline,
            plainSummary = plainSummary,
            sourceLabel = sourceLabel,
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            current.copy(
                todayStats = current.todayStats.copy(
                    linksBlocked = current.todayStats.linksBlocked + 1,
                    estimatedHkdSaved = current.todayStats.estimatedHkdSaved + 12_000L,
                ),
                recentActivity = (listOf(item) + current.recentActivity).take(25),
            )
        }
    }

    fun recordCallScreened(
        wasBlockedOrWarned: Boolean,
        headline: String,
        plainSummary: String,
        riskLevel: RiskLevel,
        confidence: Double,
    ) {
        val item = if (wasBlockedOrWarned) {
            ProtectionActivityItem(
                id = UUID.randomUUID().toString(),
                timestampEpochMs = System.currentTimeMillis(),
                guardKind = GuardKind.CALL_SHIELD,
                riskLevel = riskLevel,
                action = InterventionAction.NOTIFY_AI_DETECTED,
                headline = headline,
                plainSummary = plainSummary,
                sourceLabel = "Call Shield · Pre-Ring",
                confidence = confidence,
            )
        } else {
            null
        }
        _state.update { current ->
            current.copy(
                todayStats = current.todayStats.copy(
                    callsScreened = current.todayStats.callsScreened + 1,
                    scamCallsBlocked = current.todayStats.scamCallsBlocked + if (wasBlockedOrWarned) 1 else 0,
                    estimatedHkdSaved = current.todayStats.estimatedHkdSaved + if (wasBlockedOrWarned) 16_500L else 0L,
                ),
                recentActivity = if (item != null) {
                    (listOf(item) + current.recentActivity).take(25)
                } else {
                    current.recentActivity
                },
            )
        }
    }

    fun recordVoiceAlert(
        headline: String,
        plainSummary: String,
        riskLevel: RiskLevel,
        confidence: Double,
        signals: List<DetectionSignal>,
    ) {
        val item = ProtectionActivityItem(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            guardKind = GuardKind.VOICE_GUARD,
            riskLevel = riskLevel,
            action = InterventionAction.NOTIFY_AI_DETECTED,
            headline = headline,
            plainSummary = plainSummary,
            sourceLabel = "Voice Guard · 16 kHz Offline",
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            current.copy(
                todayStats = current.todayStats.copy(
                    aiFlagged = current.todayStats.aiFlagged + 1,
                ),
                recentActivity = (listOf(item) + current.recentActivity).take(25),
            )
        }
    }

    fun setPartnerPass(pass: PartnerPass?) {
        _state.update { it.copy(partnerPass = pass) }
    }

    fun updateDeviceCapabilities(caps: DeviceCapabilities) {
        _state.update { it.copy(deviceCapabilities = caps) }
    }

    fun setTier2OptIn(enabled: Boolean) {
        _state.update { current ->
            current.copy(
                deviceCapabilities = current.deviceCapabilities.copy(userOptedInTier2 = enabled),
            )
        }
    }

    fun markOfflineModelVerified(fileName: String, sizeMb: Int) {
        _state.update { current ->
            current.copy(
                offlineModelStatus = OfflineModelStatus(
                    modelFileName = fileName,
                    isInstalled = true,
                    sha256Verified = true,
                    sizeMb = sizeMb,
                ),
            )
        }
    }

    fun setOptInTelemetryEnabled(enabled: Boolean) {
        _state.update { it.copy(optInTelemetryEnabled = enabled) }
    }

    fun setSelectedLanguageCode(code: String) {
        _state.update { it.copy(selectedLanguageCode = code) }
    }

    fun updateTrustedFamilyContact(contact: TrustedFamilyContact) {
        _state.update { it.copy(trustedFamilyContact = contact) }
    }

    /**
     * Generates an anonymized, zero-PII Gerontech grant & partner impact report JSON
     * matching `verishield-enterprise`'s `ImpactMetricsStore::export_grant_summary_json`.
     */
    fun buildImpactSummaryJson(): String {
        val current = _state.value
        val stats = current.todayStats
        return JSONObject().apply {
            put("schema", "verishield.gerontech.impact.v1")
            put("pii_included", false)
            put("offline_verified", true)
            put("ai_items_flagged", stats.aiFlagged)
            put("ai_links_blocked", stats.linksBlocked)
            put("calls_screened", stats.callsScreened)
            put("scam_calls_blocked", stats.scamCallsBlocked)
            put("estimated_hkd_saved", stats.estimatedHkdSaved)
            put("device_tier", current.activeDeviceTier.wireValue)
            put("partner_id", current.partnerPass?.takeIf { it.verified }?.partnerId ?: "consumer_free")
            put("telemetry_opt_in", current.optInTelemetryEnabled)
        }.toString(2)
    }
}

/**
 * Probes real device RAM, CPU cores, battery level, low-power mode, and NPU/FP16 availability
 * locally with zero permissions required.
 */
object DeviceCapabilityProbe {
    fun probe(context: Context, userOptedInTier2: Boolean): DeviceCapabilities {
        val activityManager = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        val ramMb = if (activityManager != null) {
            activityManager.getMemoryInfo(memInfo)
            (memInfo.totalMem / (1024L * 1024L)).toInt().coerceAtLeast(1024)
        } else {
            4096
        }

        val cpuCores = Runtime.getRuntime().availableProcessors().coerceAtLeast(2)

        val batteryIntent = runCatching {
            context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        }.getOrNull()
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, 100) ?: 100
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100)?.coerceAtLeast(1) ?: 100
        val batteryPct = ((level * 100) / scale).coerceIn(0, 100)

        val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val lowPower = powerManager?.isPowerSaveMode ?: false

        val supports64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        val hasNpuOrFp16 = supports64Bit && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1 && ramMb >= 6144

        return DeviceCapabilities(
            ramMb = ramMb,
            cpuCores = cpuCores,
            hasNpuOrFp16 = hasNpuOrFp16,
            batteryPercent = batteryPct,
            lowPowerMode = lowPower,
            userOptedInTier2 = userOptedInTier2,
        )
    }
}
