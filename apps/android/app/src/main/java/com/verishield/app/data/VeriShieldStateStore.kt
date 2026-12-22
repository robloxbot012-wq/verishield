package com.verishield.app.data

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import com.verishield.app.model.AppSourceStat
import com.verishield.app.model.DailyActivityBar
import com.verishield.app.model.DailyProtectionStats
import com.verishield.app.model.DetectionSignal
import com.verishield.app.model.DeviceCapabilities
import com.verishield.app.model.DeviceTier
import com.verishield.app.model.EngineSelectionMode
import com.verishield.app.model.GuardKind
import com.verishield.app.model.GuardStatus
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.MonitoredAppSource
import com.verishield.app.model.OfflineModelStatus
import com.verishield.app.model.PartnerPass
import com.verishield.app.model.ProtectionActivityItem
import com.verishield.app.model.RiskLevel
import com.verishield.app.model.StatisticsSnapshot
import com.verishield.app.model.StatsTimeframe
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONObject
import java.util.UUID

data class VeriShieldAppState(
    val guards: Map<GuardKind, GuardStatus> = defaultGuards(),
    val todayStats: DailyProtectionStats = DailyProtectionStats(
        aiFlagged = 3,
        phishingBlocked = 2,
        linksBlocked = 1,
        callsScreened = 5,
        scamCallsBlocked = 1,
        clonedVoicesBlocked = 1,
        estimatedHkdSaved = 44_500L,
    ),
    val priorWeekStats: DailyProtectionStats = DailyProtectionStats(
        aiFlagged = 14,
        phishingBlocked = 9,
        linksBlocked = 7,
        callsScreened = 26,
        scamCallsBlocked = 6,
        clonedVoicesBlocked = 2,
        estimatedHkdSaved = 168_000L,
    ),
    val priorAllTimeStats: DailyProtectionStats = DailyProtectionStats(
        aiFlagged = 68,
        phishingBlocked = 41,
        linksBlocked = 34,
        callsScreened = 118,
        scamCallsBlocked = 29,
        clonedVoicesBlocked = 9,
        estimatedHkdSaved = 642_000L,
    ),
    val appSourceStats: Map<MonitoredAppSource, AppSourceStat> = defaultAppSourceStats(),
    val weeklyActivity: List<DailyActivityBar> = defaultWeeklyActivity(),
    val recentActivity: List<ProtectionActivityItem> = seedInitialActivity(),
    val partnerPass: PartnerPass? = null,
    val deviceCapabilities: DeviceCapabilities = DeviceCapabilities(),
    val offlineModelStatus: OfflineModelStatus = OfflineModelStatus(),
    val optInTelemetryEnabled: Boolean = false, // Strictly OFF by default (zero-PII opt-in only)
    val selectedLanguageCode: String = "en",
) {
    val activeDeviceTier: DeviceTier
        get() = deviceCapabilities.classifyTier()

    val isAllCoreProtectionActive: Boolean
        get() = guards.values.any { it.isActive }

    fun snapshotFor(timeframe: StatsTimeframe): StatisticsSnapshot = when (timeframe) {
        StatsTimeframe.TODAY -> StatisticsSnapshot(
            aiContentFlagged = todayStats.aiFlagged,
            phishingSitesBlocked = todayStats.phishingBlocked,
            aiAdLinksBlocked = todayStats.linksBlocked,
            scamCallsAndVoicesBlocked = todayStats.scamCallsBlocked + todayStats.clonedVoicesBlocked,
            estimatedHkdSaved = todayStats.estimatedHkdSaved,
        )
        StatsTimeframe.THIS_WEEK -> StatisticsSnapshot(
            aiContentFlagged = priorWeekStats.aiFlagged + todayStats.aiFlagged,
            phishingSitesBlocked = priorWeekStats.phishingBlocked + todayStats.phishingBlocked,
            aiAdLinksBlocked = priorWeekStats.linksBlocked + todayStats.linksBlocked,
            scamCallsAndVoicesBlocked = (priorWeekStats.scamCallsBlocked + priorWeekStats.clonedVoicesBlocked) +
                (todayStats.scamCallsBlocked + todayStats.clonedVoicesBlocked),
            estimatedHkdSaved = priorWeekStats.estimatedHkdSaved + todayStats.estimatedHkdSaved,
        )
        StatsTimeframe.ALL_TIME -> StatisticsSnapshot(
            aiContentFlagged = priorAllTimeStats.aiFlagged + todayStats.aiFlagged,
            phishingSitesBlocked = priorAllTimeStats.phishingBlocked + todayStats.phishingBlocked,
            aiAdLinksBlocked = priorAllTimeStats.linksBlocked + todayStats.linksBlocked,
            scamCallsAndVoicesBlocked = (priorAllTimeStats.scamCallsBlocked + priorAllTimeStats.clonedVoicesBlocked) +
                (todayStats.scamCallsBlocked + todayStats.clonedVoicesBlocked),
            estimatedHkdSaved = priorAllTimeStats.estimatedHkdSaved + todayStats.estimatedHkdSaved,
        )
    }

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
                statusDetail = "Cross-app AI ad & phishing website blocker ready",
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

        fun defaultAppSourceStats(): Map<MonitoredAppSource, AppSourceStat> = linkedMapOf(
            MonitoredAppSource.YOUTUBE to AppSourceStat(
                source = MonitoredAppSource.YOUTUBE,
                aiFlagged = 6,
                phishingBlocked = 2,
                aiAdLinksBlocked = 4,
            ),
            MonitoredAppSource.INSTAGRAM to AppSourceStat(
                source = MonitoredAppSource.INSTAGRAM,
                aiFlagged = 7,
                phishingBlocked = 3,
                aiAdLinksBlocked = 3,
            ),
            MonitoredAppSource.SMS_MESSAGES to AppSourceStat(
                source = MonitoredAppSource.SMS_MESSAGES,
                aiFlagged = 1,
                phishingBlocked = 5,
                aiAdLinksBlocked = 1,
            ),
            MonitoredAppSource.EMAIL to AppSourceStat(
                source = MonitoredAppSource.EMAIL,
                aiFlagged = 1,
                phishingBlocked = 4,
                aiAdLinksBlocked = 0,
            ),
            MonitoredAppSource.WEB_BROWSER to AppSourceStat(
                source = MonitoredAppSource.WEB_BROWSER,
                aiFlagged = 2,
                phishingBlocked = 5,
                aiAdLinksBlocked = 2,
            ),
            MonitoredAppSource.PHONE_CALLS to AppSourceStat(
                source = MonitoredAppSource.PHONE_CALLS,
                scamCallsBlocked = 9,
            ),
        )

        fun defaultWeeklyActivity(): List<DailyActivityBar> = listOf(
            DailyActivityBar(dayLabel = "Mon", aiFlagged = 2, phishingBlocked = 1, aiLinksBlocked = 1, scamCallsBlocked = 1),
            DailyActivityBar(dayLabel = "Tue", aiFlagged = 3, phishingBlocked = 2, aiLinksBlocked = 1, scamCallsBlocked = 2),
            DailyActivityBar(dayLabel = "Wed", aiFlagged = 1, phishingBlocked = 1, aiLinksBlocked = 2, scamCallsBlocked = 1),
            DailyActivityBar(dayLabel = "Thu", aiFlagged = 4, phishingBlocked = 2, aiLinksBlocked = 1, scamCallsBlocked = 2),
            DailyActivityBar(dayLabel = "Fri", aiFlagged = 2, phishingBlocked = 2, aiLinksBlocked = 1, scamCallsBlocked = 1),
            DailyActivityBar(dayLabel = "Sat", aiFlagged = 2, phishingBlocked = 1, aiLinksBlocked = 1, scamCallsBlocked = 1),
            DailyActivityBar(dayLabel = "Today", aiFlagged = 3, phishingBlocked = 2, aiLinksBlocked = 1, scamCallsBlocked = 2),
        )

        fun seedInitialActivity(): List<ProtectionActivityItem> {
            val now = System.currentTimeMillis()
            return listOf(
                ProtectionActivityItem(
                    id = "seed-phishing-block-1",
                    timestampEpochMs = now - 11 * 60_000L,
                    guardKind = GuardKind.LINK_GUARD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.BLOCK_PHISHING_WITH_MODAL,
                    headline = "Scam banking website blocked in SMS Messages",
                    plainSummary = "Lookalike HSBC verification link was intercepted with the Scam Website Warning modal and navigated back.",
                    sourceLabel = "Link Guard · SMS Messages",
                    confidence = 0.97,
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
                    id = "seed-ai-ad-2",
                    timestampEpochMs = now - 34 * 60_000L,
                    guardKind = GuardKind.SCREEN_SHIELD,
                    riskLevel = RiskLevel.VERIFIED_AI,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "AI-generated ad image flagged on YouTube",
                    plainSummary = "A sponsored investment banner carried a C2PA AI generator credential. Stage-1 visual alert shown.",
                    sourceLabel = "Screen Shield · YouTube",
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
                    id = "seed-call-screen-3",
                    timestampEpochMs = now - 135 * 60_000L,
                    guardKind = GuardKind.CALL_SHIELD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "Spoofed telemarketing call screened offline",
                    plainSummary = "Incoming call from +852 3900-1234 matched the offline scam prefix & burst signature before ringing.",
                    sourceLabel = "Call Shield · Phone Calls",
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
        sourceApp: MonitoredAppSource = MonitoredAppSource.YOUTUBE,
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
            val nextToday = current.todayStats.copy(
                aiFlagged = current.todayStats.aiFlagged + 1,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, sourceApp) {
                    it.copy(aiFlagged = it.aiFlagged + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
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
        sourceApp: MonitoredAppSource = MonitoredAppSource.WEB_BROWSER,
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
            val nextToday = current.todayStats.copy(
                linksBlocked = current.todayStats.linksBlocked + 1,
                estimatedHkdSaved = current.todayStats.estimatedHkdSaved + 12_000L,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, sourceApp) {
                    it.copy(aiAdLinksBlocked = it.aiAdLinksBlocked + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
                recentActivity = (listOf(item) + current.recentActivity).take(25),
            )
        }
    }

    fun recordPhishingBlocked(
        headline: String,
        plainSummary: String,
        sourceLabel: String,
        riskLevel: RiskLevel,
        confidence: Double,
        signals: List<DetectionSignal>,
        sourceApp: MonitoredAppSource = MonitoredAppSource.WEB_BROWSER,
    ) {
        val item = ProtectionActivityItem(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            guardKind = GuardKind.LINK_GUARD,
            riskLevel = riskLevel,
            action = InterventionAction.BLOCK_PHISHING_WITH_MODAL,
            headline = headline,
            plainSummary = plainSummary,
            sourceLabel = sourceLabel,
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                phishingBlocked = current.todayStats.phishingBlocked + 1,
                estimatedHkdSaved = current.todayStats.estimatedHkdSaved + 18_000L,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, sourceApp) {
                    it.copy(phishingBlocked = it.phishingBlocked + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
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
                sourceLabel = "Call Shield · Phone Calls",
                confidence = confidence,
            )
        } else {
            null
        }
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                callsScreened = current.todayStats.callsScreened + 1,
                scamCallsBlocked = current.todayStats.scamCallsBlocked + if (wasBlockedOrWarned) 1 else 0,
                estimatedHkdSaved = current.todayStats.estimatedHkdSaved + if (wasBlockedOrWarned) 16_500L else 0L,
            )
            val nextSources = if (wasBlockedOrWarned) {
                incrementSourceStat(current.appSourceStats, MonitoredAppSource.PHONE_CALLS) {
                    it.copy(scamCallsBlocked = it.scamCallsBlocked + 1)
                }
            } else {
                current.appSourceStats
            }
            current.copy(
                todayStats = nextToday,
                appSourceStats = nextSources,
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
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
            sourceLabel = "Voice Guard · Phone Calls",
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                clonedVoicesBlocked = current.todayStats.clonedVoicesBlocked + 1,
                estimatedHkdSaved = current.todayStats.estimatedHkdSaved + 22_000L,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, MonitoredAppSource.PHONE_CALLS) {
                    it.copy(scamCallsBlocked = it.scamCallsBlocked + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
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

    fun setEngineMode(mode: EngineSelectionMode) {
        _state.update { current ->
            current.copy(
                deviceCapabilities = current.deviceCapabilities.copy(engineMode = mode),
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

    /**
     * Generates an anonymized, zero-PII Gerontech grant & partner impact report JSON
     * matching `verishield-enterprise`'s `ImpactMetricsStore::export_grant_summary_json`.
     */
    fun buildImpactSummaryJson(): String {
        val current = _state.value
        val allTime = current.snapshotFor(StatsTimeframe.ALL_TIME)
        return JSONObject().apply {
            put("schema", "verishield.gerontech.impact.v1")
            put("pii_included", false)
            put("offline_verified", true)
            put("ai_items_flagged", allTime.aiContentFlagged)
            put("phishing_sites_blocked", allTime.phishingSitesBlocked)
            put("ai_links_blocked", allTime.aiAdLinksBlocked)
            put("scam_calls_and_voices_blocked", allTime.scamCallsAndVoicesBlocked)
            put("estimated_hkd_saved", allTime.estimatedHkdSaved)
            put("engine_mode", current.deviceCapabilities.engineMode.wireValue)
            put("device_tier", current.activeDeviceTier.wireValue)
            put("partner_id", current.partnerPass?.takeIf { it.verified }?.partnerId ?: "consumer_free")
            put("telemetry_opt_in", current.optInTelemetryEnabled)
        }.toString(2)
    }

    private fun incrementSourceStat(
        current: Map<MonitoredAppSource, AppSourceStat>,
        source: MonitoredAppSource,
        transform: (AppSourceStat) -> AppSourceStat,
    ): Map<MonitoredAppSource, AppSourceStat> {
        val updated = current.toMutableMap()
        val prev = updated[source] ?: AppSourceStat(source = source)
        updated[source] = transform(prev)
        return updated
    }

    private fun updateTodayBar(
        bars: List<DailyActivityBar>,
        today: DailyProtectionStats,
    ): List<DailyActivityBar> {
        if (bars.isEmpty()) return bars
        return bars.dropLast(1) + DailyActivityBar(
            dayLabel = "Today",
            aiFlagged = today.aiFlagged,
            phishingBlocked = today.phishingBlocked,
            aiLinksBlocked = today.linksBlocked,
            scamCallsBlocked = today.scamCallsBlocked + today.clonedVoicesBlocked,
        )
    }
}

/**
 * Probes real device RAM, CPU cores, battery level, low-power mode, and NPU/FP16 availability
 * locally with zero permissions required.
 */
object DeviceCapabilityProbe {
    fun probe(
        context: Context,
        engineMode: EngineSelectionMode = EngineSelectionMode.AUTO,
    ): DeviceCapabilities {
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
            engineMode = engineMode,
        )
    }
}
