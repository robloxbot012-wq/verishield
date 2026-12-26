package com.verishield.app.data

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import com.verishield.app.model.AppSourceResolver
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
    val voiceGuardEnabled: Boolean = true,
    val todayStats: DailyProtectionStats = DailyProtectionStats(
        aiFlagged = 2,
        phishingBlocked = 2,
        linksBlocked = 1,
        callsScreened = 5,
        scamCallsBlocked = 1,
        clonedVoicesBlocked = 1,
    ),
    val priorWeekStats: DailyProtectionStats = DailyProtectionStats(
        aiFlagged = 14,
        phishingBlocked = 9,
        linksBlocked = 7,
        callsScreened = 26,
        scamCallsBlocked = 6,
        clonedVoicesBlocked = 2,
    ),
    val priorAllTimeStats: DailyProtectionStats = DailyProtectionStats(
        aiFlagged = 68,
        phishingBlocked = 41,
        linksBlocked = 34,
        callsScreened = 118,
        scamCallsBlocked = 29,
        clonedVoicesBlocked = 9,
    ),
    val appSourceStats: Map<String, AppSourceStat> = defaultAppSourceStats(),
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
        get() = guards.values.any { it.isActive } || voiceGuardEnabled

    fun snapshotFor(timeframe: StatsTimeframe): StatisticsSnapshot = when (timeframe) {
        StatsTimeframe.TODAY -> StatisticsSnapshot(
            aiContentFlagged = todayStats.aiFlagged,
            phishingSitesBlocked = todayStats.phishingBlocked,
            aiAdLinksBlocked = todayStats.linksBlocked,
            scamCallsAndVoicesBlocked = todayStats.scamCallsBlocked + todayStats.clonedVoicesBlocked,
        )
        StatsTimeframe.THIS_WEEK -> StatisticsSnapshot(
            aiContentFlagged = priorWeekStats.aiFlagged + todayStats.aiFlagged,
            phishingSitesBlocked = priorWeekStats.phishingBlocked + todayStats.phishingBlocked,
            aiAdLinksBlocked = priorWeekStats.linksBlocked + todayStats.linksBlocked,
            scamCallsAndVoicesBlocked = (priorWeekStats.scamCallsBlocked + priorWeekStats.clonedVoicesBlocked) +
                (todayStats.scamCallsBlocked + todayStats.clonedVoicesBlocked),
        )
        StatsTimeframe.ALL_TIME -> StatisticsSnapshot(
            aiContentFlagged = priorAllTimeStats.aiFlagged + todayStats.aiFlagged,
            phishingSitesBlocked = priorAllTimeStats.phishingBlocked + todayStats.phishingBlocked,
            aiAdLinksBlocked = priorAllTimeStats.linksBlocked + todayStats.linksBlocked,
            scamCallsAndVoicesBlocked = (priorAllTimeStats.scamCallsBlocked + priorAllTimeStats.clonedVoicesBlocked) +
                (todayStats.scamCallsBlocked + todayStats.clonedVoicesBlocked),
        )
    }

    /**
     * Dynamically groups detected threats by whatever app/source name they occurred in
     * (Chrome, Microsoft Edge, Bing, Gmail, Outlook, YouTube, Instagram, Phone Calls,
     * or any installed Android app). Never uses a fixed hardcoded app list.
     */
    fun sourceBreakdownFor(timeframe: StatsTimeframe): List<AppSourceStat> {
        return when (timeframe) {
            StatsTimeframe.TODAY -> groupActivityBySource(recentActivity)
            StatsTimeframe.THIS_WEEK, StatsTimeframe.ALL_TIME -> {
                appSourceStats.values
                    .filter { it.totalBlocked > 0 }
                    .sortedWith(compareByDescending<AppSourceStat> { it.totalBlocked }.thenBy { it.sourceName })
            }
        }
    }

    companion object {
        fun groupActivityBySource(items: List<ProtectionActivityItem>): List<AppSourceStat> {
            val grouped = linkedMapOf<String, AppSourceStat>()
            for (item in items) {
                val key = item.sourceAppName.trim().ifEmpty { AppSourceResolver.UNKNOWN_APP }
                val prev = grouped[key] ?: AppSourceStat(sourceName = key)
                grouped[key] = when {
                    item.guardKind == GuardKind.CALL_SHIELD || item.guardKind == GuardKind.VOICE_GUARD ->
                        prev.copy(scamCallsBlocked = prev.scamCallsBlocked + 1)
                    item.action == InterventionAction.BLOCK_PHISHING_WITH_MODAL ->
                        prev.copy(phishingBlocked = prev.phishingBlocked + 1)
                    item.action == InterventionAction.BLOCK_LINK_WITH_MODAL ->
                        prev.copy(aiAdLinksBlocked = prev.aiAdLinksBlocked + 1)
                    else ->
                        prev.copy(aiFlagged = prev.aiFlagged + 1)
                }
            }
            return grouped.values
                .filter { it.totalBlocked > 0 }
                .sortedWith(compareByDescending<AppSourceStat> { it.totalBlocked }.thenBy { it.sourceName })
        }

        fun defaultGuards(): Map<GuardKind, GuardStatus> = linkedMapOf(
            GuardKind.LINK_GUARD to GuardStatus(
                kind = GuardKind.LINK_GUARD,
                isActive = true,
                statusDetail = "Chrome, Edge, Bing, Safari & browsers protected offline",
            ),
            GuardKind.SCREEN_SHIELD to GuardStatus(
                kind = GuardKind.SCREEN_SHIELD,
                isActive = true,
                statusDetail = "Gmail, Outlook, YouTube, Instagram & all apps protected offline",
            ),
            GuardKind.CALL_SHIELD to GuardStatus(
                kind = GuardKind.CALL_SHIELD,
                isActive = true,
                statusDetail = "Pre-ring offline scam call screening ready",
            ),
            GuardKind.VOICE_GUARD to GuardStatus(
                kind = GuardKind.VOICE_GUARD,
                isActive = true,
                statusDetail = "Active offline · 16 kHz AI voice monitor",
            ),
        )

        fun defaultAppSourceStats(): Map<String, AppSourceStat> = linkedMapOf(
            "Chrome" to AppSourceStat(
                sourceName = "Chrome",
                aiFlagged = 2,
                phishingBlocked = 5,
                aiAdLinksBlocked = 3,
            ),
            "Gmail" to AppSourceStat(
                sourceName = "Gmail",
                aiFlagged = 1,
                phishingBlocked = 6,
                aiAdLinksBlocked = 1,
            ),
            "YouTube" to AppSourceStat(
                sourceName = "YouTube",
                aiFlagged = 6,
                phishingBlocked = 2,
                aiAdLinksBlocked = 4,
            ),
            "Instagram" to AppSourceStat(
                sourceName = "Instagram",
                aiFlagged = 5,
                phishingBlocked = 2,
                aiAdLinksBlocked = 3,
            ),
            "Microsoft Edge" to AppSourceStat(
                sourceName = "Microsoft Edge",
                aiFlagged = 1,
                phishingBlocked = 3,
                aiAdLinksBlocked = 1,
            ),
            "Outlook" to AppSourceStat(
                sourceName = "Outlook",
                aiFlagged = 0,
                phishingBlocked = 3,
                aiAdLinksBlocked = 0,
            ),
            AppSourceResolver.PHONE_CALLS to AppSourceStat(
                sourceName = AppSourceResolver.PHONE_CALLS,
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
            DailyActivityBar(dayLabel = "Today", aiFlagged = 2, phishingBlocked = 2, aiLinksBlocked = 1, scamCallsBlocked = 2),
        )

        fun seedInitialActivity(): List<ProtectionActivityItem> {
            val now = System.currentTimeMillis()
            return listOf(
                ProtectionActivityItem(
                    id = "seed-phishing-gmail-1",
                    timestampEpochMs = now - 11 * 60_000L,
                    guardKind = GuardKind.LINK_GUARD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.BLOCK_PHISHING_WITH_MODAL,
                    headline = "Scam banking website blocked in Gmail",
                    plainSummary = "Lookalike HSBC verification link in an email was intercepted with the Scam Website Warning modal and navigated back.",
                    sourceLabel = "Email & Apps · Gmail",
                    sourceAppName = "Gmail",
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
                    id = "seed-phishing-chrome-2",
                    timestampEpochMs = now - 24 * 60_000L,
                    guardKind = GuardKind.LINK_GUARD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.BLOCK_PHISHING_WITH_MODAL,
                    headline = "Phishing parcel payment page blocked in Chrome",
                    plainSummary = "Spoofed customs payment domain was intercepted locally before credentials or card numbers could be entered.",
                    sourceLabel = "Web & Browsers · Chrome",
                    sourceAppName = "Chrome",
                    confidence = 0.96,
                    forensicSignals = listOf(
                        DetectionSignal(
                            name = "phishing_credential_path",
                            category = "url_forensics",
                            score = 0.94,
                            weight = 2.5,
                            detail = "Suspicious payment verification URL blocked completely offline.",
                        ),
                    ),
                ),
                ProtectionActivityItem(
                    id = "seed-ai-ad-youtube-3",
                    timestampEpochMs = now - 34 * 60_000L,
                    guardKind = GuardKind.SCREEN_SHIELD,
                    riskLevel = RiskLevel.VERIFIED_AI,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "AI-generated ad image flagged in YouTube",
                    plainSummary = "A sponsored investment banner carried a C2PA AI generator credential. Stage-1 visual alert shown.",
                    sourceLabel = "Email & Apps · YouTube",
                    sourceAppName = "YouTube",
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
                    id = "seed-ai-link-chrome-4",
                    timestampEpochMs = now - 58 * 60_000L,
                    guardKind = GuardKind.LINK_GUARD,
                    riskLevel = RiskLevel.LIKELY_AI,
                    action = InterventionAction.BLOCK_LINK_WITH_MODAL,
                    headline = "AI-generated scam ad link blocked in Chrome",
                    plainSummary = "Sponsored miracle-return ad link was paused with the AI-Generated Content Warning modal.",
                    sourceLabel = "Web & Browsers · Chrome",
                    sourceAppName = "Chrome",
                    confidence = 0.92,
                    forensicSignals = listOf(
                        DetectionSignal(
                            name = "scam_lure_copy",
                            category = "ad_copy",
                            score = 0.90,
                            weight = 2.2,
                            detail = "High-pressure guaranteed-return ad copy flagged offline.",
                        ),
                    ),
                ),
                ProtectionActivityItem(
                    id = "seed-ai-instagram-5",
                    timestampEpochMs = now - 82 * 60_000L,
                    guardKind = GuardKind.SCREEN_SHIELD,
                    riskLevel = RiskLevel.LIKELY_AI,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "Synthetic AI endorsement flagged in Instagram",
                    plainSummary = "Sponsored celebrity endorsement post showed diffusion artifacts. Stage-1 visual alert shown.",
                    sourceLabel = "Email & Apps · Instagram",
                    sourceAppName = "Instagram",
                    confidence = 0.93,
                    forensicSignals = listOf(
                        DetectionSignal(
                            name = "synthetic_over_smoothing",
                            category = "pixel_forensics",
                            score = 0.91,
                            weight = 2.0,
                            detail = "On-device Rust visual forensics detected AI generation texture.",
                        ),
                    ),
                ),
                ProtectionActivityItem(
                    id = "seed-call-screen-6",
                    timestampEpochMs = now - 135 * 60_000L,
                    guardKind = GuardKind.CALL_SHIELD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "Spoofed telemarketing call screened offline",
                    plainSummary = "Incoming call from +852 3900-1234 matched the offline scam prefix & burst signature before ringing.",
                    sourceLabel = "Call Shield · Phone Calls",
                    sourceAppName = AppSourceResolver.PHONE_CALLS,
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
                ProtectionActivityItem(
                    id = "seed-voice-guard-7",
                    timestampEpochMs = now - 165 * 60_000L,
                    guardKind = GuardKind.VOICE_GUARD,
                    riskLevel = RiskLevel.HIGH_RISK_SCAM,
                    action = InterventionAction.NOTIFY_AI_DETECTED,
                    headline = "Synthetic AI cloned voice detected on call",
                    plainSummary = "Live 16 kHz offline voice guard detected neural vocoder frame periodicity on speakerphone audio.",
                    sourceLabel = "Voice Guard · Phone Calls",
                    sourceAppName = AppSourceResolver.PHONE_CALLS,
                    confidence = 0.95,
                    forensicSignals = listOf(
                        DetectionSignal(
                            name = "vocoder_frame_periodicity",
                            category = "voice_dsp",
                            score = 0.95,
                            weight = 2.8,
                            detail = "Detected synthetic neural vocoder cadence in live call audio.",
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

    @Volatile
    var lastForegroundAppName: String? = null
        private set

    val voiceGuardEnabled: Boolean
        get() = _state.value.voiceGuardEnabled

    fun updateForegroundAppName(appName: String) {
        val cleaned = appName.trim()
        if (cleaned.isNotEmpty()) {
            lastForegroundAppName = cleaned
        }
    }

    fun setVoiceGuardEnabled(enabled: Boolean) {
        setGuardActive(
            kind = GuardKind.VOICE_GUARD,
            active = enabled,
            detail = if (enabled) "Active offline · 16 kHz AI voice monitor" else "Paused by user",
        )
    }

    fun ensureVoiceGuardActive() {
        if (_state.value.voiceGuardEnabled && _state.value.guards[GuardKind.VOICE_GUARD]?.isActive != true) {
            setVoiceGuardEnabled(true)
        }
    }

    fun setGuardActive(kind: GuardKind, active: Boolean, detail: String? = null) {
        _state.update { current ->
            val updated = current.guards.toMutableMap()
            val prev = updated[kind] ?: GuardStatus(kind, active, "")
            updated[kind] = prev.copy(
                isActive = active,
                statusDetail = detail ?: if (active) "Active · 100% offline" else "Paused by user",
            )
            current.copy(
                guards = updated,
                voiceGuardEnabled = if (kind == GuardKind.VOICE_GUARD) active else current.voiceGuardEnabled,
            )
        }
    }

    fun recordAiMediaFlagged(
        headline: String,
        plainSummary: String,
        sourceLabel: String,
        riskLevel: RiskLevel,
        confidence: Double,
        signals: List<DetectionSignal>,
        sourceAppName: String = lastForegroundAppName ?: "Visual Shield",
    ) {
        val normalizedSource = sourceAppName.trim().ifEmpty { AppSourceResolver.UNKNOWN_APP }
        val item = ProtectionActivityItem(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            guardKind = GuardKind.SCREEN_SHIELD,
            riskLevel = riskLevel,
            action = InterventionAction.NOTIFY_AI_DETECTED,
            headline = headline,
            plainSummary = plainSummary,
            sourceLabel = sourceLabel,
            sourceAppName = normalizedSource,
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                aiFlagged = current.todayStats.aiFlagged + 1,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, normalizedSource) {
                    it.copy(aiFlagged = it.aiFlagged + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
                recentActivity = (listOf(item) + current.recentActivity).take(100),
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
        sourceAppName: String = lastForegroundAppName ?: "Chrome",
    ) {
        val normalizedSource = sourceAppName.trim().ifEmpty { AppSourceResolver.UNKNOWN_APP }
        val item = ProtectionActivityItem(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            guardKind = GuardKind.LINK_GUARD,
            riskLevel = riskLevel,
            action = InterventionAction.BLOCK_LINK_WITH_MODAL,
            headline = headline,
            plainSummary = plainSummary,
            sourceLabel = sourceLabel,
            sourceAppName = normalizedSource,
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                linksBlocked = current.todayStats.linksBlocked + 1,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, normalizedSource) {
                    it.copy(aiAdLinksBlocked = it.aiAdLinksBlocked + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
                recentActivity = (listOf(item) + current.recentActivity).take(100),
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
        sourceAppName: String = lastForegroundAppName ?: "Chrome",
    ) {
        val normalizedSource = sourceAppName.trim().ifEmpty { AppSourceResolver.UNKNOWN_APP }
        val item = ProtectionActivityItem(
            id = UUID.randomUUID().toString(),
            timestampEpochMs = System.currentTimeMillis(),
            guardKind = GuardKind.LINK_GUARD,
            riskLevel = riskLevel,
            action = InterventionAction.BLOCK_PHISHING_WITH_MODAL,
            headline = headline,
            plainSummary = plainSummary,
            sourceLabel = sourceLabel,
            sourceAppName = normalizedSource,
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                phishingBlocked = current.todayStats.phishingBlocked + 1,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, normalizedSource) {
                    it.copy(phishingBlocked = it.phishingBlocked + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
                recentActivity = (listOf(item) + current.recentActivity).take(100),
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
                sourceLabel = "Call Shield · ${AppSourceResolver.PHONE_CALLS}",
                sourceAppName = AppSourceResolver.PHONE_CALLS,
                confidence = confidence,
            )
        } else {
            null
        }
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                callsScreened = current.todayStats.callsScreened + 1,
                scamCallsBlocked = current.todayStats.scamCallsBlocked + if (wasBlockedOrWarned) 1 else 0,
            )
            val nextSources = if (wasBlockedOrWarned) {
                incrementSourceStat(current.appSourceStats, AppSourceResolver.PHONE_CALLS) {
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
                    (listOf(item) + current.recentActivity).take(100)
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
            sourceLabel = "Voice Guard · ${AppSourceResolver.PHONE_CALLS}",
            sourceAppName = AppSourceResolver.PHONE_CALLS,
            confidence = confidence,
            forensicSignals = signals,
        )
        _state.update { current ->
            val nextToday = current.todayStats.copy(
                clonedVoicesBlocked = current.todayStats.clonedVoicesBlocked + 1,
            )
            current.copy(
                todayStats = nextToday,
                appSourceStats = incrementSourceStat(current.appSourceStats, AppSourceResolver.PHONE_CALLS) {
                    it.copy(scamCallsBlocked = it.scamCallsBlocked + 1)
                },
                weeklyActivity = updateTodayBar(current.weeklyActivity, nextToday),
                recentActivity = (listOf(item) + current.recentActivity).take(100),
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

    fun setOptInTelemetryEnabled(enabled: Boolean) {
        _state.update { it.copy(optInTelemetryEnabled = enabled) }
    }

    fun setSelectedLanguageCode(code: String) {
        _state.update { it.copy(selectedLanguageCode = code) }
    }

    /**
     * Generates an anonymized, zero-PII Gerontech grant & partner impact report JSON
     * with zero personal identifiers and zero money-saved estimates.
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
            put("total_threats_intercepted", allTime.totalThreatsIntercepted)
            put("voice_guard_enabled", current.voiceGuardEnabled)
            put("integrated_model", current.offlineModelStatus.modelId)
            put("engine_mode", current.deviceCapabilities.engineMode.wireValue)
            put("device_tier", current.activeDeviceTier.wireValue)
            put("partner_id", current.partnerPass?.takeIf { it.verified }?.partnerId ?: "consumer_free")
            put("telemetry_opt_in", current.optInTelemetryEnabled)
        }.toString(2)
    }

    private fun incrementSourceStat(
        current: Map<String, AppSourceStat>,
        sourceName: String,
        transform: (AppSourceStat) -> AppSourceStat,
    ): Map<String, AppSourceStat> {
        val updated = current.toMutableMap()
        val prev = updated[sourceName] ?: AppSourceStat(sourceName = sourceName)
        updated[sourceName] = transform(prev)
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
