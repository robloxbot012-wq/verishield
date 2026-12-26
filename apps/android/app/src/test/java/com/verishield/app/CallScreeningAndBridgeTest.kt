package com.verishield.app

import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.VeriShieldAppState
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.model.DeviceCapabilities
import com.verishield.app.model.DeviceTier
import com.verishield.app.model.EngineSelectionMode
import com.verishield.app.model.GuardKind
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.OfflineModelStatus
import com.verishield.app.model.RiskLevel
import com.verishield.app.model.StatsTimeframe
import com.verishield.app.services.CallScreeningEvaluator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64
import kotlin.math.PI
import kotlin.math.sin

class CallScreeningAndBridgeTest {

    @Test
    fun callScreeningBlocksScamNumbersSpoofedSelfAndBurstSpamOffline() {
        var nowMs = 1_000_000L
        val evaluator = CallScreeningEvaluator(clockMs = { nowMs })

        // Known offline scam number -> disallowed & rejected
        val knownScam = evaluator.evaluateIncomingCall(
            callerNumber = "+852 3900 1234",
            userNumber = "+852 9123 4567",
            isInContacts = false,
        )
        assertTrue(knownScam.verdict.shouldBlockOrWarn)
        assertEquals(RiskLevel.HIGH_RISK_SCAM, knownScam.verdict.riskLevel)
        assertTrue(knownScam.disallowCall)
        assertTrue(knownScam.rejectCall)

        // Spoofed self-number -> disallowed even if user number matches
        val spoofedSelf = evaluator.evaluateIncomingCall(
            callerNumber = "+852 9123 4567",
            userNumber = "+85291234567",
            isInContacts = true,
        )
        assertTrue(spoofedSelf.verdict.shouldBlockOrWarn)
        assertTrue(spoofedSelf.disallowCall)

        // Trusted contact -> always allowed cleanly
        val trustedContact = evaluator.evaluateIncomingCall(
            callerNumber = "+852 9888 7766",
            userNumber = "+852 9123 4567",
            isInContacts = true,
        )
        assertFalse(trustedContact.verdict.shouldBlockOrWarn)
        assertFalse(trustedContact.disallowCall)
        assertFalse(trustedContact.silenceCall)
        assertEquals(RiskLevel.SAFE, trustedContact.verdict.riskLevel)

        // Rapid burst calls (>= 3 attempts within window) -> flagged & silenced
        val burstCaller = "+852 5555 4433"
        assertFalse(evaluator.evaluateIncomingCall(burstCaller, "+85291234567", false).verdict.shouldBlockOrWarn)
        nowMs += 20_000L
        assertFalse(evaluator.evaluateIncomingCall(burstCaller, "+85291234567", false).verdict.shouldBlockOrWarn)
        nowMs += 20_000L
        val thirdBurst = evaluator.evaluateIncomingCall(burstCaller, "+85291234567", false)
        assertEquals(3, thirdBurst.recentBurstCount)
        assertTrue(thirdBurst.verdict.shouldBlockOrWarn)
        assertTrue(thirdBurst.silenceCall)
    }

    @Test
    fun nativeBridgeParsesCanonicalRustContractJsonSchemasIncludingPhishingModal() {
        val mediaJson = """
            {
              "is_ai_or_scam": true,
              "risk_level": "verified_ai",
              "action": "notify_ai_detected",
              "confidence": 0.99,
              "signals": [{"name":"c2pa","category":"provenance","score":0.99,"weight":3.0,"detail":"C2PA AI"}],
              "plain_reason": "C2PA AI credential found",
              "elapsed_ms": 2.4
            }
        """.trimIndent()
        val media = VeriShieldNativeBridge.parseMediaVerdictJson(mediaJson)
        assertTrue(media.isAiOrScam)
        assertEquals(RiskLevel.VERIFIED_AI, media.riskLevel)
        assertEquals(InterventionAction.NOTIFY_AI_DETECTED, media.action)
        assertEquals(1, media.signals.size)

        val phishingJson = """
            {
              "should_block": true,
              "risk_level": "high_risk_scam",
              "action": "block_phishing_with_modal",
              "confidence": 0.96,
              "signals": [],
              "plain_reason": "Punycode lookalike domain",
              "elapsed_ms": 1.1
            }
        """.trimIndent()
        val phishing = VeriShieldNativeBridge.parseLinkInterceptDecisionJson(phishingJson)
        assertTrue(phishing.shouldBlock)
        assertEquals(InterventionAction.BLOCK_PHISHING_WITH_MODAL, phishing.action)
        assertEquals("modal_phishing_warning_title", phishing.modalTitleKey)
        assertEquals("modal_phishing_warning_body", phishing.modalBodyKey)
        assertTrue(phishing.isPhishingWebsite)

        val partnerJson = """
            {
              "partner_id": "hsbc-hk-antiscam",
              "partner_name": "HSBC Hong Kong",
              "tier_badge": "bank_retail",
              "region": "HK",
              "issued_at": 1700000000,
              "expires_at": 1900000000,
              "feed_channel": "hk-banking-v1",
              "verified": true
            }
        """.trimIndent()
        val partner = VeriShieldNativeBridge.parsePartnerPassJson(partnerJson)
        assertTrue(partner.verified)
        assertEquals("HSBC Hong Kong", partner.partnerName)
        assertTrue(partner.isActiveAt(1_760_000_000L))
        assertFalse(partner.isActiveAt(2_000_000_000L))
    }

    @Test
    fun offlineFallbackDetectsC2paImageSyntheticVoiceAndValidatesPartnerQr() {
        val c2paBytes = "JPEG header c2pa.ai_generated trainedAlgorithmicMedia".toByteArray(StandardCharsets.UTF_8)
        val media = VeriShieldNativeBridge.analyzeImageBytes(c2paBytes)
        assertTrue(media.isAiOrScam)
        assertEquals(RiskLevel.VERIFIED_AI, media.riskLevel)

        // Flat constant-envelope 220 Hz synthetic vocoder sample
        val syntheticPcm = ShortArray(16_000) { i ->
            (sin(2.0 * PI * 220.0 * i / 16_000.0) * 14_000.0).toInt().toShort()
        }
        val voice = VeriShieldNativeBridge.analyzeVoicePcm(syntheticPcm, 16_000)
        assertTrue(voice.isSyntheticOrScam)
        assertEquals(InterventionAction.NOTIFY_AI_DETECTED, voice.action)

        // Partner QR offline validation
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
            """{"partner_id":"csl-hk-senior","partner_name":"CSL Mobile Hong Kong","tier_badge":"telco_carrier","region":"HK","issued_at":1700000000,"expires_at":2000000000,"feed_channel":"hk-telco-v1"}"""
                .toByteArray(StandardCharsets.UTF_8),
        )
        val sig = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(64) { 7 })
        val validPass = VeriShieldNativeBridge.verifyPartnerQr("VS-PARTNER-V1.$payload.$sig", nowEpochSec = 1_760_000_000L)
        assertTrue(validPass.verified)
        assertEquals("CSL Mobile Hong Kong", validPass.partnerName)

        val invalidPass = VeriShieldNativeBridge.verifyPartnerQr("INVALID-CODE", nowEpochSec = 1_760_000_000L)
        assertFalse(invalidPass.verified)
    }

    @Test
    fun autoVsManualEngineModeAndTier2WarningLogicMatchesDeviceSpecs() {
        // Auto Mode (default) on flagship (>= 6 GB RAM + NPU/FP16 + healthy battery) -> ENHANCED, no manual warning
        val flagshipAuto = DeviceCapabilities(
            ramMb = 8192,
            cpuCores = 8,
            hasNpuOrFp16 = true,
            batteryPercent = 80,
            lowPowerMode = false,
            engineMode = EngineSelectionMode.AUTO,
        )
        assertEquals(DeviceTier.ENHANCED, flagshipAuto.classifyTier())
        assertFalse(flagshipAuto.shouldShowManualTier2Warning)
        assertEquals("8.0 GB", flagshipAuto.formattedRamGb())

        // Auto Mode on budget phone (< 6 GB RAM) -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagshipAuto.copy(ramMb = 4096).classifyTier())
        // Auto Mode on low battery (< 15%) -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagshipAuto.copy(batteryPercent = 14).classifyTier())
        // Auto Mode in low power mode -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagshipAuto.copy(lowPowerMode = true).classifyTier())
        // Auto Mode without NPU/FP16 -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagshipAuto.copy(hasNpuOrFp16 = false).classifyTier())

        // Manual Mode -> Tier 1 forces STANDARD even on flagship, no warning
        val manualTier1 = flagshipAuto.copy(engineMode = EngineSelectionMode.MANUAL_TIER_1)
        assertEquals(DeviceTier.STANDARD, manualTier1.classifyTier())
        assertFalse(manualTier1.shouldShowManualTier2Warning)

        // Manual Mode -> Tier 2 selects ENHANCED and displays prominent memory advisory warning
        val manualTier2 = flagshipAuto.copy(ramMb = 4096, engineMode = EngineSelectionMode.MANUAL_TIER_2)
        assertEquals(DeviceTier.ENHANCED, manualTier2.classifyTier())
        assertTrue(manualTier2.shouldShowManualTier2Warning)
    }

    @Test
    fun voiceGuardIsEnabledByDefaultAndSingleLlamaModelIsAutoLoaded() {
        val defaultState = VeriShieldAppState()
        assertTrue("voiceGuardEnabled must default to true", defaultState.voiceGuardEnabled)
        assertTrue("VOICE_GUARD must be active out of the box", defaultState.guards[GuardKind.VOICE_GUARD]?.isActive == true)

        val model = defaultState.offlineModelStatus
        assertEquals(OfflineModelStatus.INTEGRATED_MODEL_DISPLAY_NAME, model.displayName)
        assertEquals("Llama 3.2 1B (Q4_K_M)", model.displayName)
        assertEquals("llama-3.2-1b-instruct-q4_k_m.gguf", model.modelFileName)
        assertEquals("Proprietary Rust Engine", model.engineLabel)
        assertTrue(model.isAutoLoaded)
        assertTrue(model.isInstalled)
        assertTrue(model.sha256Verified)

        // Verify toggling Voice Guard synchronizes both voiceGuardEnabled and guard map cleanly
        VeriShieldStateStore.setVoiceGuardEnabled(false)
        assertFalse(VeriShieldStateStore.voiceGuardEnabled)
        assertFalse(VeriShieldStateStore.state.value.guards[GuardKind.VOICE_GUARD]?.isActive == true)

        VeriShieldStateStore.setVoiceGuardEnabled(true)
        assertTrue(VeriShieldStateStore.voiceGuardEnabled)
        assertTrue(VeriShieldStateStore.state.value.guards[GuardKind.VOICE_GUARD]?.isActive == true)
    }

    @Test
    fun statisticsStateComputesTimeframesDynamicSourceBreakdownAndLivePhishingUpdates() {
        val base = VeriShieldAppState()
        val today = base.snapshotFor(StatsTimeframe.TODAY)
        val week = base.snapshotFor(StatsTimeframe.THIS_WEEK)
        val allTime = base.snapshotFor(StatsTimeframe.ALL_TIME)

        assertTrue(today.totalThreatsIntercepted > 0)
        assertTrue(week.totalThreatsIntercepted > today.totalThreatsIntercepted)
        assertTrue(allTime.totalThreatsIntercepted > week.totalThreatsIntercepted)
        assertEquals(7, base.weeklyActivity.size)

        // Dynamic breakdown works with empty state cleanly (no hardcoded rows)
        val emptyState = VeriShieldAppState(recentActivity = emptyList(), appSourceStats = emptyMap())
        assertTrue(emptyState.sourceBreakdownFor(StatsTimeframe.TODAY).isEmpty())
        assertTrue(emptyState.sourceBreakdownFor(StatsTimeframe.ALL_TIME).isEmpty())

        // Seeded state has no SMS Messages hardcoded source
        assertFalse(base.appSourceStats.keys.any { it.contains("SMS", ignoreCase = true) })

        // Recording a live phishing block in an arbitrary new app ("Bing") dynamically adds it across all timeframes
        val beforePhishing = VeriShieldStateStore.state.value.todayStats.phishingBlocked
        VeriShieldStateStore.recordPhishingBlocked(
            headline = "Scam banking website blocked in Bing",
            plainSummary = "Lookalike bank login blocked offline.",
            sourceLabel = "Link Guard · Bing",
            riskLevel = RiskLevel.HIGH_RISK_SCAM,
            confidence = 0.96,
            signals = emptyList(),
            sourceAppName = "Bing",
        )

        val after = VeriShieldStateStore.state.value
        assertEquals(beforePhishing + 1, after.todayStats.phishingBlocked)
        assertEquals(after.todayStats.phishingBlocked, after.weeklyActivity.last().phishingBlocked)

        val bingToday = after.sourceBreakdownFor(StatsTimeframe.TODAY).firstOrNull { it.sourceName == "Bing" }
        val bingAllTime = after.sourceBreakdownFor(StatsTimeframe.ALL_TIME).firstOrNull { it.sourceName == "Bing" }
        assertNotNull("Expected dynamic Today source entry for Bing", bingToday)
        assertNotNull("Expected dynamic All-Time source entry for Bing", bingAllTime)
        assertTrue(bingToday!!.phishingBlocked >= 1)
        assertTrue(bingAllTime!!.phishingBlocked >= 1)

        // Impact JSON omits any HK$ / estimated_hkd_saved metric and reports integrated Llama 3.2 1B model
        val impactJson = VeriShieldStateStore.buildImpactSummaryJson()
        assertFalse(impactJson.contains("estimated_hkd_saved"))
        assertTrue(impactJson.contains("Llama-3.2-1B-Instruct-Q4_K_M"))
        assertTrue(impactJson.contains("voice_guard_enabled"))
    }
}
