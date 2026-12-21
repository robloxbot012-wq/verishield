package com.verishield.app

import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.model.DeviceCapabilities
import com.verishield.app.model.DeviceTier
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.RiskLevel
import com.verishield.app.services.CallScreeningEvaluator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

        // Trusted family contact -> always allowed cleanly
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
    fun nativeBridgeParsesCanonicalRustContractJsonSchemas() {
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

        val linkJson = """
            {
              "should_block": true,
              "risk_level": "high_risk_scam",
              "action": "block_link_with_modal",
              "confidence": 0.96,
              "signals": [],
              "modal_title_key": "modal_ai_warning_title",
              "modal_body_key": "modal_ai_warning_body",
              "plain_reason": "Punycode lookalike domain",
              "elapsed_ms": 1.1
            }
        """.trimIndent()
        val link = VeriShieldNativeBridge.parseLinkInterceptDecisionJson(linkJson)
        assertTrue(link.shouldBlock)
        assertEquals(InterventionAction.BLOCK_LINK_WITH_MODAL, link.action)
        assertEquals("modal_ai_warning_body", link.modalBodyKey)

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
    fun deviceTierClassificationMatchesContractThresholds() {
        // Qualifying flagship with opt-in -> ENHANCED
        val flagship = DeviceCapabilities(
            ramMb = 8192,
            cpuCores = 8,
            hasNpuOrFp16 = true,
            batteryPercent = 80,
            lowPowerMode = false,
            userOptedInTier2 = true,
        )
        assertEquals(DeviceTier.ENHANCED, flagship.classifyTier())

        // Budget phone (<6144 MB) -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagship.copy(ramMb = 4096).classifyTier())
        // Low battery (<15%) -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagship.copy(batteryPercent = 14).classifyTier())
        // Low power mode -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagship.copy(lowPowerMode = true).classifyTier())
        // User has not opted in -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagship.copy(userOptedInTier2 = false).classifyTier())
        // No NPU/FP16 -> STANDARD
        assertEquals(DeviceTier.STANDARD, flagship.copy(hasNpuOrFp16 = false).classifyTier())
    }
}
