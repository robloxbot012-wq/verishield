import XCTest
@testable import VeriShieldKit

final class VerdictParsingTests: XCTestCase {

    func testDecodeRustMediaVerdictJSON() {
        let json = """
        {
          "is_ai_or_scam": true,
          "risk_level": "verified_ai",
          "action": "notify_ai_detected",
          "confidence": 0.96,
          "signals": [
            {
              "name": "c2pa_ai_manifest",
              "category": "metadata",
              "score": 0.98,
              "weight": 4.0,
              "detail": "Found C2PA trainedAlgorithmicMedia assertion."
            }
          ],
          "plain_reason": "Verified AI-generated provenance metadata found.",
          "elapsed_ms": 4.25
        }
        """
        let verdict = OfflineProtectionCore.decodeJSON(MediaVerdict.self, from: json)
        XCTAssertNotNil(verdict)
        XCTAssertEqual(verdict?.isAIOrScam, true)
        XCTAssertEqual(verdict?.riskLevel, .verifiedAI)
        XCTAssertEqual(verdict?.riskLevel.isFlagged, true)
        XCTAssertEqual(verdict?.action, .notifyAIDetected)
        XCTAssertEqual(verdict?.confidence ?? 0.0, 0.96, accuracy: 1e-6)
        XCTAssertEqual(verdict?.signals.count, 1)
        XCTAssertEqual(verdict?.signals.first?.name, "c2pa_ai_manifest")
        XCTAssertEqual(verdict?.elapsedMS ?? 0.0, 4.25, accuracy: 1e-6)
    }

    func testDecodeRustLinkInterceptDecisionJSON() {
        let json = """
        {
          "should_block": true,
          "risk_level": "high_risk_scam",
          "action": "block_link_with_modal",
          "confidence": 0.94,
          "signals": [],
          "modal_title_key": "modal_ai_warning_title",
          "modal_body_key": "modal_ai_warning_body",
          "plain_reason": "Flagged AI ad redirecting to known scam domain.",
          "elapsed_ms": 1.15
        }
        """
        let decision = OfflineProtectionCore.decodeJSON(LinkInterceptDecision.self, from: json)
        XCTAssertNotNil(decision)
        XCTAssertEqual(decision?.shouldBlock, true)
        XCTAssertEqual(decision?.action, .blockLinkWithModal)
        XCTAssertEqual(decision?.modalTitleKey, "modal_ai_warning_title")
        XCTAssertEqual(decision?.modalBodyKey, "modal_ai_warning_body")
    }

    func testDecodeRustPhishingInterceptDecisionJSON() {
        let json = """
        {
          "should_block": true,
          "risk_level": "high_risk_scam",
          "action": "block_phishing_with_modal",
          "confidence": 0.99,
          "signals": [],
          "modal_title_key": "modal_phishing_warning_title",
          "modal_body_key": "modal_phishing_warning_body",
          "plain_reason": "Known phishing website impersonating a bank.",
          "elapsed_ms": 0.85
        }
        """
        let decision = OfflineProtectionCore.decodeJSON(LinkInterceptDecision.self, from: json)
        XCTAssertNotNil(decision)
        XCTAssertEqual(decision?.shouldBlock, true)
        XCTAssertEqual(decision?.action, .blockPhishingWithModal)
        XCTAssertEqual(decision?.modalTitleKey, "modal_phishing_warning_title")
        XCTAssertEqual(decision?.modalBodyKey, "modal_phishing_warning_body")
    }

    func testDecodeRustCallVoiceAndSemanticVerdictsJSON() {
        let callJSON = """
        {
          "should_block_or_warn": true,
          "risk_level": "high_risk_scam",
          "action": "notify_ai_detected",
          "confidence": 0.98,
          "reasons": ["Known HK scam hash match"],
          "elapsed_ms": 0.42
        }
        """
        let call = OfflineProtectionCore.decodeJSON(CallScreenVerdict.self, from: callJSON)
        XCTAssertEqual(call?.shouldBlockOrWarn, true)
        XCTAssertEqual(call?.reasons, ["Known HK scam hash match"])

        let voiceJSON = """
        {
          "is_synthetic_or_scam": true,
          "risk_level": "likely_ai",
          "action": "notify_ai_detected",
          "confidence": 0.89,
          "tier_used": "standard",
          "signals": [],
          "plain_reason": "Low jitter/shimmer robotic micro-prosody.",
          "elapsed_ms": 8.7
        }
        """
        let voice = OfflineProtectionCore.decodeJSON(VoiceVerdict.self, from: voiceJSON)
        XCTAssertEqual(voice?.isSyntheticOrScam, true)
        XCTAssertEqual(voice?.tierUsed, .standard)

        let semanticJSON = """
        {
          "is_scam_intent": true,
          "risk_level": "high_risk_scam",
          "confidence": 0.92,
          "matched_tactics": ["authority_coercion", "financial_safe_account"],
          "tier_used": "standard",
          "fell_back_to_tier1": true,
          "elapsed_ms": 3.1
        }
        """
        let semantic = OfflineProtectionCore.decodeJSON(SemanticVerdict.self, from: semanticJSON)
        XCTAssertEqual(semantic?.isScamIntent, true)
        XCTAssertEqual(semantic?.fellBackToTier1, true)
        XCTAssertEqual(semantic?.matchedTactics.count, 2)
    }

    func testMalformedJSONReturnsNilSafely() {
        XCTAssertNil(OfflineProtectionCore.decodeJSON(MediaVerdict.self, from: "{not valid json"))
        XCTAssertNil(OfflineProtectionCore.decodeJSON(LinkInterceptDecision.self, from: ""))
    }

    func testFuseSignalsNaNInfAndOverflowSafety() {
        let sanitizedNaN = DetectionSignal(name: "init_nan", category: "c", score: .nan, weight: -5.0, detail: "")
        XCTAssertEqual(sanitizedNaN.score, 0.0)
        XCTAssertEqual(sanitizedNaN.weight, 0.0)

        var rawNaNSignal = DetectionSignal(name: "raw_nan", category: "c", score: 0.5, weight: 10.0, detail: "")
        rawNaNSignal.score = .nan

        let signals = [
            DetectionSignal(name: "a", category: "c", score: 0.8, weight: 2.0, detail: ""),
            DetectionSignal(name: "b", category: "c", score: 0.2, weight: 2.0, detail: ""),
            rawNaNSignal,
            DetectionSignal(name: "negw", category: "c", score: 1.0, weight: -5.0, detail: "")
        ]
        let fused = OfflineProtectionCore.fuseSignals(signals)
        XCTAssertEqual(fused, 0.5, accuracy: 1e-6)

        let hugeSignals = [
            DetectionSignal(name: "h1", category: "c", score: 1.0, weight: Double.greatestFiniteMagnitude * 0.75, detail: ""),
            DetectionSignal(name: "h2", category: "c", score: 0.0, weight: Double.greatestFiniteMagnitude * 0.75, detail: "")
        ]
        let hugeFused = OfflineProtectionCore.fuseSignals(hugeSignals)
        XCTAssertEqual(hugeFused, 0.5, accuracy: 1e-6)

        XCTAssertEqual(OfflineProtectionCore.fuseSignals([]), 0.0)
    }

    func testRiskLevelIsFlaggedContract() {
        XCTAssertFalse(RiskLevel.safe.isFlagged)
        XCTAssertFalse(RiskLevel.caution.isFlagged)
        XCTAssertTrue(RiskLevel.likelyAI.isFlagged)
        XCTAssertTrue(RiskLevel.verifiedAI.isFlagged)
        XCTAssertTrue(RiskLevel.highRiskScam.isFlagged)
    }

    func testActivitySourceLegacyDecodingAndAppName() throws {
        // Legacy persisted records carrying removed "sms_filter" decode gracefully to .networkShield.
        let legacyJSON = """
        {
          "id": "11111111-2222-3333-4444-555555555555",
          "timestamp": 1760000000,
          "source": "sms_filter",
          "title": "Legacy Phishing Block",
          "summary": "Blocked old phishing link",
          "riskLevel": "high_risk_scam",
          "action": "block_phishing_with_modal",
          "confidence": 0.95,
          "signals": [],
          "elapsedMS": 1.4
        }
        """
        let decoded = try JSONDecoder().decode(ActivityRecord.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(decoded.source, .networkShield)
        XCTAssertNil(decoded.appName)
        XCTAssertEqual(decoded.resolvedSourceName, "Web & Network Shield")
    }
}
