import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Pure-Swift 100% offline deterministic detection, device-tier gating, JSON parsing,
/// Partner QR verification, and `.vsfeed` anti-rollback validation matching `docs/CONTRACT.md`.
///
/// Used both as the cross-platform SwiftPM engine (`swift test`) and as the guaranteed
/// offline fallback in `VeriShieldBridge` whenever `VeriShieldCore.xcframework` is not linked.
public enum OfflineProtectionCore {
    public static let partnerQRPrefix = "VS-PARTNER-V1"
    public static let vsfeedFormatV1 = "vsfeed-v1"

    public static let embeddedScamDomains: Set<String> = [
        "hsbc-hk-security-verify.xyz",
        "hangseng-ebank-alert.top",
        "bochk-reward-claim.vip",
        "hkma-anti-fraud-verify.xyz",
        "immd-hk-notice.top",
        "hkpost-parcel-redelivery.cc",
        "csl-5g-points-redeem.shop",
        "smartone-bill-refund.click",
        "hkt-club-bonus.vip",
        "octopus-subsidy-hk.top",
        "mpf-early-claim-hk.xyz",
        "ai-quant-profit-vip.top",
        "celebrity-crypto-giveaway.cc",
        "deepfake-wallet-recovery.xyz"
    ]

    public static let embeddedScamPhones: Set<String> = [
        "+85239990001",
        "+85239990002",
        "+85230089999",
        "+85221119999",
        "+85258089999",
        "+85269990001",
        "+85299990000",
        "+8613800009999",
        "+18005550199",
        "+442079460999"
    ]

    // MARK: - Canonical Core Helpers

    /// Classifies device into `.enhanced` iff RAM >= 6144 MB, NPU/FP16 present,
    /// battery >= 15%, not in Low Power Mode, and user opted in.
    public static func classifyDeviceTier(_ caps: DeviceCapabilities) -> DeviceTier {
        if caps.ramMB >= DeviceCapabilities.minEnhancedRAMMB
            && caps.hasNPUOrFP16
            && caps.batteryPercent >= DeviceCapabilities.minEnhancedBatteryPercent
            && !caps.lowPowerMode
            && caps.userOptedInTier2 {
            return .enhanced
        }
        return .standard
    }

    /// True when the detected hardware meets Apple Silicon flagship Tier-2 requirements (6 GB+ RAM + NPU/FP16).
    public static func isHardwareRecommendedForTier2(_ caps: DeviceCapabilities) -> Bool {
        caps.ramMB >= DeviceCapabilities.minEnhancedRAMMB && caps.hasNPUOrFP16
    }

    /// Resolves the active offline AI inference tier from detected hardware specs and Auto vs. Manual mode.
    /// - `.auto` (default): automatically selects Tier 2 on eligible hardware (>= 6 GB RAM, NPU/FP16,
    ///   battery >= 15%, not Low Power Mode), and Tier 1 on all other devices.
    /// - `.manualTier1`: always runs Tier 1 Standard.
    /// - `.manualTier2`: runs Tier 2 Enhanced unless thermal/battery safety (Low Power Mode or battery < 15%) forces Tier 1.
    public static func resolveDeviceTier(
        capabilities caps: DeviceCapabilities,
        mode: EngineSelectionMode
    ) -> DeviceTier {
        switch mode {
        case .auto:
            if isHardwareRecommendedForTier2(caps)
                && caps.batteryPercent >= DeviceCapabilities.minEnhancedBatteryPercent
                && !caps.lowPowerMode {
                return .enhanced
            }
            return .standard
        case .manualTier1:
            return .standard
        case .manualTier2:
            if caps.batteryPercent >= DeviceCapabilities.minEnhancedBatteryPercent
                && !caps.lowPowerMode {
                return .enhanced
            }
            return .standard
        }
    }

    /// NaN-safe and overflow-safe weighted mean of signal scores clamped to `[0.0, 1.0]`.
    public static func fuseSignals(_ signals: [DetectionSignal]) -> Double {
        var weightedSum = 0.0
        var totalWeight = 0.0

        for sig in signals {
            guard !sig.score.isNaN, sig.weight.isFinite, sig.weight > 0.0 else { continue }
            let clamped = min(max(sig.score, 0.0), 1.0)
            weightedSum += clamped * sig.weight
            totalWeight += sig.weight
        }

        guard totalWeight > 0.0 else { return 0.0 }

        if !totalWeight.isFinite || !weightedSum.isFinite {
            let maxWeight = signals
                .filter { !$0.score.isNaN && $0.weight.isFinite && $0.weight > 0.0 }
                .map(\.weight)
                .max() ?? 0.0
            guard maxWeight > 0.0, maxWeight.isFinite else { return 0.0 }

            var scaledNum = 0.0
            var scaledDen = 0.0
            for sig in signals {
                guard !sig.score.isNaN, sig.weight.isFinite, sig.weight > 0.0 else { continue }
                let w = sig.weight / maxWeight
                scaledNum += min(max(sig.score, 0.0), 1.0) * w
                scaledDen += w
            }
            guard scaledDen > 0.0, scaledDen.isFinite else { return 0.0 }
            let res = scaledNum / scaledDen
            return res.isNaN ? 0.0 : min(max(res, 0.0), 1.0)
        }

        let result = weightedSum / totalWeight
        return result.isNaN ? 0.0 : min(max(result, 0.0), 1.0)
    }

    // MARK: - Safe JSON Decoding (for C-FFI Rust JSON Payloads)

    public static func decodeJSON<T: Decodable>(_ type: T.Type, from jsonString: String) -> T? {
        guard let data = jsonString.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(T.self, from: data)
    }

    // MARK: - Offline Media / Frame Forensics

    public static func analyzeImageBytes(_ bytes: Data) -> MediaVerdict {
        let start = Date()
        guard !bytes.isEmpty else {
            return MediaVerdict(
                isAIOrScam: false,
                riskLevel: .safe,
                action: .none,
                confidence: 0.0,
                signals: [],
                plainReason: "No image bytes provided.",
                elapsedMS: Date().timeIntervalSince(start) * 1000.0
            )
        }

        let inspectPrefix = bytes.prefix(65_536)
        let latin1 = String(decoding: inspectPrefix, as: UTF8.self).lowercased()
        let aiMarkers = [
            "c2pa", "jumbf", "trainedalgorithmicmedia", "midjourney",
            "dall-e", "stable diffusion", "sdxl", "comfyui",
            "automatic1111", "adobe firefly", "sora", "runwayml",
            "flux.1", "ideogram", "ai-generated"
        ]
        let matchedMarkers = aiMarkers.filter { latin1.contains($0) }
        let cameraMarkers = ["canon", "nikon", "sony", "apple", "iphone", "fujifilm", "leica"]
        let hasCameraExif = cameraMarkers.contains { latin1.contains($0) }

        var signals: [DetectionSignal] = []

        if !matchedMarkers.isEmpty {
            signals.append(DetectionSignal(
                name: "provenance_ai_marker",
                category: "metadata",
                score: 0.98,
                weight: 4.0,
                detail: "Detected AI provenance/generator metadata: \(matchedMarkers.prefix(3).joined(separator: ", "))."
            ))
        } else if hasCameraExif {
            signals.append(DetectionSignal(
                name: "camera_exif_present",
                category: "metadata",
                score: 0.08,
                weight: 2.0,
                detail: "Standard camera EXIF metadata detected."
            ))
        }

        // Byte-level entropy / smoothness heuristic for synthetic flat textures.
        var histogram = [Int](repeating: 0, count: 256)
        let sampleLen = min(bytes.count, 16_384)
        for idx in 0..<sampleLen {
            histogram[Int(bytes[bytes.index(bytes.startIndex, offsetBy: idx)])] += 1
        }
        var entropy = 0.0
        let total = Double(sampleLen)
        for count in histogram where count > 0 {
            let p = Double(count) / total
            entropy -= p * log2(p)
        }
        let entropyScore: Double = entropy < 3.5 ? 0.62 : 0.14
        signals.append(DetectionSignal(
            name: "byte_entropy_profile",
            category: "forensics",
            score: entropyScore,
            weight: 1.0,
            detail: String(format: "Sample byte entropy %.2f bits/byte.", entropy)
        ))

        let confidence = fuseSignals(signals)
        let elapsed = Date().timeIntervalSince(start) * 1000.0

        if !matchedMarkers.isEmpty {
            return MediaVerdict(
                isAIOrScam: true,
                riskLevel: .verifiedAI,
                action: .notifyAIDetected,
                confidence: max(confidence, 0.95),
                signals: signals,
                plainReason: "This image carries embedded AI-generation metadata (\(matchedMarkers[0])).",
                elapsedMS: elapsed
            )
        }

        if confidence >= 0.65 {
            return MediaVerdict(
                isAIOrScam: true,
                riskLevel: .likelyAI,
                action: .notifyAIDetected,
                confidence: confidence,
                signals: signals,
                plainReason: "Image shows synthetic texture and compression patterns associated with AI media.",
                elapsedMS: elapsed
            )
        }

        return MediaVerdict(
            isAIOrScam: false,
            riskLevel: .safe,
            action: .none,
            confidence: confidence,
            signals: signals,
            plainReason: "No AI-generation provenance or synthetic anomalies detected.",
            elapsedMS: elapsed
        )
    }

    public static func analyzeRGBAFrame(_ rgba: Data, width: UInt32, height: UInt32) -> MediaVerdict {
        let start = Date()
        let pixelCount = Int(width) * Int(height)
        guard width >= 8, height >= 8, rgba.count >= pixelCount * 4 else {
            return MediaVerdict(
                isAIOrScam: false,
                riskLevel: .safe,
                action: .none,
                confidence: 0.0,
                signals: [],
                plainReason: "Frame buffer too small to inspect.",
                elapsedMS: Date().timeIntervalSince(start) * 1000.0
            )
        }

        // Compute horizontal luma gradient smoothness and saturation uniformity.
        var gradientSum = 0.0
        var gradientSqSum = 0.0
        var count = 0
        let strideStep = max(1, pixelCount / 2048)

        rgba.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            var i = 0
            while i + 1 < pixelCount {
                let p0 = i * 4
                let p1 = (i + 1) * 4
                let y0 = 0.299 * Double(base[p0]) + 0.587 * Double(base[p0 + 1]) + 0.114 * Double(base[p0 + 2])
                let y1 = 0.299 * Double(base[p1]) + 0.587 * Double(base[p1 + 1]) + 0.114 * Double(base[p1 + 2])
                let diff = abs(y1 - y0)
                gradientSum += diff
                gradientSqSum += diff * diff
                count += 1
                i += strideStep
            }
        }

        let meanGrad = count > 0 ? gradientSum / Double(count) : 0.0
        let variance = count > 0 ? max(0.0, (gradientSqSum / Double(count)) - meanGrad * meanGrad) : 0.0
        // Ultra-smooth synthetic gradients with non-zero color variation exhibit tight gradient variance.
        let smoothnessScore: Double = (meanGrad > 0.2 && meanGrad < 4.5 && variance < 18.0) ? 0.72 : 0.15

        let signal = DetectionSignal(
            name: "rgba_gradient_smoothness",
            category: "pixel_forensics",
            score: smoothnessScore,
            weight: 1.0,
            detail: String(format: "Mean luma gradient %.2f (var %.2f) on %ux%u frame.", meanGrad, variance, width, height)
        )
        let confidence = fuseSignals([signal])
        let flagged = confidence >= 0.65
        let elapsed = Date().timeIntervalSince(start) * 1000.0

        return MediaVerdict(
            isAIOrScam: flagged,
            riskLevel: flagged ? .likelyAI : .safe,
            action: flagged ? .notifyAIDetected : .none,
            confidence: confidence,
            signals: [signal],
            plainReason: flagged
                ? "Screen region shows hyper-smooth synthetic rendering patterns."
                : "Screen frame appears consistent with natural rendering.",
            elapsedMS: elapsed
        )
    }

    // MARK: - Stage-2 Ad, Link & Phishing Website Tap Interception

    public static func evaluateAdLink(
        url: String,
        text: String,
        isAdContainer: Bool,
        imageFlagged: Bool,
        customScamDomains: Set<String> = []
    ) -> LinkInterceptDecision {
        let start = Date()
        let lowerURL = url.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerText = text.lowercased()
        let host = URL(string: lowerURL)?.host?.lowercased() ?? ""

        var signals: [DetectionSignal] = []
        var isPhishingIndicator = false

        if imageFlagged {
            signals.append(DetectionSignal(
                name: "flagged_ai_visual",
                category: "ad_link",
                score: 0.92,
                weight: 3.0,
                detail: "Linked creative was flagged as AI-generated."
            ))
        }

        let allScamDomains = embeddedScamDomains.union(customScamDomains)
        if !host.isEmpty && allScamDomains.contains(where: { host == $0 || host.hasSuffix(".\($0)") }) {
            isPhishingIndicator = true
            signals.append(DetectionSignal(
                name: "known_scam_domain",
                category: "threat_feed",
                score: 0.99,
                weight: 4.0,
                detail: "Domain '\(host)' matches offline verified phishing/scam threat list."
            ))
        }

        let suspiciousTLDs = [".xyz", ".top", ".vip", ".click", ".buzz", ".gq", ".tk", ".cc", ".shop", ".invalid"]
        let phishingURLTokens = [
            "verify", "login", "signin", "security", "suspend", "parcel", "redelivery",
            "refund", "ebank", "wallet", "account", "password", "otp", "claim", "subsidy", "profit",
            "customs", "pay-card", "oauth"
        ]
        if suspiciousTLDs.contains(where: { host.hasSuffix($0) }) &&
            (isAdContainer || phishingURLTokens.contains(where: { lowerURL.contains($0) || lowerText.contains($0) })) {
            if !imageFlagged {
                isPhishingIndicator = true
            }
            signals.append(DetectionSignal(
                name: "suspicious_tld_lure",
                category: "url",
                score: 0.84,
                weight: 2.5,
                detail: "High-risk promotional or phishing domain '\(host)'."
            ))
        }

        // Brand-impersonation & credential-harvesting phishing URL heuristics across all browsers, email, and social apps.
        let brandImpersonationTokens = [
            "hsbc", "hangseng", "bochk", "hkma", "immd", "hkpost", "octopus", "mpf",
            "smartone", "csl", "hkt", "paypal", "icloud", "apple-id", "whatsapp-verify",
            "sf-express", "sfexpress", "gmail-verify", "outlook-verify", "google-verify", "microsoft-verify"
        ]
        let trustedOfficialHosts: Set<String> = [
            "www.hsbc.com.hk", "hsbc.com.hk", "www.hangseng.com", "hangseng.com",
            "www.bochk.com", "bochk.com", "www.hkma.gov.hk", "www.immd.gov.hk",
            "www.hongkongpost.hk", "www.octopus.com.hk", "www.apple.com", "icloud.com",
            "www.paypal.com", "www.hko.gov.hk", "www.police.gov.hk", "police.gov.hk",
            "mail.google.com", "accounts.google.com", "www.google.com", "google.com",
            "outlook.live.com", "outlook.office.com", "www.bing.com", "bing.com",
            "www.sf-express.com", "sf-express.com"
        ]
        let isTrustedOfficial = trustedOfficialHosts.contains(where: { host == $0 || host.hasSuffix(".\($0)") })
        if !host.isEmpty && !isTrustedOfficial {
            let matchesImpersonatedBrand = brandImpersonationTokens.contains(where: { host.contains($0) })
            let isPunycodeHost = host.contains("xn--")
            if matchesImpersonatedBrand || isPunycodeHost {
                isPhishingIndicator = true
                signals.append(DetectionSignal(
                    name: "phishing_brand_impersonation",
                    category: "phishing",
                    score: 0.94,
                    weight: 3.5,
                    detail: "Domain '\(host)' impersonates a trusted institution or uses deceptive punycode."
                ))
            }
        }

        let phishingPhrases = [
            "verify bank account immediately", "account suspended", "parcel redelivery fee",
            "enter your otp", "update payment method", "confirm your password",
            "點擊驗證帳戶", "帳戶已被凍結", "包裹派送失敗", "輸入驗證碼", "免費領取補貼"
        ]
        let matchedPhishingPhrases = phishingPhrases.filter { lowerText.contains($0) }
        if !matchedPhishingPhrases.isEmpty {
            isPhishingIndicator = true
            signals.append(DetectionSignal(
                name: "phishing_credential_lure",
                category: "phishing",
                score: 0.90,
                weight: 3.0,
                detail: "Detected phishing credential or payment lure: \(matchedPhishingPhrases[0])."
            ))
        }

        let aiAdLurePhrases = [
            "guaranteed profit", "ai trading bot", "double your money", "claim urgent reward",
            "withdraw fee", "celebrity giveaway", "穩賺不賠", "保證回報", "限時領取"
        ]
        let matchedLures = aiAdLurePhrases.filter { lowerText.contains($0) || lowerURL.contains($0) }
        if !matchedLures.isEmpty {
            signals.append(DetectionSignal(
                name: "scam_ad_copy_lure",
                category: "semantic",
                score: 0.88,
                weight: 2.5,
                detail: "Detected high-risk ad lure language: \(matchedLures[0])."
            ))
        }

        if isAdContainer {
            signals.append(DetectionSignal(
                name: "ad_container_context",
                category: "dom",
                score: imageFlagged || !matchedLures.isEmpty ? 0.78 : 0.20,
                weight: 1.0,
                detail: "Link originated inside a sponsored/ad container."
            ))
        }

        let confidence = fuseSignals(signals)
        let shouldBlock = imageFlagged || confidence >= 0.68
        let isPhishingBlock = shouldBlock && isPhishingIndicator && !imageFlagged

        let risk: RiskLevel
        if isPhishingBlock || confidence >= 0.90 {
            risk = .highRiskScam
        } else if imageFlagged {
            risk = .verifiedAI
        } else if shouldBlock {
            risk = .likelyAI
        } else {
            risk = .safe
        }

        let action: InterventionAction
        let modalTitleKey: String
        let modalBodyKey: String
        let plainReason: String

        if isPhishingBlock {
            action = .blockPhishingWithModal
            modalTitleKey = VeriShieldStringKey.modalPhishingWarningTitle.rawValue
            modalBodyKey = VeriShieldStringKey.modalPhishingWarningBody.rawValue
            plainReason = "This website matches phishing or scam indicators that may steal personal information or money."
        } else if shouldBlock {
            action = .blockLinkWithModal
            modalTitleKey = VeriShieldStringKey.modalAIWarningTitle.rawValue
            modalBodyKey = VeriShieldStringKey.modalAIWarningBody.rawValue
            plainReason = "This link is associated with AI-generated or high-risk scam patterns."
        } else {
            action = .none
            modalTitleKey = VeriShieldStringKey.modalAIWarningTitle.rawValue
            modalBodyKey = VeriShieldStringKey.modalAIWarningBody.rawValue
            plainReason = "No AI scam or phishing indicators detected on this link."
        }

        let elapsed = Date().timeIntervalSince(start) * 1000.0
        return LinkInterceptDecision(
            shouldBlock: shouldBlock,
            riskLevel: risk,
            action: action,
            confidence: confidence,
            signals: signals,
            modalTitleKey: modalTitleKey,
            modalBodyKey: modalBodyKey,
            plainReason: plainReason,
            elapsedMS: elapsed
        )
    }

    /// Extracts URLs from an SMS or email body and screens the message 100% offline for phishing sites.
    public static func screenSMSOrEmail(
        sender: String,
        body: String,
        customScamDomains: Set<String> = []
    ) -> LinkInterceptDecision {
        let extractedURLs = extractURLs(from: body)
        if let firstURL = extractedURLs.first {
            var worstDecision: LinkInterceptDecision?
            for url in extractedURLs {
                let decision = evaluateAdLink(
                    url: url,
                    text: "\(sender) \(body)",
                    isAdContainer: false,
                    imageFlagged: false,
                    customScamDomains: customScamDomains
                )
                if decision.shouldBlock {
                    return decision
                }
                if worstDecision == nil || decision.confidence > (worstDecision?.confidence ?? 0.0) {
                    worstDecision = decision
                }
            }
            if let worstDecision {
                return worstDecision
            }
            return evaluateAdLink(
                url: firstURL,
                text: "\(sender) \(body)",
                isAdContainer: false,
                imageFlagged: false,
                customScamDomains: customScamDomains
            )
        }

        return evaluateAdLink(
            url: "",
            text: "\(sender) \(body)",
            isAdContainer: false,
            imageFlagged: false,
            customScamDomains: customScamDomains
        )
    }

    /// Lightweight offline URL extractor for SMS/email bodies (handles http/https and bare suspicious domains).
    public static func extractURLs(from text: String) -> [String] {
        var results: [String] = []
        let tokens = text.split(whereSeparator: { $0.isWhitespace || $0 == "<" || $0 == ">" || $0 == "\"" || $0 == "'" || $0 == "(" || $0 == ")" })
        for rawToken in tokens {
            var token = String(rawToken).trimmingCharacters(in: CharacterSet(charactersIn: ".,;:!?[]{}"))
            let lower = token.lowercased()
            if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
                results.append(token)
            } else if lower.contains(".") && !lower.contains("@") {
                let tlds = [".xyz", ".top", ".vip", ".click", ".buzz", ".gq", ".tk", ".cc", ".shop", ".com", ".hk", ".net", ".org"]
                if tlds.contains(where: { lower.contains($0) }) {
                    token = "https://\(token)"
                    results.append(token)
                }
            }
        }
        return results
    }

    // MARK: - Offline Pre-Ring Call Screening

    public static func canonicalizePhone(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        var out = ""
        for (idx, ch) in trimmed.enumerated() {
            if ch.isNumber || (ch == "+" && idx == 0) {
                out.append(ch)
            }
        }
        return out
    }

    public static func screenCall(
        caller: String,
        userNumber: String,
        recentBurstCount: UInt32,
        isInContacts: Bool,
        extraScamPhones: Set<String> = []
    ) -> CallScreenVerdict {
        let start = Date()
        let normCaller = canonicalizePhone(caller)
        let normUser = canonicalizePhone(userNumber)

        if isInContacts {
            return CallScreenVerdict(
                shouldBlockOrWarn: false,
                riskLevel: .safe,
                action: .none,
                confidence: 0.02,
                reasons: ["Caller is in your trusted contacts."],
                elapsedMS: Date().timeIntervalSince(start) * 1000.0
            )
        }

        var reasons: [String] = []
        var maxScore = 0.05

        let allKnown = embeddedScamPhones.union(extraScamPhones.map(canonicalizePhone))
        if allKnown.contains(normCaller) {
            reasons.append("Matches offline verified scam number database.")
            maxScore = max(maxScore, 0.98)
        }

        if normCaller.hasPrefix("00852") || normCaller.hasPrefix("+8523999") || normCaller.hasPrefix("+8523008") {
            reasons.append("International-origin Hong Kong (+852 / 00852) spoofing prefix alert.")
            maxScore = max(maxScore, 0.88)
        }

        let callerDigits = normCaller.filter(\.isNumber)
        let userDigits = normUser.filter(\.isNumber)
        if callerDigits.count >= 8, userDigits.count >= 8,
           callerDigits != userDigits,
           callerDigits.prefix(6) == userDigits.prefix(6) {
            reasons.append("Neighbor-spoofing pattern matching your phone prefix.")
            maxScore = max(maxScore, 0.82)
        }

        if recentBurstCount >= 4 {
            reasons.append("Rapid repeat-call burst (\(recentBurstCount) attempts) from an unknown number.")
            maxScore = max(maxScore, 0.85)
        }

        let flagged = maxScore >= 0.70
        let risk: RiskLevel = maxScore >= 0.90 ? .highRiskScam : (flagged ? .likelyAI : .safe)
        return CallScreenVerdict(
            shouldBlockOrWarn: flagged,
            riskLevel: risk,
            action: flagged ? .notifyAIDetected : .none,
            confidence: maxScore,
            reasons: reasons.isEmpty ? ["No offline scam indicators for this caller."] : reasons,
            elapsedMS: Date().timeIntervalSince(start) * 1000.0
        )
    }

    // MARK: - Offline Acoustic Voice Guard (Tier 1 DSP Fallback)

    public static func analyzeVoicePCM(samples: [Float], sampleRate: UInt32) -> VoiceVerdict {
        let start = Date()
        let sanitized = samples.filter { $0.isFinite }
        guard sanitized.count >= 320, sampleRate >= 8000 else {
            return VoiceVerdict(
                isSyntheticOrScam: false,
                riskLevel: .safe,
                action: .none,
                confidence: 0.0,
                tierUsed: .standard,
                signals: [],
                plainReason: "Listening for clear speech samples.",
                elapsedMS: Date().timeIntervalSince(start) * 1000.0
            )
        }

        // Frame-level RMS energy & digital-zero silence gate detection (20 ms windows).
        let frameLen = max(160, Int(sampleRate) / 50)
        var frameEnergies: [Double] = []
        var exactZeroFrames = 0
        var activeFrames = 0
        var idx = 0

        while idx + frameLen <= sanitized.count {
            var sumSq = 0.0
            for j in idx..<(idx + frameLen) {
                let s = Double(sanitized[j])
                sumSq += s * s
            }
            let rms = sqrt(sumSq / Double(frameLen))
            frameEnergies.append(rms)
            if rms < 1e-5 {
                exactZeroFrames += 1
            } else if rms > 0.02 {
                activeFrames += 1
            }
            idx += frameLen
        }

        // Compute normalized energy stability across active frames.
        let activeEnergies = frameEnergies.filter { $0 > 0.02 }
        var energyCV = 0.35
        if activeEnergies.count >= 4 {
            let mean = activeEnergies.reduce(0.0, +) / Double(activeEnergies.count)
            let variance = activeEnergies.reduce(0.0) { $0 + pow($1 - mean, 2) } / Double(activeEnergies.count)
            energyCV = mean > 1e-6 ? sqrt(variance) / mean : 0.35
        }

        let digitalZeroRatio = frameEnergies.isEmpty ? 0.0 : Double(exactZeroFrames) / Double(frameEnergies.count)
        let roboticStabilityScore = (activeFrames >= 8 && energyCV < 0.04) ? 0.82 : 0.14
        let silenceGateScore = (activeFrames >= 4 && digitalZeroRatio > 0.18 && digitalZeroRatio < 0.85) ? 0.78 : 0.10

        let signals = [
            DetectionSignal(
                name: "micro_prosody_envelope_cv",
                category: "voice_dsp",
                score: roboticStabilityScore,
                weight: 1.5,
                detail: String(format: "Active envelope variation CV=%.3f across %d frames.", energyCV, activeFrames)
            ),
            DetectionSignal(
                name: "digital_zero_silence_gate",
                category: "voice_dsp",
                score: silenceGateScore,
                weight: 1.2,
                detail: String(format: "Digital-zero pause ratio %.2f.", digitalZeroRatio)
            )
        ]

        let confidence = fuseSignals(signals)
        let flagged = confidence >= 0.68
        return VoiceVerdict(
            isSyntheticOrScam: flagged,
            riskLevel: flagged ? (confidence >= 0.85 ? .highRiskScam : .likelyAI) : .safe,
            action: flagged ? .notifyAIDetected : .none,
            confidence: confidence,
            tierUsed: .standard,
            signals: signals,
            plainReason: flagged
                ? "Voice shows hyper-uniform synthetic cadence or digital silence gating."
                : "Acoustic voice profile shows natural human variation.",
            elapsedMS: Date().timeIntervalSince(start) * 1000.0
        )
    }

    // MARK: - Offline Semantic Coercion Engine

    public static func analyzeSemanticText(
        transcript: String,
        capabilities: DeviceCapabilities = DeviceCapabilities(),
        modelReady: Bool = false
    ) -> SemanticVerdict {
        let start = Date()
        let lower = transcript.lowercased()
        let preferredTier = classifyDeviceTier(capabilities)
        let usedTier: DeviceTier = (preferredTier == .enhanced && modelReady) ? .enhanced : .standard
        let fellBack = (preferredTier == .enhanced && !modelReady)

        // Hard-negative awareness: family/news scam warnings should NOT false-positive.
        let educationalWarningCues = [
            "watch out for fake police", "be careful of scams", "scam warning",
            "提防假冒", "防騙", "提醒你小心騙案", "update your passbook", "go with you to"
        ]
        if educationalWarningCues.contains(where: { lower.contains($0) }) {
            return SemanticVerdict(
                isScamIntent: false,
                riskLevel: .safe,
                confidence: 0.06,
                matchedTactics: [],
                tierUsed: usedTier,
                fellBackToTier1: fellBack,
                elapsedMS: Date().timeIntervalSince(start) * 1000.0
            )
        }

        let tacticRules: [(String, [String])] = [
            ("impersonation_guess_who", ["guess who", "changed my number", "猜猜我是誰", "換咗電話號碼"]),
            ("secrecy_isolation", ["don't tell your family", "keep this confidential", "do not hang up", "唔好話俾屋企人知", "案件保密"]),
            ("authority_coercion", ["mainland police", "immigration department warrant", "icac investigation", "公安", "入境處", "廉政公署調查"]),
            ("financial_safe_account", ["safe account", "transfer via fps", "share your otp", "verification code", "安全帳戶", "轉數快", "驗證碼"]),
            ("investment_pig_butchering", ["guaranteed profit", "withdraw fee", "crypto mentor", "保證獲利", "解凍費"])
        ]

        var matched: [String] = []
        for (tactic, keywords) in tacticRules {
            if keywords.contains(where: { lower.contains($0) }) {
                matched.append(tactic)
            }
        }

        let isScam = matched.count >= 2 || (matched.count == 1 && (lower.contains("transfer") || lower.contains("otp") || lower.contains("轉帳") || lower.contains("驗證碼")))
        let confidence = isScam ? min(0.98, 0.72 + Double(matched.count) * 0.10) : (matched.isEmpty ? 0.05 : 0.42)
        let risk: RiskLevel = isScam ? .highRiskScam : (matched.isEmpty ? .safe : .caution)

        return SemanticVerdict(
            isScamIntent: isScam,
            riskLevel: risk,
            confidence: confidence,
            matchedTactics: matched,
            tierUsed: usedTier,
            fellBackToTier1: fellBack,
            elapsedMS: Date().timeIntervalSince(start) * 1000.0
        )
    }

    // MARK: - Offline Ed25519 Partner QR & .vsfeed Validation

    /// Canonical 32-byte Ed25519 root public key matching `verishield_enterprise::partner::DEFAULT_PARTNER_ROOT_PUBKEY`.
    public static let defaultPartnerRootPublicKey = Data([
        0xd6, 0x71, 0xc5, 0xf1, 0x52, 0xbb, 0xdb, 0x84, 0x0e, 0xe1, 0xa0, 0x89, 0xe1, 0x46, 0x45, 0xc0,
        0xd3, 0xb0, 0x85, 0xfd, 0x6b, 0xf4, 0x29, 0x33, 0x71, 0xcd, 0xc7, 0xb5, 0x1e, 0xb2, 0x2f, 0xf8
    ])

    /// Verifies an offline `VS-PARTNER-V1.<base64url-payload>.<base64url-sig>` QR certificate
    /// strictly against an RFC 8032 Ed25519 public key (defaults to `defaultPartnerRootPublicKey`).
    public static func verifyPartnerQR(
        _ qrString: String,
        trustedPublicKeyBytes: Data = OfflineProtectionCore.defaultPartnerRootPublicKey,
        nowUnix: UInt64 = UInt64(Date().timeIntervalSince1970)
    ) -> PartnerPass? {
        let trimmed = qrString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.utf8.count <= 8192 else { return nil }
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == Substring(partnerQRPrefix) else { return nil }

        let payloadB64 = String(parts[1])
        let sigB64 = String(parts[2])
        guard let payloadData = PKCEHelper.base64URLDecode(payloadB64),
              let sigData = PKCEHelper.base64URLDecode(sigB64),
              sigData.count == 64 else {
            return nil
        }

        struct RawPayload: Decodable {
            let partner_id: String
            let partner_name: String
            let tier_badge: String
            let region: String
            let issued_at: UInt64
            let expires_at: UInt64
            let feed_channel: String
        }

        guard let raw = try? JSONDecoder().decode(RawPayload.self, from: payloadData),
              !raw.partner_id.isEmpty,
              !raw.partner_name.isEmpty,
              raw.expires_at > raw.issued_at else {
            return nil
        }

        #if canImport(CryptoKit)
        guard let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: trustedPublicKeyBytes) else {
            return nil
        }
        let signedMessage = Data("\(partnerQRPrefix).\(payloadB64)".utf8)
        guard pubKey.isValidSignature(sigData, for: signedMessage) else {
            return nil
        }
        #else
        return nil
        #endif

        let withinWindow = nowUnix >= raw.issued_at && nowUnix < raw.expires_at

        return PartnerPass(
            partnerID: raw.partner_id,
            partnerName: raw.partner_name,
            tierBadge: raw.tier_badge,
            region: raw.region,
            issuedAt: raw.issued_at,
            expiresAt: raw.expires_at,
            feedChannel: raw.feed_channel,
            verified: withinWindow
        )
    }

    public enum ThreatFeedError: Error, Equatable, Sendable {
        case invalidFormat
        case rollbackRejected(current: UInt64, incoming: UInt64)
        case expiredFeed
        case invalidJSON
    }

    /// Validates and atomically merges an offline `.vsfeed` JSON delta with strict
    /// monotonic version anti-rollback enforcement.
    public static func applyThreatFeedDelta(
        data: Data,
        currentVersion: UInt64,
        domains: inout Set<String>,
        phoneHashes: inout Set<String>,
        aiPHashes: inout Set<String>,
        nowUnix: UInt64 = UInt64(Date().timeIntervalSince1970)
    ) throws -> FeedApplyReport {
        guard let delta = try? JSONDecoder().decode(ThreatFeedDelta.self, from: data) else {
            throw ThreatFeedError.invalidJSON
        }
        guard delta.format == vsfeedFormatV1 else {
            throw ThreatFeedError.invalidFormat
        }
        guard delta.version > currentVersion else {
            throw ThreatFeedError.rollbackRejected(current: currentVersion, incoming: delta.version)
        }
        if let exp = delta.expiresAt, nowUnix >= exp {
            throw ThreatFeedError.expiredFeed
        }

        var nextDomains = domains
        var nextPhones = phoneHashes
        var nextPHashes = aiPHashes

        var addedDomains = 0
        for d in delta.scamDomains {
            let norm = d.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !norm.isEmpty && nextDomains.insert(norm).inserted {
                addedDomains += 1
            }
        }
        var addedPhones = 0
        for p in delta.scamPhoneHashes {
            let norm = p.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !norm.isEmpty && nextPhones.insert(norm).inserted {
                addedPhones += 1
            }
        }
        var addedPHashes = 0
        for h in delta.aiPerceptualHashes {
            let norm = h.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !norm.isEmpty && nextPHashes.insert(norm).inserted {
                addedPHashes += 1
            }
        }

        var removed = 0
        for d in delta.removeScamDomains ?? [] {
            if nextDomains.remove(d.lowercased()) != nil { removed += 1 }
        }
        for p in delta.removeScamPhoneHashes ?? [] {
            if nextPhones.remove(p.lowercased()) != nil { removed += 1 }
        }
        for h in delta.removeAIPerceptualHashes ?? [] {
            if nextPHashes.remove(h.lowercased()) != nil { removed += 1 }
        }

        domains = nextDomains
        phoneHashes = nextPhones
        aiPHashes = nextPHashes

        return FeedApplyReport(
            previousVersion: currentVersion,
            newVersion: delta.version,
            addedPhoneHashes: addedPhones,
            addedDomains: addedDomains,
            addedAIPHashes: addedPHashes,
            removedEntries: removed,
            totalPhoneHashes: phoneHashes.count,
            totalDomains: domains.count,
            totalAIPHashes: aiPHashes.count
        )
    }
}
