import Foundation

// MARK: - Canonical Contract Enums (docs/CONTRACT.md)

/// Canonical risk classification shared across Rust core, Android, and iOS.
public enum RiskLevel: String, Codable, CaseIterable, Sendable, Hashable {
    case safe = "safe"
    case caution = "caution"
    case likelyAI = "likely_ai"
    case verifiedAI = "verified_ai"
    case highRiskScam = "high_risk_scam"

    /// True whenever content is flagged as likely/verified AI or a high-risk scam.
    public var isFlagged: Bool {
        switch self {
        case .likelyAI, .verifiedAI, .highRiskScam:
            return true
        case .safe, .caution:
            return false
        }
    }

    /// Numeric severity rank for sorting or highlighting alerts.
    public var severityRank: Int {
        switch self {
        case .safe: return 0
        case .caution: return 1
        case .likelyAI: return 2
        case .verifiedAI: return 3
        case .highRiskScam: return 4
        }
    }
}

/// Two-stage automatic background intervention action (visual + haptic only; zero TTS).
public enum InterventionAction: String, Codable, CaseIterable, Sendable, Hashable {
    case none = "none"
    case notifyAIDetected = "notify_ai_detected"
    case blockLinkWithModal = "block_link_with_modal"
    case blockPhishingWithModal = "block_phishing_with_modal"
}

/// On-device inference tier determined strictly from hardware, power, and user mode selection.
public enum DeviceTier: String, Codable, CaseIterable, Sendable, Hashable {
    case standard = "standard"
    case enhanced = "enhanced"
}

/// Engine selection mode: automatic hardware-based selection (default) or manual override.
public enum EngineSelectionMode: String, Codable, CaseIterable, Sendable, Hashable {
    case auto = "auto"
    case manualTier1 = "manual_tier1"
    case manualTier2 = "manual_tier2"
}

// MARK: - Canonical Contract Structs

/// Hardware and runtime capabilities used for offline Tier-1 vs Tier-2 gating.
public struct DeviceCapabilities: Codable, Equatable, Sendable {
    public static let minEnhancedRAMMB: UInt32 = 6144
    public static let minEnhancedBatteryPercent: UInt8 = 15

    public var ramMB: UInt32
    public var cpuCores: UInt8
    public var hasNPUOrFP16: Bool
    public var batteryPercent: UInt8
    public var lowPowerMode: Bool
    public var userOptedInTier2: Bool

    public enum CodingKeys: String, CodingKey {
        case ramMB = "ram_mb"
        case cpuCores = "cpu_cores"
        case hasNPUOrFP16 = "has_npu_or_fp16"
        case batteryPercent = "battery_percent"
        case lowPowerMode = "low_power_mode"
        case userOptedInTier2 = "user_opted_in_tier2"
    }

    public init(
        ramMB: UInt32 = 4096,
        cpuCores: UInt8 = 4,
        hasNPUOrFP16: Bool = false,
        batteryPercent: UInt8 = 100,
        lowPowerMode: Bool = false,
        userOptedInTier2: Bool = false
    ) {
        self.ramMB = ramMB
        self.cpuCores = cpuCores
        self.hasNPUOrFP16 = hasNPUOrFP16
        self.batteryPercent = batteryPercent
        self.lowPowerMode = lowPowerMode
        self.userOptedInTier2 = userOptedInTier2
    }
}

/// Individual forensic or heuristic signal contributing to a fused verdict.
public struct DetectionSignal: Codable, Equatable, Sendable, Identifiable {
    public var name: String
    public var category: String
    public var score: Double
    public var weight: Double
    public var detail: String

    public var id: String { "\(category):\(name)" }

    public init(
        name: String,
        category: String,
        score: Double,
        weight: Double,
        detail: String
    ) {
        let clampedScore: Double
        if score.isNaN {
            clampedScore = 0.0
        } else {
            clampedScore = min(max(score, 0.0), 1.0)
        }
        let sanitizedWeight = (weight.isFinite && weight >= 0.0) ? weight : 0.0
        self.name = name
        self.category = category
        self.score = clampedScore
        self.weight = sanitizedWeight
        self.detail = detail
    }
}

/// Verdict produced by offline image/frame AI-media forensics.
public struct MediaVerdict: Codable, Equatable, Sendable {
    public var isAIOrScam: Bool
    public var riskLevel: RiskLevel
    public var action: InterventionAction
    public var confidence: Double
    public var signals: [DetectionSignal]
    public var plainReason: String
    public var elapsedMS: Double

    public enum CodingKeys: String, CodingKey {
        case isAIOrScam = "is_ai_or_scam"
        case riskLevel = "risk_level"
        case action
        case confidence
        case signals
        case plainReason = "plain_reason"
        case elapsedMS = "elapsed_ms"
    }

    public init(
        isAIOrScam: Bool,
        riskLevel: RiskLevel,
        action: InterventionAction,
        confidence: Double,
        signals: [DetectionSignal],
        plainReason: String,
        elapsedMS: Double
    ) {
        self.isAIOrScam = isAIOrScam
        self.riskLevel = riskLevel
        self.action = action
        self.confidence = confidence
        self.signals = signals
        self.plainReason = plainReason
        self.elapsedMS = elapsedMS
    }
}

/// Stage-2 ad/link tap interception verdict.
public struct LinkInterceptDecision: Codable, Equatable, Sendable {
    public var shouldBlock: Bool
    public var riskLevel: RiskLevel
    public var action: InterventionAction
    public var confidence: Double
    public var signals: [DetectionSignal]
    public var modalTitleKey: String
    public var modalBodyKey: String
    public var plainReason: String
    public var elapsedMS: Double

    public enum CodingKeys: String, CodingKey {
        case shouldBlock = "should_block"
        case riskLevel = "risk_level"
        case action
        case confidence
        case signals
        case modalTitleKey = "modal_title_key"
        case modalBodyKey = "modal_body_key"
        case plainReason = "plain_reason"
        case elapsedMS = "elapsed_ms"
    }

    public init(
        shouldBlock: Bool,
        riskLevel: RiskLevel,
        action: InterventionAction,
        confidence: Double,
        signals: [DetectionSignal],
        modalTitleKey: String = "modal_ai_warning_title",
        modalBodyKey: String = "modal_ai_warning_body",
        plainReason: String,
        elapsedMS: Double
    ) {
        self.shouldBlock = shouldBlock
        self.riskLevel = riskLevel
        self.action = action
        self.confidence = confidence
        self.signals = signals
        self.modalTitleKey = modalTitleKey
        self.modalBodyKey = modalBodyKey
        self.plainReason = plainReason
        self.elapsedMS = elapsedMS
    }
}

/// Offline incoming call-screening verdict.
public struct CallScreenVerdict: Codable, Equatable, Sendable {
    public var shouldBlockOrWarn: Bool
    public var riskLevel: RiskLevel
    public var action: InterventionAction
    public var confidence: Double
    public var reasons: [String]
    public var elapsedMS: Double

    public enum CodingKeys: String, CodingKey {
        case shouldBlockOrWarn = "should_block_or_warn"
        case riskLevel = "risk_level"
        case action
        case confidence
        case reasons
        case elapsedMS = "elapsed_ms"
    }

    public init(
        shouldBlockOrWarn: Bool,
        riskLevel: RiskLevel,
        action: InterventionAction,
        confidence: Double,
        reasons: [String],
        elapsedMS: Double
    ) {
        self.shouldBlockOrWarn = shouldBlockOrWarn
        self.riskLevel = riskLevel
        self.action = action
        self.confidence = confidence
        self.reasons = reasons
        self.elapsedMS = elapsedMS
    }
}

/// Offline acoustic voice synthetic-speech / clone detection verdict.
public struct VoiceVerdict: Codable, Equatable, Sendable {
    public var isSyntheticOrScam: Bool
    public var riskLevel: RiskLevel
    public var action: InterventionAction
    public var confidence: Double
    public var tierUsed: DeviceTier
    public var signals: [DetectionSignal]
    public var plainReason: String
    public var elapsedMS: Double

    public enum CodingKeys: String, CodingKey {
        case isSyntheticOrScam = "is_synthetic_or_scam"
        case riskLevel = "risk_level"
        case action
        case confidence
        case tierUsed = "tier_used"
        case signals
        case plainReason = "plain_reason"
        case elapsedMS = "elapsed_ms"
    }

    public init(
        isSyntheticOrScam: Bool,
        riskLevel: RiskLevel,
        action: InterventionAction,
        confidence: Double,
        tierUsed: DeviceTier,
        signals: [DetectionSignal],
        plainReason: String,
        elapsedMS: Double
    ) {
        self.isSyntheticOrScam = isSyntheticOrScam
        self.riskLevel = riskLevel
        self.action = action
        self.confidence = confidence
        self.tierUsed = tierUsed
        self.signals = signals
        self.plainReason = plainReason
        self.elapsedMS = elapsedMS
    }
}

/// Offline semantic scam-intent verdict (Tier-2 local LLM or deterministic Tier-1 fallback).
public struct SemanticVerdict: Codable, Equatable, Sendable {
    public var isScamIntent: Bool
    public var riskLevel: RiskLevel
    public var confidence: Double
    public var matchedTactics: [String]
    public var tierUsed: DeviceTier
    public var fellBackToTier1: Bool
    public var elapsedMS: Double

    public enum CodingKeys: String, CodingKey {
        case isScamIntent = "is_scam_intent"
        case riskLevel = "risk_level"
        case confidence
        case matchedTactics = "matched_tactics"
        case tierUsed = "tier_used"
        case fellBackToTier1 = "fell_back_to_tier1"
        case elapsedMS = "elapsed_ms"
    }

    public init(
        isScamIntent: Bool,
        riskLevel: RiskLevel,
        confidence: Double,
        matchedTactics: [String],
        tierUsed: DeviceTier,
        fellBackToTier1: Bool,
        elapsedMS: Double
    ) {
        self.isScamIntent = isScamIntent
        self.riskLevel = riskLevel
        self.confidence = confidence
        self.matchedTactics = matchedTactics
        self.tierUsed = tierUsed
        self.fellBackToTier1 = fellBackToTier1
        self.elapsedMS = elapsedMS
    }
}

// MARK: - Enterprise Partner Pass, Threat Feed & Impact Metrics

/// Verified offline B2B2C Partner Pass extracted from an Ed25519-signed QR certificate.
public struct PartnerPass: Codable, Equatable, Sendable {
    public var partnerID: String
    public var partnerName: String
    public var tierBadge: String
    public var region: String
    public var issuedAt: UInt64
    public var expiresAt: UInt64
    public var feedChannel: String
    public var verified: Bool

    public enum CodingKeys: String, CodingKey {
        case partnerID = "partner_id"
        case partnerName = "partner_name"
        case tierBadge = "tier_badge"
        case region
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case feedChannel = "feed_channel"
        case verified
    }

    public init(
        partnerID: String,
        partnerName: String,
        tierBadge: String,
        region: String,
        issuedAt: UInt64,
        expiresAt: UInt64,
        feedChannel: String,
        verified: Bool
    ) {
        self.partnerID = partnerID
        self.partnerName = partnerName
        self.tierBadge = tierBadge
        self.region = region
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.feedChannel = feedChannel
        self.verified = verified
    }

    public func isActive(at nowUnix: UInt64 = UInt64(Date().timeIntervalSince1970)) -> Bool {
        verified && nowUnix >= issuedAt && nowUnix < expiresAt
    }
}

/// Offline localized Stage-1 and Stage-2 alert strings for Safari and native extensions.
public struct LocalizedModalStrings: Codable, Equatable, Sendable {
    public var languageCode: String
    public var rtl: Bool
    public var notifAIDetectedTitle: String
    public var notifAIDetectedBody: String
    public var notifVoiceScamTitle: String
    public var notifVoiceScamBody: String
    public var modalTitle: String
    public var modalBody: String
    public var phishingModalTitle: String
    public var phishingModalBody: String
    public var takeMeBack: String
    public var acknowledgeContinue: String

    public enum CodingKeys: String, CodingKey {
        case languageCode = "language_code"
        case code
        case rtl
        case notifAIDetectedTitle = "notif_ai_detected_title"
        case notifAIDetectedBody = "notif_ai_detected_body"
        case notifVoiceScamTitle = "notif_voice_scam_title"
        case notifVoiceScamBody = "notif_voice_scam_body"
        case modalTitle = "modal_ai_warning_title"
        case modalBody = "modal_ai_warning_body"
        case phishingModalTitle = "modal_phishing_warning_title"
        case phishingModalBody = "modal_phishing_warning_body"
        case takeMeBack = "modal_take_me_back"
        case acknowledgeContinue = "modal_acknowledge_continue"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.languageCode = try container.decodeIfPresent(String.self, forKey: .languageCode)
            ?? container.decodeIfPresent(String.self, forKey: .code)
            ?? "en"
        self.rtl = try container.decodeIfPresent(Bool.self, forKey: .rtl) ?? false
        self.notifAIDetectedTitle = try container.decodeIfPresent(String.self, forKey: .notifAIDetectedTitle)
            ?? LocalizedModalStrings.englishDefault.notifAIDetectedTitle
        self.notifAIDetectedBody = try container.decodeIfPresent(String.self, forKey: .notifAIDetectedBody)
            ?? LocalizedModalStrings.englishDefault.notifAIDetectedBody
        self.notifVoiceScamTitle = try container.decodeIfPresent(String.self, forKey: .notifVoiceScamTitle)
            ?? LocalizedModalStrings.englishDefault.notifVoiceScamTitle
        self.notifVoiceScamBody = try container.decodeIfPresent(String.self, forKey: .notifVoiceScamBody)
            ?? LocalizedModalStrings.englishDefault.notifVoiceScamBody
        self.modalTitle = try container.decodeIfPresent(String.self, forKey: .modalTitle)
            ?? LocalizedModalStrings.englishDefault.modalTitle
        self.modalBody = try container.decodeIfPresent(String.self, forKey: .modalBody)
            ?? LocalizedModalStrings.englishDefault.modalBody
        self.phishingModalTitle = try container.decodeIfPresent(String.self, forKey: .phishingModalTitle)
            ?? LocalizedModalStrings.englishDefault.phishingModalTitle
        self.phishingModalBody = try container.decodeIfPresent(String.self, forKey: .phishingModalBody)
            ?? LocalizedModalStrings.englishDefault.phishingModalBody
        self.takeMeBack = try container.decodeIfPresent(String.self, forKey: .takeMeBack)
            ?? LocalizedModalStrings.englishDefault.takeMeBack
        self.acknowledgeContinue = try container.decodeIfPresent(String.self, forKey: .acknowledgeContinue)
            ?? LocalizedModalStrings.englishDefault.acknowledgeContinue
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(languageCode, forKey: .languageCode)
        try container.encode(languageCode, forKey: .code)
        try container.encode(rtl, forKey: .rtl)
        try container.encode(notifAIDetectedTitle, forKey: .notifAIDetectedTitle)
        try container.encode(notifAIDetectedBody, forKey: .notifAIDetectedBody)
        try container.encode(notifVoiceScamTitle, forKey: .notifVoiceScamTitle)
        try container.encode(notifVoiceScamBody, forKey: .notifVoiceScamBody)
        try container.encode(modalTitle, forKey: .modalTitle)
        try container.encode(modalBody, forKey: .modalBody)
        try container.encode(phishingModalTitle, forKey: .phishingModalTitle)
        try container.encode(phishingModalBody, forKey: .phishingModalBody)
        try container.encode(takeMeBack, forKey: .takeMeBack)
        try container.encode(acknowledgeContinue, forKey: .acknowledgeContinue)
    }

    public static let englishDefault = LocalizedModalStrings(
        languageCode: "en",
        rtl: false,
        notifAIDetectedTitle: "AI-Generated Content Detected",
        notifAIDetectedBody: "Be careful — content on your screen appears to be AI-generated.",
        notifVoiceScamTitle: "Suspicious AI Voice Alert",
        notifVoiceScamBody: "This call shows signs of an AI-generated voice or scam pattern.",
        modalTitle: "AI-Generated Content Warning",
        modalBody: "This is AI-generated. This might be a scam.",
        phishingModalTitle: "Scam Website Warning",
        phishingModalBody: "This is a scam website. It might steal your personal information or money.",
        takeMeBack: "Take Me Back",
        acknowledgeContinue: "Acknowledge & Continue"
    )

    public init(
        languageCode: String,
        rtl: Bool,
        notifAIDetectedTitle: String,
        notifAIDetectedBody: String,
        notifVoiceScamTitle: String,
        notifVoiceScamBody: String,
        modalTitle: String,
        modalBody: String,
        phishingModalTitle: String = "Scam Website Warning",
        phishingModalBody: String = "This is a scam website. It might steal your personal information or money.",
        takeMeBack: String,
        acknowledgeContinue: String
    ) {
        self.languageCode = languageCode
        self.rtl = rtl
        self.notifAIDetectedTitle = notifAIDetectedTitle
        self.notifAIDetectedBody = notifAIDetectedBody
        self.notifVoiceScamTitle = notifVoiceScamTitle
        self.notifVoiceScamBody = notifVoiceScamBody
        self.modalTitle = modalTitle
        self.modalBody = modalBody
        self.phishingModalTitle = phishingModalTitle
        self.phishingModalBody = phishingModalBody
        self.takeMeBack = takeMeBack
        self.acknowledgeContinue = acknowledgeContinue
    }
}

/// Signed offline `.vsfeed` delta payload schema matching `verishield-enterprise`.
public struct ThreatFeedDelta: Codable, Equatable, Sendable {
    public var format: String
    public var version: UInt64
    public var channel: String
    public var issuedAt: UInt64
    public var expiresAt: UInt64?
    public var scamPhoneHashes: [String]
    public var scamDomains: [String]
    public var aiPerceptualHashes: [String]
    public var removeScamPhoneHashes: [String]?
    public var removeScamDomains: [String]?
    public var removeAIPerceptualHashes: [String]?
    public var signatureHex: String?

    public enum CodingKeys: String, CodingKey {
        case format
        case version
        case channel
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case scamPhoneHashes = "scam_phone_hashes"
        case scamDomains = "scam_domains"
        case aiPerceptualHashes = "ai_perceptual_hashes"
        case removeScamPhoneHashes = "remove_scam_phone_hashes"
        case removeScamDomains = "remove_scam_domains"
        case removeAIPerceptualHashes = "remove_ai_perceptual_hashes"
        case signatureHex = "signature_hex"
    }

    public init(
        format: String = "vsfeed-v1",
        version: UInt64,
        channel: String,
        issuedAt: UInt64,
        expiresAt: UInt64? = nil,
        scamPhoneHashes: [String] = [],
        scamDomains: [String] = [],
        aiPerceptualHashes: [String] = [],
        removeScamPhoneHashes: [String]? = nil,
        removeScamDomains: [String]? = nil,
        removeAIPerceptualHashes: [String]? = nil,
        signatureHex: String? = nil
    ) {
        self.format = format
        self.version = version
        self.channel = channel
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.scamPhoneHashes = scamPhoneHashes
        self.scamDomains = scamDomains
        self.aiPerceptualHashes = aiPerceptualHashes
        self.removeScamPhoneHashes = removeScamPhoneHashes
        self.removeScamDomains = removeScamDomains
        self.removeAIPerceptualHashes = removeAIPerceptualHashes
        self.signatureHex = signatureHex
    }
}

/// Result summary after applying a `.vsfeed` offline bundle.
public struct FeedApplyReport: Codable, Equatable, Sendable {
    public var previousVersion: UInt64
    public var newVersion: UInt64
    public var addedPhoneHashes: Int
    public var addedDomains: Int
    public var addedAIPHashes: Int
    public var removedEntries: Int
    public var totalPhoneHashes: Int
    public var totalDomains: Int
    public var totalAIPHashes: Int

    public enum CodingKeys: String, CodingKey {
        case previousVersion = "previous_version"
        case newVersion = "new_version"
        case addedPhoneHashes = "added_phone_hashes"
        case addedDomains = "added_domains"
        case addedAIPHashes = "added_ai_phashes"
        case removedEntries = "removed_entries"
        case totalPhoneHashes = "total_phone_hashes"
        case totalDomains = "total_domains"
        case totalAIPHashes = "total_ai_phashes"
    }

    public init(
        previousVersion: UInt64,
        newVersion: UInt64,
        addedPhoneHashes: Int,
        addedDomains: Int,
        addedAIPHashes: Int,
        removedEntries: Int,
        totalPhoneHashes: Int,
        totalDomains: Int,
        totalAIPHashes: Int
    ) {
        self.previousVersion = previousVersion
        self.newVersion = newVersion
        self.addedPhoneHashes = addedPhoneHashes
        self.addedDomains = addedDomains
        self.addedAIPHashes = addedAIPHashes
        self.removedEntries = removedEntries
        self.totalPhoneHashes = totalPhoneHashes
        self.totalDomains = totalDomains
        self.totalAIPHashes = totalAIPHashes
    }
}

/// Zero-PII aggregate metrics for HK ITF / Gerontech grant and institutional reporting.
public struct ImpactMetricsSnapshot: Codable, Equatable, Sendable {
    public static let defaultHKDSavedPerBlockedLink: UInt64 = 3_500
    public static let defaultHKDSavedPerBlockedPhishing: UInt64 = 5_000
    public static let defaultHKDSavedPerBlockedCall: UInt64 = 12_000

    public var cohortRegion: String
    public var partnerID: String?
    public var aiItemsFlagged: UInt64
    public var aiLinksBlocked: UInt64
    public var phishingSitesBlocked: UInt64
    public var callsScreened: UInt64
    public var scamCallsBlocked: UInt64
    public var estimatedHKDSaved: UInt64

    public enum CodingKeys: String, CodingKey {
        case cohortRegion = "cohort_region"
        case partnerID = "partner_id"
        case aiItemsFlagged = "ai_items_flagged"
        case aiLinksBlocked = "ai_links_blocked"
        case phishingSitesBlocked = "phishing_sites_blocked"
        case callsScreened = "calls_screened"
        case scamCallsBlocked = "scam_calls_blocked"
        case estimatedHKDSaved = "estimated_hkd_saved"
    }

    public init(
        cohortRegion: String = "HK",
        partnerID: String? = nil,
        aiItemsFlagged: UInt64 = 0,
        aiLinksBlocked: UInt64 = 0,
        phishingSitesBlocked: UInt64 = 0,
        callsScreened: UInt64 = 0,
        scamCallsBlocked: UInt64 = 0,
        estimatedHKDSaved: UInt64 = 0
    ) {
        self.cohortRegion = cohortRegion
        self.partnerID = partnerID
        self.aiItemsFlagged = aiItemsFlagged
        self.aiLinksBlocked = aiLinksBlocked
        self.phishingSitesBlocked = phishingSitesBlocked
        self.callsScreened = callsScreened
        self.scamCallsBlocked = scamCallsBlocked
        self.estimatedHKDSaved = estimatedHKDSaved
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.cohortRegion = try container.decodeIfPresent(String.self, forKey: .cohortRegion) ?? "HK"
        self.partnerID = try container.decodeIfPresent(String.self, forKey: .partnerID)
        self.aiItemsFlagged = try container.decodeIfPresent(UInt64.self, forKey: .aiItemsFlagged) ?? 0
        self.aiLinksBlocked = try container.decodeIfPresent(UInt64.self, forKey: .aiLinksBlocked) ?? 0
        self.phishingSitesBlocked = try container.decodeIfPresent(UInt64.self, forKey: .phishingSitesBlocked) ?? 0
        self.callsScreened = try container.decodeIfPresent(UInt64.self, forKey: .callsScreened) ?? 0
        self.scamCallsBlocked = try container.decodeIfPresent(UInt64.self, forKey: .scamCallsBlocked) ?? 0
        self.estimatedHKDSaved = try container.decodeIfPresent(UInt64.self, forKey: .estimatedHKDSaved) ?? 0
    }

    public mutating func recordAIFlagged() {
        aiItemsFlagged &+= 1
    }

    public mutating func recordLinkBlocked(hkdSaved: UInt64 = defaultHKDSavedPerBlockedLink) {
        aiLinksBlocked &+= 1
        estimatedHKDSaved &+= hkdSaved
    }

    public mutating func recordPhishingBlocked(hkdSaved: UInt64 = defaultHKDSavedPerBlockedPhishing) {
        phishingSitesBlocked &+= 1
        estimatedHKDSaved &+= hkdSaved
    }

    public mutating func recordCallScreened(wasScamBlocked: Bool, hkdSaved: UInt64 = defaultHKDSavedPerBlockedCall) {
        callsScreened &+= 1
        if wasScamBlocked {
            scamCallsBlocked &+= 1
            estimatedHKDSaved &+= hkdSaved
        }
    }

    /// Exports an anonymized Gerontech grant summary JSON string containing zero PII.
    public func exportGrantJSON() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(self),
              let text = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return text
    }
}

// MARK: - App Activity & Supporting Domain Models

public enum ActivitySourceKind: String, Codable, CaseIterable, Sendable {
    case networkShield = "network_shield"
    case safariShield = "safari_shield"
    case emailGuard = "email_guard"
    case callShield = "call_shield"
    case voiceGuard = "voice_guard"
    case youtube = "youtube"
    case instagram = "instagram"
    case screenBroadcast = "screen_broadcast"
    case quickCheck = "quick_check"
    case shareSheet = "share_sheet"

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = (try? container.decode(String.self)) ?? ""
        self = ActivitySourceKind(rawValue: raw) ?? .networkShield
    }

    public var symbolName: String {
        switch self {
        case .networkShield: return "globe"
        case .safariShield: return "safari.fill"
        case .emailGuard: return "envelope.badge.shield.half.filled.fill"
        case .callShield: return "phone.badge.shield.checkmark"
        case .voiceGuard: return "waveform.badge.magnifyingglass"
        case .youtube: return "play.rectangle.fill"
        case .instagram: return "camera.aperture"
        case .screenBroadcast: return "rectangle.inset.filled.badge.record"
        case .quickCheck: return "checkmark.shield.fill"
        case .shareSheet: return "square.and.arrow.up.circle.fill"
        }
    }

    public var displayTitle: String {
        switch self {
        case .networkShield: return "Web & Network Shield"
        case .safariShield: return "Safari"
        case .emailGuard: return "Email & Apps"
        case .callShield: return "Phone Calls"
        case .voiceGuard: return "Voice Guard"
        case .youtube: return "YouTube"
        case .instagram: return "Instagram"
        case .screenBroadcast: return "Screen Shield"
        case .quickCheck: return "Offline Check"
        case .shareSheet: return "Share Extension"
        }
    }
}

/// Dynamically aggregated threat count for whatever app or source threats occurred in.
public struct DynamicSourceBreakdownItem: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var sourceName: String
    public var symbolName: String
    public var detail: String
    public var blockedCount: Int

    public init(
        id: String,
        sourceName: String,
        symbolName: String,
        detail: String,
        blockedCount: Int
    ) {
        self.id = id
        self.sourceName = sourceName
        self.symbolName = symbolName
        self.detail = detail
        self.blockedCount = blockedCount
    }
}

public struct ActivityRecord: Codable, Equatable, Sendable, Identifiable {
    public var id: UUID
    public var timestamp: Date
    public var source: ActivitySourceKind
    public var appName: String?
    public var title: String
    public var summary: String
    public var riskLevel: RiskLevel
    public var action: InterventionAction
    public var confidence: Double
    public var signals: [DetectionSignal]
    public var targetPreview: String?
    public var elapsedMS: Double

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        source: ActivitySourceKind,
        appName: String? = nil,
        title: String,
        summary: String,
        riskLevel: RiskLevel,
        action: InterventionAction,
        confidence: Double,
        signals: [DetectionSignal] = [],
        targetPreview: String? = nil,
        elapsedMS: Double = 0.0
    ) {
        self.id = id
        self.timestamp = timestamp
        self.source = source
        self.appName = appName
        self.title = title
        self.summary = summary
        self.riskLevel = riskLevel
        self.action = action
        self.confidence = confidence
        self.signals = signals
        self.targetPreview = targetPreview
        self.elapsedMS = elapsedMS
    }

    /// Resolves the dynamic app or source display name (e.g., Chrome, Edge, Bing, Safari,
    /// Gmail, Apple Mail, Outlook, YouTube, Instagram, Phone Calls, or any custom app name).
    public var resolvedSourceName: String {
        if let explicit = appName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !explicit.isEmpty {
            return explicit
        }
        let haystack = "\(targetPreview ?? "") \(summary) \(title)".lowercased()
        switch source {
        case .networkShield, .safariShield, .emailGuard, .shareSheet, .screenBroadcast:
            if haystack.contains("gmail") || haystack.contains("mail.google.com") {
                return "Gmail"
            }
            if haystack.contains("outlook") || haystack.contains("office365") || haystack.contains("live.com") {
                return "Outlook"
            }
            if haystack.contains("apple mail") {
                return "Apple Mail"
            }
            if haystack.contains("youtube") || haystack.contains("youtu.be") {
                return "YouTube"
            }
            if haystack.contains("instagram") {
                return "Instagram"
            }
            if haystack.contains("chrome") {
                return "Chrome"
            }
            if haystack.contains("edge") {
                return "Edge"
            }
            if haystack.contains("bing") {
                return "Bing"
            }
            return source.displayTitle
        default:
            return source.displayTitle
        }
    }

    /// Picks a clean SF Symbol matching a dynamic source or app name.
    public static func symbolName(forSourceName name: String, fallback: ActivitySourceKind = .networkShield) -> String {
        let lower = name.lowercased()
        if lower.contains("safari") { return "safari.fill" }
        if lower.contains("chrome") || lower.contains("edge") || lower.contains("bing") || lower.contains("browser") || lower.contains("web") || lower.contains("network") {
            return "globe"
        }
        if lower.contains("gmail") || lower.contains("mail") || lower.contains("outlook") || lower.contains("email") {
            return "envelope.badge.shield.half.filled.fill"
        }
        if lower.contains("youtube") { return "play.rectangle.fill" }
        if lower.contains("instagram") { return "camera.aperture" }
        if lower.contains("phone") || lower.contains("call") { return "phone.badge.shield.checkmark" }
        if lower.contains("voice") { return "waveform.badge.magnifyingglass" }
        return fallback.symbolName
    }

    /// Dynamically groups flagged/blocked activity records by whatever app or source they occurred in.
    public static func summarizeBySource(_ records: [ActivityRecord]) -> [DynamicSourceBreakdownItem] {
        let threats = records.filter { $0.riskLevel.isFlagged || $0.action != .none }
        guard !threats.isEmpty else { return [] }

        struct Bucket {
            var displayName: String
            var symbolName: String
            var count: Int
            var hasPhishing: Bool
            var hasAI: Bool
            var hasCallOrVoice: Bool
        }

        var buckets: [String: Bucket] = [:]
        for record in threats {
            let name = record.resolvedSourceName
            let key = name.lowercased()
            let isPhishing = record.action == .blockPhishingWithModal
            let isCallOrVoice = record.source == .callShield || record.source == .voiceGuard
            let isAI = record.action == .notifyAIDetected || record.action == .blockLinkWithModal

            if var existing = buckets[key] {
                existing.count += 1
                existing.hasPhishing = existing.hasPhishing || isPhishing
                existing.hasAI = existing.hasAI || isAI
                existing.hasCallOrVoice = existing.hasCallOrVoice || isCallOrVoice
                buckets[key] = existing
            } else {
                buckets[key] = Bucket(
                    displayName: name,
                    symbolName: symbolName(forSourceName: name, fallback: record.source),
                    count: 1,
                    hasPhishing: isPhishing,
                    hasAI: isAI,
                    hasCallOrVoice: isCallOrVoice
                )
            }
        }

        return buckets.map { key, bucket in
            let detail: String
            if bucket.hasCallOrVoice {
                detail = "Scam calls & cloned voice alerts stopped offline"
            } else if bucket.hasPhishing && bucket.hasAI {
                detail = "Phishing links & AI scam content blocked offline"
            } else if bucket.hasPhishing {
                detail = "Phishing & scam links blocked offline"
            } else {
                detail = "AI-generated media & scam patterns flagged offline"
            }
            return DynamicSourceBreakdownItem(
                id: key,
                sourceName: bucket.displayName,
                symbolName: bucket.symbolName,
                detail: detail,
                blockedCount: bucket.count
            )
        }
        .sorted { lhs, rhs in
            if lhs.blockedCount != rhs.blockedCount {
                return lhs.blockedCount > rhs.blockedCount
            }
            return lhs.sourceName.localizedCaseInsensitiveCompare(rhs.sourceName) == .orderedAscending
        }
    }
}

public struct TrustedFamilyContact: Codable, Equatable, Sendable {
    public var name: String
    public var phoneNumber: String
    public var relationship: String

    public init(name: String, phoneNumber: String, relationship: String) {
        self.name = name
        self.phoneNumber = phoneNumber
        self.relationship = relationship
    }

    /// Returns a safe `tel:` URL with whitespace stripped.
    public var dialURL: URL? {
        let allowed = Set("+0123456789")
        let cleaned = String(phoneNumber.filter { allowed.contains($0) })
        guard !cleaned.isEmpty else { return nil }
        return URL(string: "tel://\(cleaned)")
    }
}

/// Single integrated offline Tier-2 model auto-loaded by the proprietary Rust engine (`VeriShieldCore`).
public struct OfflineModelDescriptor: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var displayName: String
    public var fileName: String
    public var sizeMB: Int
    public var expectedSHA256Prefix: String
    public var isInstalledLocally: Bool
    public var sha256Verified: Bool

    public init(
        id: String,
        displayName: String,
        fileName: String,
        sizeMB: Int,
        expectedSHA256Prefix: String,
        isInstalledLocally: Bool = true,
        sha256Verified: Bool = true
    ) {
        self.id = id
        self.displayName = displayName
        self.fileName = fileName
        self.sizeMB = sizeMB
        self.expectedSHA256Prefix = expectedSHA256Prefix
        self.isInstalledLocally = isInstalledLocally
        self.sha256Verified = sha256Verified
    }

    /// Sole integrated on-device model auto-loaded at startup by VeriShield's proprietary Rust engine.
    public static let integratedLlamaModel = OfflineModelDescriptor(
        id: "llama-3.2-1b-instruct-q4_k_m",
        displayName: "Llama 3.2 1B (Q4_K_M)",
        fileName: "llama-3.2-1b-instruct-q4_k_m.gguf",
        sizeMB: 740,
        expectedSHA256Prefix: "3b91d804",
        isInstalledLocally: true,
        sha256Verified: true
    )

    public static let defaultCatalog: [OfflineModelDescriptor] = [
        integratedLlamaModel
    ]
}
