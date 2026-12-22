import Foundation

/// All 36 canonical localization keys shared with `Localizable.xcstrings` and `i18n/catalog.json`.
public enum VeriShieldStringKey: String, CaseIterable, Sendable {
    case appName = "app_name"
    case shieldActiveTitle = "shield_active_title"
    case shieldOfflineBadge = "shield_offline_badge"
    case guardScreenShield = "guard_screen_shield"
    case guardLinkGuard = "guard_link_guard"
    case guardCallShield = "guard_call_shield"
    case guardVoiceGuard = "guard_voice_guard"
    case summaryTodayTitle = "summary_today_title"
    case summaryAIFlagged = "summary_ai_flagged"
    case summaryLinksBlocked = "summary_links_blocked"
    case summaryCallsScreened = "summary_calls_screened"
    case recentActivityTitle = "recent_activity_title"
    case actionCallFamily = "action_call_family"
    case actionQuickCheck = "action_quick_check"
    case partnerBadgePrefix = "partner_badge_prefix"
    case notifAIDetectedTitle = "notif_ai_detected_title"
    case notifAIDetectedBody = "notif_ai_detected_body"
    case notifVoiceScamTitle = "notif_voice_scam_title"
    case notifVoiceScamBody = "notif_voice_scam_body"
    case modalAIWarningTitle = "modal_ai_warning_title"
    case modalAIWarningBody = "modal_ai_warning_body"
    case modalTakeMeBack = "modal_take_me_back"
    case modalAcknowledgeContinue = "modal_acknowledge_continue"
    case settingsTitle = "settings_title"
    case settingsGoogleSignIn = "settings_google_signin"
    case settingsLanguage = "settings_language"
    case settingsPartnerCode = "settings_partner_code"
    case settingsDeviceTier = "settings_device_tier"
    case settingsTelemetry = "settings_telemetry"
    case settingsImpact = "settings_impact"
    case modalPhishingWarningTitle = "modal_phishing_warning_title"
    case modalPhishingWarningBody = "modal_phishing_warning_body"
    case tabStatistics = "tab_statistics"
    case statsPhishingBlocked = "stats_phishing_blocked"
    case engineModeAuto = "engine_mode_auto"
    case engineTier2ManualWarning = "engine_tier2_manual_warning"

    public var englishFallback: String {
        switch self {
        case .appName: return "VeriShield"
        case .shieldActiveTitle: return "Automatic Protection Active"
        case .shieldOfflineBadge: return "Works 100% Offline"
        case .guardScreenShield: return "Screen Shield"
        case .guardLinkGuard: return "Link Guard"
        case .guardCallShield: return "Call Shield"
        case .guardVoiceGuard: return "Voice Guard"
        case .summaryTodayTitle: return "Today's Protection"
        case .summaryAIFlagged: return "AI Flagged"
        case .summaryLinksBlocked: return "Links Blocked"
        case .summaryCallsScreened: return "Calls Screened"
        case .recentActivityTitle: return "Recent Activity"
        case .actionCallFamily: return "Call Trusted Family"
        case .actionQuickCheck: return "Quick Offline Check"
        case .partnerBadgePrefix: return "Protected with Partner"
        case .notifAIDetectedTitle: return "AI-Generated Content Detected"
        case .notifAIDetectedBody: return "Be careful — content on your screen appears to be AI-generated."
        case .notifVoiceScamTitle: return "Suspicious AI Voice Alert"
        case .notifVoiceScamBody: return "This call shows signs of an AI-generated voice or scam pattern."
        case .modalAIWarningTitle: return "AI-Generated Content Warning"
        case .modalAIWarningBody: return "This is AI-generated. This might be a scam."
        case .modalTakeMeBack: return "Take Me Back"
        case .modalAcknowledgeContinue: return "Acknowledge & Continue"
        case .settingsTitle: return "Settings"
        case .settingsGoogleSignIn: return "Continue with Google"
        case .settingsLanguage: return "Language"
        case .settingsPartnerCode: return "Partner Protection Code"
        case .settingsDeviceTier: return "AI Protection Engine"
        case .settingsTelemetry: return "Anonymous Scam Protection Sharing"
        case .settingsImpact: return "Protection Impact Summary"
        case .modalPhishingWarningTitle: return "Scam Website Warning"
        case .modalPhishingWarningBody: return "This is a scam website. It might steal your personal information or money."
        case .tabStatistics: return "Statistics"
        case .statsPhishingBlocked: return "Phishing Sites Blocked"
        case .engineModeAuto: return "Auto Mode (Recommended)"
        case .engineTier2ManualWarning: return "Tier 2 runs a local AI model and uses more memory. If you have a powerful phone (6 GB+ RAM), you should use it for maximum accuracy."
        }
    }
}

/// Metadata and offline translations for one bundled world language.
public struct LanguageOption: Codable, Equatable, Sendable, Identifiable {
    public var code: String
    public var nameEn: String
    public var nameNative: String
    public var rtl: Bool
    public var strings: [String: String]

    public var id: String { code }

    public enum CodingKeys: String, CodingKey {
        case code
        case nameEn = "name_en"
        case nameNative = "name_native"
        case rtl
        case strings
    }

    public init(
        code: String,
        nameEn: String,
        nameNative: String,
        rtl: Bool,
        strings: [String: String]
    ) {
        self.code = code
        self.nameEn = nameEn
        self.nameNative = nameNative
        self.rtl = rtl
        self.strings = strings
    }
}

public struct LanguageCatalogPayload: Codable, Equatable, Sendable {
    public var version: String
    public var sourceLanguage: String
    public var count: Int
    public var canonicalKeys: [String]
    public var languages: [LanguageOption]

    public enum CodingKeys: String, CodingKey {
        case version
        case sourceLanguage = "source_language"
        case count
        case canonicalKeys = "canonical_keys"
        case languages
    }
}

/// Offline 125-language catalog loader, search engine, and RTL helper.
public struct LanguageCatalog: Sendable {
    public static let canonicalRTLCodes: Set<String> = [
        "ar", "he", "ur", "fa", "ps", "sd", "ug", "ku", "yi", "dv", "ks", "pa-Arab", "prs"
    ]

    public let languages: [LanguageOption]
    private let byCode: [String: LanguageOption]

    public init(languages: [LanguageOption]) {
        self.languages = languages
        var map: [String: LanguageOption] = [:]
        for item in languages {
            map[item.code.lowercased()] = item
        }
        self.byCode = map
    }

    public static func load(from data: Data) throws -> LanguageCatalog {
        let payload = try JSONDecoder().decode(LanguageCatalogPayload.self, from: data)
        return LanguageCatalog(languages: payload.languages)
    }

    public static func load(from bundle: Bundle = .main) -> LanguageCatalog {
        if let url = bundle.url(forResource: "languages", withExtension: "json"),
           let data = try? Data(contentsOf: url),
           let catalog = try? LanguageCatalog.load(from: data),
           !catalog.languages.isEmpty {
            return catalog
        }
        return .fallbackMinimal
    }

    public static var fallbackMinimal: LanguageCatalog {
        let enStrings = Dictionary(uniqueKeysWithValues: VeriShieldStringKey.allCases.map {
            ($0.rawValue, $0.englishFallback)
        })
        return LanguageCatalog(languages: [
            LanguageOption(code: "en", nameEn: "English", nameNative: "English", rtl: false, strings: enStrings),
            LanguageOption(code: "zh-HK", nameEn: "Chinese (Traditional, Hong Kong)", nameNative: "繁體中文（香港）", rtl: false, strings: enStrings),
            LanguageOption(code: "ar", nameEn: "Arabic", nameNative: "العربية", rtl: true, strings: enStrings)
        ])
    }

    public func language(for code: String) -> LanguageOption? {
        let lowered = code.lowercased()
        if let exact = byCode[lowered] {
            return exact
        }
        if let primary = lowered.split(separator: "-").first,
           let base = byCode[String(primary)] {
            return base
        }
        return byCode["en"]
    }

    public func isRTL(languageCode: String) -> Bool {
        if let lang = language(for: languageCode) {
            return lang.rtl
        }
        let lowered = languageCode.lowercased()
        if Self.canonicalRTLCodes.contains(where: { $0.lowercased() == lowered }) {
            return true
        }
        if let primary = lowered.split(separator: "-").first {
            return Self.canonicalRTLCodes.contains(String(primary))
        }
        return false
    }

    public func localizedString(for key: VeriShieldStringKey, languageCode: String) -> String {
        if let lang = language(for: languageCode),
           let value = lang.strings[key.rawValue],
           !value.isEmpty {
            return value
        }
        return key.englishFallback
    }

    public func modalStrings(for languageCode: String) -> LocalizedModalStrings {
        let resolved = language(for: languageCode)
        let code = resolved?.code ?? "en"
        return LocalizedModalStrings(
            languageCode: code,
            rtl: resolved?.rtl ?? isRTL(languageCode: code),
            notifAIDetectedTitle: localizedString(for: .notifAIDetectedTitle, languageCode: code),
            notifAIDetectedBody: localizedString(for: .notifAIDetectedBody, languageCode: code),
            notifVoiceScamTitle: localizedString(for: .notifVoiceScamTitle, languageCode: code),
            notifVoiceScamBody: localizedString(for: .notifVoiceScamBody, languageCode: code),
            modalTitle: localizedString(for: .modalAIWarningTitle, languageCode: code),
            modalBody: localizedString(for: .modalAIWarningBody, languageCode: code),
            phishingModalTitle: localizedString(for: .modalPhishingWarningTitle, languageCode: code),
            phishingModalBody: localizedString(for: .modalPhishingWarningBody, languageCode: code),
            takeMeBack: localizedString(for: .modalTakeMeBack, languageCode: code),
            acknowledgeContinue: localizedString(for: .modalAcknowledgeContinue, languageCode: code)
        )
    }

    public func search(query: String) -> [LanguageOption] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return languages }
        let needle = trimmed.lowercased()
        return languages.filter { lang in
            lang.nameEn.lowercased().contains(needle)
                || lang.nameNative.lowercased().contains(needle)
                || lang.code.lowercased().contains(needle)
        }
    }
}
