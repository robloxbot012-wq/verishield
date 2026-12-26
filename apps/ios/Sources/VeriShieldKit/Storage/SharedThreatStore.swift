import Foundation

/// A single entry supplied to Apple's CallKit `CXCallDirectoryExtension`.
public struct CallDirectoryEntry: Codable, Equatable, Hashable, Sendable {
    public var phoneNumber: Int64
    public var label: String
    public var shouldBlock: Bool

    public init(phoneNumber: Int64, label: String, shouldBlock: Bool) {
        self.phoneNumber = phoneNumber
        self.label = label
        self.shouldBlock = shouldBlock
    }
}

/// Shared App Group (`group.com.verishield.shared`) offline persistence store used by
/// the main app and all 7 native iOS extensions.
public final class SharedProtectionStore: @unchecked Sendable {
    public static let appGroupIdentifier = "group.com.verishield.shared"

    private enum Keys {
        static let activeLanguageCode = "verishield.active_language_code"
        static let localizedModal = "verishield.localized_modal_strings"
        static let activityRecords = "verishield.recent_activity_records"
        static let impactSnapshot = "verishield.impact_metrics_snapshot"
        static let partnerPass = "verishield.partner_pass"
        static let trustedFamily = "verishield.trusted_family_contact"
        static let threatFeedVersion = "verishield.threat_feed_version"
        static let customScamDomains = "verishield.custom_scam_domains"
        static let customCallEntries = "verishield.custom_call_directory_entries"
        static let telemetryOptIn = "verishield.telemetry_opt_in"
        static let tier2OptIn = "verishield.tier2_opt_in"
        static let engineSelectionMode = "verishield.engine_selection_mode"
        static let voiceGuardEnabled = "verishield.voice_guard_enabled"
        static let liveCallerIDServiceURL = "verishield.live_caller_id_service_url"
        static let liveCallerIDTokenIssuerURL = "verishield.live_caller_id_token_issuer_url"
    }

    private let defaults: UserDefaults
    private let lock = NSLock()

    public init(suiteName: String? = SharedProtectionStore.appGroupIdentifier) {
        if let suiteName, let suiteDefaults = UserDefaults(suiteName: suiteName) {
            self.defaults = suiteDefaults
        } else {
            self.defaults = .standard
        }
    }

    public init(userDefaults: UserDefaults) {
        self.defaults = userDefaults
    }

    // MARK: - Language & Localized Modal Strings

    public var activeLanguageCode: String {
        get {
            lock.lock()
            defer { lock.unlock() }
            return defaults.string(forKey: Keys.activeLanguageCode) ?? "en"
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(newValue, forKey: Keys.activeLanguageCode)
        }
    }

    public func saveLocalizedModalStrings(_ strings: LocalizedModalStrings) {
        lock.lock()
        defer { lock.unlock() }
        if let data = try? JSONEncoder().encode(strings) {
            defaults.set(data, forKey: Keys.localizedModal)
        }
    }

    public func loadLocalizedModalStrings() -> LocalizedModalStrings {
        lock.lock()
        defer { lock.unlock() }
        guard let data = defaults.data(forKey: Keys.localizedModal),
              let decoded = try? JSONDecoder().decode(LocalizedModalStrings.self, from: data) else {
            return .englishDefault
        }
        return decoded
    }

    // MARK: - Activity Feed & Impact Counters

    public func loadActivityRecords() -> [ActivityRecord] {
        lock.lock()
        defer { lock.unlock() }
        guard let data = defaults.data(forKey: Keys.activityRecords),
              let records = try? JSONDecoder().decode([ActivityRecord].self, from: data) else {
            return []
        }
        return records
    }

    public func appendActivityRecord(_ record: ActivityRecord, maxCount: Int = 50) {
        lock.lock()
        defer { lock.unlock() }
        var existing: [ActivityRecord] = []
        if let data = defaults.data(forKey: Keys.activityRecords),
           let decoded = try? JSONDecoder().decode([ActivityRecord].self, from: data) {
            existing = decoded
        }
        existing.insert(record, at: 0)
        if existing.count > maxCount {
            existing = Array(existing.prefix(maxCount))
        }
        if let encoded = try? JSONEncoder().encode(existing) {
            defaults.set(encoded, forKey: Keys.activityRecords)
        }
    }

    public func loadImpactSnapshot() -> ImpactMetricsSnapshot {
        lock.lock()
        defer { lock.unlock() }
        guard let data = defaults.data(forKey: Keys.impactSnapshot),
              let decoded = try? JSONDecoder().decode(ImpactMetricsSnapshot.self, from: data) else {
            return ImpactMetricsSnapshot()
        }
        return decoded
    }

    public func saveImpactSnapshot(_ snapshot: ImpactMetricsSnapshot) {
        lock.lock()
        defer { lock.unlock() }
        if let data = try? JSONEncoder().encode(snapshot) {
            defaults.set(data, forKey: Keys.impactSnapshot)
        }
    }

    // MARK: - Partner Pass & Threat Feed

    public func loadPartnerPass() -> PartnerPass? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = defaults.data(forKey: Keys.partnerPass) else { return nil }
        return try? JSONDecoder().decode(PartnerPass.self, from: data)
    }

    public func savePartnerPass(_ pass: PartnerPass?) {
        lock.lock()
        defer { lock.unlock() }
        if let pass, let data = try? JSONEncoder().encode(pass) {
            defaults.set(data, forKey: Keys.partnerPass)
        } else {
            defaults.removeObject(forKey: Keys.partnerPass)
        }
    }

    public var threatFeedVersion: UInt64 {
        get {
            lock.lock()
            defer { lock.unlock() }
            if let num = defaults.object(forKey: Keys.threatFeedVersion) as? NSNumber {
                return num.uint64Value
            }
            return 1
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(NSNumber(value: newValue), forKey: Keys.threatFeedVersion)
        }
    }

    public func loadCustomScamDomains() -> Set<String> {
        lock.lock()
        defer { lock.unlock() }
        let list = defaults.stringArray(forKey: Keys.customScamDomains) ?? []
        return Set(list)
    }

    public func saveCustomScamDomains(_ domains: Set<String>) {
        lock.lock()
        defer { lock.unlock() }
        defaults.set(Array(domains).sorted(), forKey: Keys.customScamDomains)
    }

    // MARK: - CallKit Directory Baseline + Delta Entries

    /// Embedded offline HK & global scam numbers (strictly positive E.164 integers).
    public static let embeddedBaselineCallEntries: [CallDirectoryEntry] = [
        CallDirectoryEntry(phoneNumber: 18005550199, label: "VeriShield: Suspected Impersonation Scam", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 442079460999, label: "VeriShield: Suspected AI Voice Scam", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 85221119999, label: "VeriShield: Spoofed Bank Alert Call", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 85230089999, label: "VeriShield: Suspected HK Scam Call", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 85239990001, label: "VeriShield: Known Scam Caller (+852)", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 85239990002, label: "VeriShield: Known Scam Caller (+852)", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 85258089999, label: "VeriShield: Suspected Parcel Scam", shouldBlock: false),
        CallDirectoryEntry(phoneNumber: 85269990001, label: "VeriShield: Suspected AI Voice Call", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 85299990000, label: "VeriShield: High-Risk Impersonation", shouldBlock: true),
        CallDirectoryEntry(phoneNumber: 8613800009999, label: "VeriShield: Suspected Cross-Border Scam", shouldBlock: true)
    ]

    /// Deduplicates and sorts CallKit directory entries in strictly ascending numerical order,
    /// as required by `CXCallDirectoryExtensionContext`.
    public static func sortedUniqueCallEntries(_ entries: [CallDirectoryEntry]) -> [CallDirectoryEntry] {
        var dedup: [Int64: CallDirectoryEntry] = [:]
        for entry in entries where entry.phoneNumber > 0 {
            if let existing = dedup[entry.phoneNumber] {
                dedup[entry.phoneNumber] = CallDirectoryEntry(
                    phoneNumber: entry.phoneNumber,
                    label: entry.label.isEmpty ? existing.label : entry.label,
                    shouldBlock: existing.shouldBlock || entry.shouldBlock
                )
            } else {
                dedup[entry.phoneNumber] = entry
            }
        }
        return dedup.values.sorted { $0.phoneNumber < $1.phoneNumber }
    }

    public func loadAllCallDirectoryEntries() -> [CallDirectoryEntry] {
        lock.lock()
        defer { lock.unlock() }
        var combined = Self.embeddedBaselineCallEntries
        if let data = defaults.data(forKey: Keys.customCallEntries),
           let custom = try? JSONDecoder().decode([CallDirectoryEntry].self, from: data) {
            combined.append(contentsOf: custom)
        }
        return Self.sortedUniqueCallEntries(combined)
    }

    public func saveCustomCallDirectoryEntries(_ entries: [CallDirectoryEntry]) {
        lock.lock()
        defer { lock.unlock() }
        let sorted = Self.sortedUniqueCallEntries(entries)
        if let data = try? JSONEncoder().encode(sorted) {
            defaults.set(data, forKey: Keys.customCallEntries)
        }
    }

    // MARK: - Trusted Family Contact & Preferences

    public func loadTrustedFamilyContact() -> TrustedFamilyContact? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = defaults.data(forKey: Keys.trustedFamily) else { return nil }
        return try? JSONDecoder().decode(TrustedFamilyContact.self, from: data)
    }

    public func saveTrustedFamilyContact(_ contact: TrustedFamilyContact?) {
        lock.lock()
        defer { lock.unlock() }
        if let contact, let data = try? JSONEncoder().encode(contact) {
            defaults.set(data, forKey: Keys.trustedFamily)
        } else {
            defaults.removeObject(forKey: Keys.trustedFamily)
        }
    }

    /// Opt-in anonymous scam protection sharing (strictly defaults to `false`).
    public var telemetryOptIn: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return defaults.bool(forKey: Keys.telemetryOptIn)
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(newValue, forKey: Keys.telemetryOptIn)
        }
    }

    /// User opt-in for flagship Tier-2 Enhanced local LLM protection (defaults to `false`).
    public var tier2OptIn: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return defaults.bool(forKey: Keys.tier2OptIn)
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(newValue, forKey: Keys.tier2OptIn)
        }
    }

    /// AI engine selection mode: Auto Mode (default) vs Manual Tier 1 / Tier 2.
    public var engineSelectionMode: EngineSelectionMode {
        get {
            lock.lock()
            defer { lock.unlock() }
            if let raw = defaults.string(forKey: Keys.engineSelectionMode),
               let parsed = EngineSelectionMode(rawValue: raw) {
                return parsed
            }
            return .auto
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(newValue.rawValue, forKey: Keys.engineSelectionMode)
        }
    }

    /// Offline Voice Guard toggle — enabled by default on launch.
    public var voiceGuardEnabled: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            if let stored = defaults.object(forKey: Keys.voiceGuardEnabled) as? Bool {
                return stored
            }
            return true
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(newValue, forKey: Keys.voiceGuardEnabled)
        }
    }

    /// Optional partner PIR endpoint URLs for iOS 18 Live Caller ID Lookup.
    public var liveCallerIDServiceURLString: String? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return defaults.string(forKey: Keys.liveCallerIDServiceURL)
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(newValue, forKey: Keys.liveCallerIDServiceURL)
        }
    }

    public var liveCallerIDTokenIssuerURLString: String? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return defaults.string(forKey: Keys.liveCallerIDTokenIssuerURL)
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            defaults.set(newValue, forKey: Keys.liveCallerIDTokenIssuerURL)
        }
    }
}
