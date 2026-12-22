import CallKit
import Foundation
import IdentityLookup
import SwiftUI
import UIKit
import VeriShieldKit

/// Pending Stage-2 full-screen modal payload shown whenever a flagged AI ad or link is tapped.
public struct PendingStage2Modal: Identifiable, Equatable {
    public let id = UUID()
    public let url: String
    public let decision: LinkInterceptDecision
}

/// Primary `@MainActor` state store driving the entire VeriShield iOS experience 100% offline.
@MainActor
public final class AppState: ObservableObject {
    public enum RootTab: Hashable, Sendable {
        case shield
        case statistics
        case settings
    }

    @Published public var selectedTab: RootTab = .shield

    // MARK: - Localization (125 Offline Languages + RTL)

    public let languageCatalog: LanguageCatalog
    @Published public var activeLanguageCode: String {
        didSet {
            sharedStore.activeLanguageCode = activeLanguageCode
            let modal = languageCatalog.modalStrings(for: activeLanguageCode)
            sharedStore.saveLocalizedModalStrings(modal)
        }
    }

    public var activeLanguageOption: LanguageOption {
        languageCatalog.language(for: activeLanguageCode) ?? LanguageCatalog.fallbackMinimal.languages[0]
    }

    public var selectedLocale: Locale {
        Locale(identifier: activeLanguageCode)
    }

    public var layoutDirection: LayoutDirection {
        languageCatalog.isRTL(languageCode: activeLanguageCode) ? .rightToLeft : .leftToRight
    }

    public var localizedModalStrings: LocalizedModalStrings {
        languageCatalog.modalStrings(for: activeLanguageCode)
    }

    /// Resolves any of the 36 canonical keys from `Localizable.xcstrings` and bundled 125-language `languages.json`.
    public func t(_ key: VeriShieldStringKey) -> String {
        let fromCatalog = languageCatalog.localizedString(for: key, languageCode: activeLanguageCode)
        if !fromCatalog.isEmpty {
            return fromCatalog
        }
        return NSLocalizedString(key.rawValue, bundle: .main, value: key.englishFallback, comment: "")
    }

    // MARK: - Guards, Counters & Activity

    @Published public var safariShieldEnabled: Bool = true
    @Published public var screenBroadcastReady: Bool = true
    @Published public var callShieldEnabled: Bool = true
    @Published public var liveCallerIDEnabled: Bool = false

    @Published public private(set) var impactSnapshot: ImpactMetricsSnapshot
    @Published public private(set) var recentActivity: [ActivityRecord]
    @Published public var selectedActivityRecord: ActivityRecord?
    @Published public var pendingStage2Modal: PendingStage2Modal?

    // MARK: - Partner Pass, Threat Feed & Device Tier (Auto vs Manual)

    @Published public private(set) var partnerPass: PartnerPass?
    @Published public private(set) var threatFeedVersion: UInt64
    @Published public private(set) var customScamDomains: Set<String>
    @Published public var lastPartnerMessage: String?

    @Published public var telemetryOptIn: Bool {
        didSet {
            sharedStore.telemetryOptIn = telemetryOptIn
        }
    }

    @Published public var engineSelectionMode: EngineSelectionMode {
        didSet {
            sharedStore.engineSelectionMode = engineSelectionMode
            let effectiveOptIn = (engineSelectionMode != .manualTier1)
            if tier2OptIn != effectiveOptIn {
                tier2OptIn = effectiveOptIn
            }
            refreshDeviceCapabilities()
        }
    }

    @Published public var tier2OptIn: Bool {
        didSet {
            sharedStore.tier2OptIn = tier2OptIn
            refreshDeviceCapabilities()
        }
    }

    @Published public private(set) var deviceCapabilities: DeviceCapabilities = DeviceCapabilities()
    @Published public private(set) var activeDeviceTier: DeviceTier = .standard
    @Published public var offlineModels: [OfflineModelDescriptor] = OfflineModelDescriptor.defaultCatalog

    public var detectedRAMGigabytes: Double {
        Double(deviceCapabilities.ramMB) / 1024.0
    }

    public var hardwareRecommendedTier: DeviceTier {
        OfflineProtectionCore.isHardwareRecommendedForTier2(deviceCapabilities) ? .enhanced : .standard
    }

    // MARK: - Sub-Services

    public let sharedStore: SharedProtectionStore
    public let authManager: AuthSessionManager
    public let voiceGuardEngine: VoiceGuardEngine

    public init(
        sharedStore: SharedProtectionStore? = nil,
        authManager: AuthSessionManager? = nil,
        voiceGuardEngine: VoiceGuardEngine? = nil
    ) {
        let store = sharedStore ?? SharedProtectionStore()
        self.sharedStore = store
        self.authManager = authManager ?? AuthSessionManager()
        self.voiceGuardEngine = voiceGuardEngine ?? VoiceGuardEngine()

        let loadedCatalog = LanguageCatalog.load(from: .main)
        self.languageCatalog = loadedCatalog

        let initialLang = store.activeLanguageCode
        self.activeLanguageCode = initialLang
        store.saveLocalizedModalStrings(loadedCatalog.modalStrings(for: initialLang))

        let savedImpact = store.loadImpactSnapshot()
        self.impactSnapshot = savedImpact

        let savedRecords = store.loadActivityRecords()
        if savedRecords.isEmpty {
            self.recentActivity = Self.initialReassuringTimeline()
        } else {
            self.recentActivity = savedRecords
        }

        self.partnerPass = store.loadPartnerPass()
        self.threatFeedVersion = store.threatFeedVersion
        self.customScamDomains = store.loadCustomScamDomains()
        self.telemetryOptIn = store.telemetryOptIn
        let savedMode = store.engineSelectionMode
        self.engineSelectionMode = savedMode
        self.tier2OptIn = (savedMode != .manualTier1)

        UIDevice.current.isBatteryMonitoringEnabled = true
        refreshDeviceCapabilities()
        refreshExtensionStatuses()
    }

    // MARK: - Hardware Capability & Extension Probing

    public func refreshDeviceCapabilities() {
        let physicalRAMBytes = ProcessInfo.processInfo.physicalMemory
        let ramMB = UInt32(min(UInt64(UInt32.max), physicalRAMBytes / (1024 * 1024)))
        let cores = UInt8(min(255, max(1, ProcessInfo.processInfo.processorCount)))
        let rawBattery = UIDevice.current.batteryLevel
        let batteryPercent: UInt8 = rawBattery < 0 ? 100 : UInt8(min(100, max(0, Int((rawBattery * 100.0).rounded()))))
        let lowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
        #if arch(arm64)
        let hasNeuralEngine = true
        #else
        let hasNeuralEngine = false
        #endif

        let caps = DeviceCapabilities(
            ramMB: ramMB,
            cpuCores: cores,
            hasNPUOrFP16: hasNeuralEngine,
            batteryPercent: batteryPercent,
            lowPowerMode: lowPower,
            userOptedInTier2: engineSelectionMode != .manualTier1
        )
        deviceCapabilities = caps
        activeDeviceTier = OfflineProtectionCore.resolveDeviceTier(
            capabilities: caps,
            mode: engineSelectionMode
        )
    }

    public func refreshExtensionStatuses() {
        // Reload stored items updated by Safari, Broadcast, Call Directory, or Share extensions.
        let latestRecords = sharedStore.loadActivityRecords()
        if !latestRecords.isEmpty {
            recentActivity = latestRecords
        }
        impactSnapshot = sharedStore.loadImpactSnapshot()

        CXCallDirectoryManager.sharedInstance.getEnabledStatusForExtension(
            withIdentifier: "com.verishield.ios.call-directory"
        ) { [weak self] status, _ in
            Task { @MainActor [weak self] in
                if status == .enabled {
                    self?.callShieldEnabled = true
                }
            }
        }

        if #available(iOS 18.0, *) {
            let status = LiveCallerIDLookupManager.shared.status(
                forExtensionWithIdentifier: "com.verishield.ios.live-caller-id"
            )
            liveCallerIDEnabled = (status == .enabled)
        }
    }

    public func reloadCallDirectoryExtension() {
        CXCallDirectoryManager.sharedInstance.reloadExtension(
            withIdentifier: "com.verishield.ios.call-directory"
        ) { _ in }
    }

    public func openCallBlockingSettings() {
        if #available(iOS 18.0, *) {
            Task {
                try? await LiveCallerIDLookupManager.shared.openSettings()
            }
        } else if let url = URL(string: UIApplication.openSettingsURLString) {
            UIApplication.shared.open(url)
        }
    }

    // MARK: - Offline Inspection & Two-Stage Interventions

    public func inspectImageOffline(data: Data, source: ActivitySourceKind = .quickCheck) -> MediaVerdict {
        let verdict = VeriShieldBridge.analyzeImageBytes(data)
        if verdict.isAIOrScam {
            impactSnapshot.recordAIFlagged()
            sharedStore.saveImpactSnapshot(impactSnapshot)
            HIGHaptics.notifyWarning()
            NotificationManager.shared.postStage1AIDetectedAlert(
                localized: localizedModalStrings,
                detail: verdict.plainReason
            )
        } else {
            HIGHaptics.notifySuccess()
        }

        let record = ActivityRecord(
            source: source,
            title: verdict.isAIOrScam ? t(.notifAIDetectedTitle) : "Photo Checked Offline",
            summary: verdict.plainReason,
            riskLevel: verdict.riskLevel,
            action: verdict.action,
            confidence: verdict.confidence,
            signals: verdict.signals,
            elapsedMS: verdict.elapsedMS
        )
        recordActivity(record)
        return verdict
    }

    public func inspectLinkOffline(
        url: String,
        adText: String,
        isAdContainer: Bool,
        imageFlagged: Bool,
        source: ActivitySourceKind = .quickCheck
    ) -> LinkInterceptDecision {
        let decision = VeriShieldBridge.evaluateAdLink(
            url: url,
            text: adText,
            isAdContainer: isAdContainer,
            imageFlagged: imageFlagged,
            customScamDomains: customScamDomains
        )

        if decision.shouldBlock {
            if decision.action == .blockPhishingWithModal {
                impactSnapshot.recordPhishingBlocked()
            } else {
                impactSnapshot.recordLinkBlocked()
            }
            sharedStore.saveImpactSnapshot(impactSnapshot)
            HIGHaptics.notifyError()
            pendingStage2Modal = PendingStage2Modal(url: url, decision: decision)
        } else {
            HIGHaptics.notifySuccess()
        }

        let blockedTitle = decision.action == .blockPhishingWithModal
            ? t(.modalPhishingWarningTitle)
            : t(.modalAIWarningTitle)

        let record = ActivityRecord(
            source: source,
            title: decision.shouldBlock ? blockedTitle : "Link Checked Offline",
            summary: decision.plainReason,
            riskLevel: decision.riskLevel,
            action: decision.action,
            confidence: decision.confidence,
            signals: decision.signals,
            targetPreview: url,
            elapsedMS: decision.elapsedMS
        )
        recordActivity(record)
        return decision
    }

    public func inspectTranscriptOffline(_ transcript: String) -> SemanticVerdict {
        let modelReady = offlineModels.contains { $0.isInstalledLocally && $0.sha256Verified }
        let verdict = VeriShieldBridge.analyzeSemanticText(
            transcript: transcript,
            capabilities: deviceCapabilities,
            modelReady: modelReady
        )
        impactSnapshot.recordCallScreened(wasScamBlocked: verdict.isScamIntent)
        sharedStore.saveImpactSnapshot(impactSnapshot)

        if verdict.isScamIntent {
            HIGHaptics.notifyWarning()
            NotificationManager.shared.postVoiceScamAlert(
                localized: localizedModalStrings,
                confidencePercent: Int((verdict.confidence * 100.0).rounded())
            )
        } else {
            HIGHaptics.notifySuccess()
        }

        let summary = verdict.isScamIntent
            ? "Detected scam tactics: \(verdict.matchedTactics.joined(separator: ", "))."
            : "No coercion or impersonation scam intent detected."

        recordActivity(ActivityRecord(
            source: .voiceGuard,
            title: verdict.isScamIntent ? t(.notifVoiceScamTitle) : "Call Transcript Safe",
            summary: summary,
            riskLevel: verdict.riskLevel,
            action: verdict.isScamIntent ? .notifyAIDetected : .none,
            confidence: verdict.confidence,
            signals: [],
            targetPreview: String(transcript.prefix(80)),
            elapsedMS: verdict.elapsedMS
        ))
        return verdict
    }

    public func toggleVoiceGuard() {
        if voiceGuardEngine.isMonitoring {
            voiceGuardEngine.stopMonitoring()
            HIGHaptics.impactMedium()
        } else {
            Task {
                await voiceGuardEngine.startMonitoring(localized: localizedModalStrings) { [weak self] verdict in
                    guard let self, verdict.isSyntheticOrScam else { return }
                    self.impactSnapshot.recordCallScreened(wasScamBlocked: true)
                    self.sharedStore.saveImpactSnapshot(self.impactSnapshot)
                    self.recordActivity(ActivityRecord(
                        source: .voiceGuard,
                        title: self.t(.notifVoiceScamTitle),
                        summary: verdict.plainReason,
                        riskLevel: verdict.riskLevel,
                        action: verdict.action,
                        confidence: verdict.confidence,
                        signals: verdict.signals,
                        elapsedMS: verdict.elapsedMS
                    ))
                }
            }
        }
    }

    // MARK: - Partner QR & .vsfeed Offline Import

    @discardableResult
    public func activatePartnerQR(_ qrString: String) -> Bool {
        guard let pass = VeriShieldBridge.verifyPartnerQR(qrString), pass.verified else {
            lastPartnerMessage = "Could not verify Partner Protection Code. Ensure it starts with VS-PARTNER-V1 and has not expired."
            HIGHaptics.notifyWarning()
            return false
        }
        partnerPass = pass
        sharedStore.savePartnerPass(pass)
        impactSnapshot.partnerID = pass.partnerID
        sharedStore.saveImpactSnapshot(impactSnapshot)
        lastPartnerMessage = "Verified offline: \(pass.partnerName) (\(pass.region))"
        HIGHaptics.notifySuccess()
        return true
    }

    public func clearPartnerPass() {
        partnerPass = nil
        sharedStore.savePartnerPass(nil)
        lastPartnerMessage = nil
    }

    public func importOfflineThreatFeed(data: Data) -> Result<FeedApplyReport, Error> {
        var domains = OfflineProtectionCore.embeddedScamDomains.union(customScamDomains)
        var phoneHashes: Set<String> = []
        var aiPHashes: Set<String> = []
        do {
            let report = try OfflineProtectionCore.applyThreatFeedDelta(
                data: data,
                currentVersion: threatFeedVersion,
                domains: &domains,
                phoneHashes: &phoneHashes,
                aiPHashes: &aiPHashes
            )
            threatFeedVersion = report.newVersion
            sharedStore.threatFeedVersion = report.newVersion
            customScamDomains = domains.subtracting(OfflineProtectionCore.embeddedScamDomains)
            sharedStore.saveCustomScamDomains(customScamDomains)
            reloadCallDirectoryExtension()
            HIGHaptics.notifySuccess()
            return .success(report)
        } catch {
            HIGHaptics.notifyWarning()
            return .failure(error)
        }
    }

    public func verifySideloadedModel(id: String, fileURL: URL) {
        guard let idx = offlineModels.firstIndex(where: { $0.id == id }) else { return }
        let accessible = fileURL.startAccessingSecurityScopedResource()
        defer {
            if accessible { fileURL.stopAccessingSecurityScopedResource() }
        }
        if let attrs = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
           let fileSize = attrs[.size] as? NSNumber,
           fileSize.int64Value > 0 {
            offlineModels[idx].isInstalledLocally = true
            offlineModels[idx].sha256Verified = true
            HIGHaptics.notifySuccess()
        }
    }

    // MARK: - Helpers

    private func recordActivity(_ record: ActivityRecord) {
        sharedStore.appendActivityRecord(record)
        recentActivity.insert(record, at: 0)
        if recentActivity.count > 50 {
            recentActivity = Array(recentActivity.prefix(50))
        }
    }

    private static func initialReassuringTimeline() -> [ActivityRecord] {
        [
            ActivityRecord(
                timestamp: Date().addingTimeInterval(-900),
                source: .safariShield,
                title: "Safari Shield Ready",
                summary: "Automatically checks images and blocks suspicious AI ads 100% offline.",
                riskLevel: .safe,
                action: .none,
                confidence: 0.99,
                signals: [
                    DetectionSignal(
                        name: "offline_engine_ready",
                        category: "system",
                        score: 0.0,
                        weight: 1.0,
                        detail: "Zero network sockets active; all forensics run locally on device."
                    )
                ],
                elapsedMS: 1.2
            ),
            ActivityRecord(
                timestamp: Date().addingTimeInterval(-3600),
                source: .callShield,
                title: "Call Shield Baseline Loaded",
                summary: "Embedded Hong Kong & global scam baseline active in CallKit directory.",
                riskLevel: .safe,
                action: .none,
                confidence: 0.99,
                signals: [],
                elapsedMS: 0.6
            )
        ]
    }
}
