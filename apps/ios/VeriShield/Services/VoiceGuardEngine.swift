import ActivityKit
import AVFAudio
import AVFoundation
import Combine
import Foundation
import VeriShieldKit

/// Live offline acoustic Voice Guard powered by `AVAudioEngine`.
///
/// Captures microphone audio via `inputNode.installTap`, resamples frames to 16 kHz mono PCM,
/// streams 1-second windows offline to `VeriShieldBridge.analyzeVoicePcm`, updates ActivityKit
/// Live Activity & Dynamic Island in real time, and fires visual + tactile haptic alerts ONLY
/// (zero spoken speech synthesis anywhere).
@MainActor
public final class VoiceGuardEngine: ObservableObject {
    @Published public private(set) var isMonitoring: Bool = false
    @Published public private(set) var currentRisk: RiskLevel = .safe
    @Published public private(set) var confidencePercent: Int = 0
    @Published public private(set) var lastReason: String = "Ready to listen for synthetic or AI-cloned speech offline."
    @Published public private(set) var lastElapsedMS: Double = 0.0
    @Published public private(set) var liveActivityActive: Bool = false
    @Published public var statusErrorMessage: String?

    private var audioEngine: AVAudioEngine?
    private var liveActivity: Activity<VoiceGuardActivityAttributes>?
    private var sampleAccumulator: [Float] = []
    private let targetSampleRate: Double = 16_000.0
    private let windowSampleCount: Int = 16_000
    private var lastAlertDate: Date = .distantPast
    private var onVerdictCallback: ((VoiceVerdict) -> Void)?

    public init() {}

    public func startMonitoring(
        localized: LocalizedModalStrings,
        silent: Bool = false,
        onVerdict: @escaping (VoiceVerdict) -> Void
    ) async {
        guard !isMonitoring else { return }
        statusErrorMessage = nil
        onVerdictCallback = onVerdict

        let granted = await AVAudioApplication.requestRecordPermission()
        guard granted else {
            statusErrorMessage = "Microphone access is required for live offline Voice Guard."
            if !silent {
                HIGHaptics.notifyWarning()
            }
            return
        }

        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(
                .playAndRecord,
                mode: .measurement,
                options: [.mixWithOthers, .defaultToSpeaker, .allowBluetooth]
            )
            try session.setActive(true, options: .notifyOthersOnDeactivation)

            let engine = AVAudioEngine()
            let inputNode = engine.inputNode
            let hwFormat = inputNode.outputFormat(forBus: 0)
            guard hwFormat.sampleRate > 0, hwFormat.channelCount > 0 else {
                statusErrorMessage = "No active microphone input hardware detected."
                return
            }

            sampleAccumulator.removeAll(keepingCapacity: true)
            let sourceRate = hwFormat.sampleRate

            inputNode.installTap(onBus: 0, bufferSize: 2048, format: hwFormat) { [weak self] buffer, _ in
                let resampled = Self.resampleTo16kMono(buffer: buffer, sourceRate: sourceRate)
                guard !resampled.isEmpty else { return }
                Task { @MainActor [weak self] in
                    self?.ingestResampledPCM(resampled, localized: localized)
                }
            }

            engine.prepare()
            try engine.start()
            audioEngine = engine
            isMonitoring = true
            currentRisk = .safe
            confidencePercent = 0
            lastReason = "Monitoring audio 100% offline at 16 kHz."
            if !silent {
                HIGHaptics.notifySuccess()
            }
            startLiveActivity(localized: localized)
        } catch {
            statusErrorMessage = "Could not start offline Voice Guard: \(error.localizedDescription)"
            stopMonitoring()
        }
    }

    public func stopMonitoring() {
        if let engine = audioEngine {
            engine.inputNode.removeTap(onBus: 0)
            engine.stop()
        }
        audioEngine = nil
        sampleAccumulator.removeAll(keepingCapacity: false)
        isMonitoring = false
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        endLiveActivity()
    }

    /// Runs a single offline analysis pass on an arbitrary PCM audio buffer (used by Quick Check & Share Sheet).
    public func analyzeOfflineAudioBuffer(samples: [Float], sampleRate: UInt32, localized: LocalizedModalStrings) -> VoiceVerdict {
        let verdict = VeriShieldBridge.analyzeVoicePcm(samples: samples, sampleRate: sampleRate)
        applyVerdict(verdict, localized: localized)
        return verdict
    }

    // MARK: - Private Audio Resampling & Verdict Processing

    private func ingestResampledPCM(_ chunk: [Float], localized: LocalizedModalStrings) {
        guard isMonitoring else { return }
        sampleAccumulator.append(contentsOf: chunk)
        guard sampleAccumulator.count >= windowSampleCount else { return }

        let window = Array(sampleAccumulator.prefix(windowSampleCount))
        sampleAccumulator.removeFirst(min(windowSampleCount / 2, sampleAccumulator.count))

        let verdict = VeriShieldBridge.analyzeVoicePcm(samples: window, sampleRate: UInt32(targetSampleRate))
        applyVerdict(verdict, localized: localized)
    }

    private func applyVerdict(_ verdict: VoiceVerdict, localized: LocalizedModalStrings) {
        currentRisk = verdict.riskLevel
        confidencePercent = Int((verdict.confidence * 100.0).rounded())
        lastReason = verdict.plainReason
        lastElapsedMS = verdict.elapsedMS
        onVerdictCallback?(verdict)

        updateLiveActivity(verdict: verdict, localized: localized)

        if verdict.isSyntheticOrScam {
            let now = Date()
            if now.timeIntervalSince(lastAlertDate) >= 6.0 {
                lastAlertDate = now
                HIGHaptics.notifyWarning()
                NotificationManager.shared.postVoiceScamAlert(
                    localized: localized,
                    confidencePercent: confidencePercent
                )
            }
        }
    }

    /// Linear resampler converting arbitrary microphone sample rates (e.g. 44.1/48 kHz) to 16 kHz mono Float32.
    private nonisolated static func resampleTo16kMono(buffer: AVAudioPCMBuffer, sourceRate: Double) -> [Float] {
        let frameCount = Int(buffer.frameLength)
        guard frameCount > 0, let channelData = buffer.floatChannelData else { return [] }
        let src = channelData[0]
        let ratio = sourceRate / 16_000.0
        guard ratio > 0 else { return [] }
        let outCount = max(1, Int(Double(frameCount) / ratio))
        var output = [Float](repeating: 0, count: outCount)
        for i in 0..<outCount {
            let srcPos = Double(i) * ratio
            let idx0 = min(Int(srcPos), frameCount - 1)
            let idx1 = min(idx0 + 1, frameCount - 1)
            let frac = Float(srcPos - Double(idx0))
            let v0 = src[idx0]
            let v1 = src[idx1]
            let interpolated = v0 + (v1 - v0) * frac
            output[i] = interpolated.isFinite ? interpolated : 0.0
        }
        return output
    }

    // MARK: - ActivityKit Live Activity / Dynamic Island Lifecycle

    private func startLiveActivity(localized: LocalizedModalStrings) {
        guard ActivityAuthorizationInfo().areActivitiesEnabled else {
            liveActivityActive = false
            return
        }
        let attributes = VoiceGuardActivityAttributes(
            sessionLabel: "Voice Guard",
            startedAt: Date(),
            isRTL: localized.rtl
        )
        let state = VoiceGuardActivityAttributes.ContentState(
            statusTitle: "Listening Offline",
            riskLevelRaw: RiskLevel.safe.rawValue,
            confidencePercent: 0,
            detailText: "16 kHz acoustic shield active",
            isWarningActive: false,
            isOfflineVerified: true
        )
        do {
            liveActivity = try Activity.request(
                attributes: attributes,
                content: ActivityContent(state: state, staleDate: nil),
                pushType: nil
            )
            liveActivityActive = (liveActivity != nil)
        } catch {
            liveActivityActive = false
        }
    }

    private func updateLiveActivity(verdict: VoiceVerdict, localized: LocalizedModalStrings) {
        guard let activity = liveActivity else { return }
        let state = VoiceGuardActivityAttributes.ContentState(
            statusTitle: verdict.isSyntheticOrScam ? localized.notifVoiceScamTitle : "Voice Verified Natural",
            riskLevelRaw: verdict.riskLevel.rawValue,
            confidencePercent: Int((verdict.confidence * 100.0).rounded()),
            detailText: verdict.plainReason,
            isWarningActive: verdict.isSyntheticOrScam,
            isOfflineVerified: true,
            updatedAt: Date()
        )
        Task {
            await activity.update(ActivityContent(state: state, staleDate: nil))
        }
    }

    private func endLiveActivity() {
        guard let activity = liveActivity else {
            liveActivityActive = false
            return
        }
        let finalState = VoiceGuardActivityAttributes.ContentState(
            statusTitle: "Voice Guard Stopped",
            riskLevelRaw: RiskLevel.safe.rawValue,
            confidencePercent: 0,
            detailText: "Offline session ended",
            isWarningActive: false,
            isOfflineVerified: true
        )
        liveActivity = nil
        liveActivityActive = false
        Task {
            await activity.end(ActivityContent(state: finalState, staleDate: nil), dismissalPolicy: .immediate)
        }
    }
}
