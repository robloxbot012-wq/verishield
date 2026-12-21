import AVFoundation
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import VeriShieldKit

/// Instant 1-tap offline Share Extension inspecting photos, URLs, text, or voice notes
/// shared from WhatsApp, Facebook, Photos, or Xiaohongshu with zero network sockets and zero TTS.
public final class ShareViewController: UIViewController {

    private let sharedStore = SharedProtectionStore()
    private let viewModel = ShareInspectionViewModel()

    public override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground

        let rootView = ShareInspectionView(
            viewModel: viewModel,
            localized: sharedStore.loadLocalizedModalStrings(),
            onDismiss: { [weak self] in
                self?.extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
            }
        )
        let hosting = UIHostingController(rootView: rootView)
        addChild(hosting)
        hosting.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(hosting.view)
        NSLayoutConstraint.activate([
            hosting.view.topAnchor.constraint(equalTo: view.topAnchor),
            hosting.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            hosting.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            hosting.view.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])
        hosting.didMove(toParent: self)

        inspectSharedAttachments()
    }

    private func inspectSharedAttachments() {
        guard let items = extensionContext?.inputItems as? [NSExtensionItem] else {
            viewModel.finishWithMessage("No content shared.", risk: .safe, isBlockedLink: false, confidence: 0, elapsedMS: 0)
            return
        }

        let providers = items.compactMap(\.attachments).flatMap { $0 }
        guard let provider = providers.first else {
            viewModel.finishWithMessage("No inspectable attachment found.", risk: .safe, isBlockedLink: false, confidence: 0, elapsedMS: 0)
            return
        }

        if provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
            inspectSharedImage(provider: provider)
        } else if provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
            inspectSharedURL(provider: provider)
        } else if provider.hasItemConformingToTypeIdentifier(UTType.audio.identifier) {
            inspectSharedAudio(provider: provider)
        } else if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
            inspectSharedText(provider: provider)
        } else {
            viewModel.finishWithMessage("Shared item type is safe or unsupported for offline inspection.", risk: .safe, isBlockedLink: false, confidence: 0, elapsedMS: 0)
        }
    }

    private func inspectSharedImage(provider: NSItemProvider) {
        provider.loadDataRepresentation(forTypeIdentifier: UTType.image.identifier) { [weak self] data, _ in
            guard let self else { return }
            let store = SharedProtectionStore()
            let localized = store.loadLocalizedModalStrings()
            let verdict = VeriShieldBridge.analyzeImageBytes(data ?? Data())
            self.recordAndDisplay(
                title: verdict.isAIOrScam ? localized.notifAIDetectedTitle : "Photo Verified Offline",
                summary: verdict.plainReason,
                risk: verdict.riskLevel,
                action: verdict.action,
                confidence: verdict.confidence,
                signals: verdict.signals,
                isBlockedLink: false,
                elapsedMS: verdict.elapsedMS
            )
        }
    }

    private func inspectSharedURL(provider: NSItemProvider) {
        provider.loadItem(forTypeIdentifier: UTType.url.identifier, options: nil) { [weak self] item, _ in
            guard let self else { return }
            let store = SharedProtectionStore()
            let localized = store.loadLocalizedModalStrings()
            let urlString: String
            if let url = item as? URL {
                urlString = url.absoluteString
            } else if let str = item as? String {
                urlString = str
            } else {
                urlString = ""
            }
            let decision = VeriShieldBridge.evaluateAdLink(
                url: urlString,
                text: urlString,
                isAdContainer: false,
                imageFlagged: false,
                customScamDomains: store.loadCustomScamDomains()
            )
            self.recordAndDisplay(
                title: decision.shouldBlock ? localized.modalTitle : "Link Verified Offline",
                summary: decision.plainReason,
                risk: decision.riskLevel,
                action: decision.action,
                confidence: decision.confidence,
                signals: decision.signals,
                isBlockedLink: decision.shouldBlock,
                elapsedMS: decision.elapsedMS,
                targetPreview: urlString
            )
        }
    }

    private func inspectSharedAudio(provider: NSItemProvider) {
        provider.loadItem(forTypeIdentifier: UTType.audio.identifier, options: nil) { [weak self] item, _ in
            guard let self else { return }
            let store = SharedProtectionStore()
            let localized = store.loadLocalizedModalStrings()
            guard let fileURL = item as? URL,
                  let audioFile = try? AVAudioFile(forReading: fileURL) else {
                Task { @MainActor in
                    self.viewModel.finishWithMessage("Could not decode shared audio clip offline.", risk: .caution, isBlockedLink: false, confidence: 0, elapsedMS: 0)
                }
                return
            }
            let format = audioFile.processingFormat
            let frameCount = AVAudioFrameCount(max(1, min(audioFile.length, Int64(format.sampleRate * 5))))
            guard let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: frameCount),
                  (try? audioFile.read(into: buffer, frameCount: frameCount)) != nil,
                  let channel = buffer.floatChannelData?[0] else {
                Task { @MainActor in
                    self.viewModel.finishWithMessage("Unable to sample shared voice note.", risk: .caution, isBlockedLink: false, confidence: 0, elapsedMS: 0)
                }
                return
            }
            let samples = Array(UnsafeBufferPointer(start: channel, count: Int(buffer.frameLength)))
            let verdict = VeriShieldBridge.analyzeVoicePcm(samples: samples, sampleRate: UInt32(format.sampleRate))
            self.recordAndDisplay(
                title: verdict.isSyntheticOrScam ? localized.notifVoiceScamTitle : "Voice Note Verified Natural",
                summary: verdict.plainReason,
                risk: verdict.riskLevel,
                action: verdict.action,
                confidence: verdict.confidence,
                signals: verdict.signals,
                isBlockedLink: false,
                elapsedMS: verdict.elapsedMS
            )
        }
    }

    private func inspectSharedText(provider: NSItemProvider) {
        provider.loadItem(forTypeIdentifier: UTType.plainText.identifier, options: nil) { [weak self] item, _ in
            guard let self else { return }
            let store = SharedProtectionStore()
            let localized = store.loadLocalizedModalStrings()
            let text = (item as? String) ?? ""
            let verdict = VeriShieldBridge.analyzeSemanticText(transcript: text, capabilities: DeviceCapabilities())
            let summary = verdict.isScamIntent
                ? "Detected scam persuasion patterns: \(verdict.matchedTactics.joined(separator: ", "))."
                : "No scam coercion or AI impersonation patterns detected."
            self.recordAndDisplay(
                title: verdict.isScamIntent ? localized.modalTitle : "Message Verified Offline",
                summary: summary,
                risk: verdict.riskLevel,
                action: verdict.isScamIntent ? .notifyAIDetected : .none,
                confidence: verdict.confidence,
                signals: [],
                isBlockedLink: verdict.isScamIntent,
                elapsedMS: verdict.elapsedMS,
                targetPreview: String(text.prefix(120))
            )
        }
    }

    private nonisolated func recordAndDisplay(
        title: String,
        summary: String,
        risk: RiskLevel,
        action: InterventionAction,
        confidence: Double,
        signals: [DetectionSignal],
        isBlockedLink: Bool,
        elapsedMS: Double,
        targetPreview: String? = nil
    ) {
        let store = SharedProtectionStore()
        var impact = store.loadImpactSnapshot()
        if isBlockedLink {
            impact.recordLinkBlocked()
        } else if risk.isFlagged {
            impact.recordAIFlagged()
        }
        store.saveImpactSnapshot(impact)

        store.appendActivityRecord(ActivityRecord(
            source: .shareSheet,
            title: title,
            summary: summary,
            riskLevel: risk,
            action: action,
            confidence: confidence,
            signals: signals,
            targetPreview: targetPreview,
            elapsedMS: elapsedMS
        ))

        Task { @MainActor in
            let generator = UINotificationFeedbackGenerator()
            generator.notificationOccurred(risk.isFlagged ? .warning : .success)
            self.viewModel.finishWithMessage(
                summary,
                title: title,
                risk: risk,
                isBlockedLink: isBlockedLink,
                confidence: confidence,
                elapsedMS: elapsedMS
            )
        }
    }
}

@MainActor
private final class ShareInspectionViewModel: ObservableObject {
    @Published var isAnalyzing: Bool = true
    @Published var title: String = "Inspecting Offline…"
    @Published var message: String = "Checking content on your iPhone with zero network uploads."
    @Published var risk: RiskLevel = .safe
    @Published var isBlockedLink: Bool = false
    @Published var confidence: Double = 0
    @Published var elapsedMS: Double = 0

    func finishWithMessage(
        _ message: String,
        title: String = "VeriShield Offline Check",
        risk: RiskLevel,
        isBlockedLink: Bool,
        confidence: Double,
        elapsedMS: Double
    ) {
        self.isAnalyzing = false
        self.title = title
        self.message = message
        self.risk = risk
        self.isBlockedLink = isBlockedLink
        self.confidence = confidence
        self.elapsedMS = elapsedMS
    }
}

private struct ShareInspectionView: View {
    @ObservedObject var viewModel: ShareInspectionViewModel
    let localized: LocalizedModalStrings
    let onDismiss: () -> Void

    var body: some View {
        VStack(spacing: 20) {
            Spacer(minLength: 12)

            if viewModel.isAnalyzing {
                ProgressView()
                    .scaleEffect(1.4)
                Text(viewModel.title)
                    .font(.title3.weight(.bold))
                Text(viewModel.message)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            } else {
                Image(systemName: viewModel.risk.isFlagged ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                    .font(.system(size: 56, weight: .bold))
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(viewModel.risk == .highRiskScam ? .red : (viewModel.risk.isFlagged ? .orange : .green))

                Text(viewModel.isBlockedLink ? localized.modalTitle : viewModel.title)
                    .font(.title2.weight(.bold))
                    .multilineTextAlignment(.center)

                if viewModel.isBlockedLink {
                    Text(localized.modalBody)
                        .font(.headline.weight(.semibold))
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                }

                Text(viewModel.message)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                Text(String(format: "100%% Offline • Confidence %d%% • %.1f ms", Int((viewModel.confidence * 100).rounded()), viewModel.elapsedMS))
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Button(action: onDismiss) {
                    Text(viewModel.isBlockedLink ? localized.takeMeBack : "Done")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity, minHeight: 56)
                        .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(Color.green))
                }
                .padding(.top, 8)
            }

            Spacer(minLength: 12)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(uiColor: .systemGroupedBackground).ignoresSafeArea())
        .environment(\.layoutDirection, localized.rtl ? .rightToLeft : .leftToRight)
    }
}
