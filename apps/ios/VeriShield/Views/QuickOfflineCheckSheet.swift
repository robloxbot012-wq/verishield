import AVFoundation
import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
import VeriShieldKit

/// 100% offline Quick Check sheet for inspecting Photos, suspicious links/ads, and voice recordings or call transcripts.
public struct QuickOfflineCheckSheet: View {
    @EnvironmentObject private var appState: AppState
    @EnvironmentObject private var voiceGuard: VoiceGuardEngine
    @Environment(\.dismiss) private var dismiss

    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var lastMediaVerdict: MediaVerdict?
    @State private var urlInput: String = "https://ai-quant-profit-vip.top/claim"
    @State private var adTextInput: String = "Guaranteed profit AI trading bot — double your money today!"
    @State private var treatAsFlaggedAIAd: Bool = true
    @State private var transcriptInput: String = ""
    @State private var lastSemanticVerdict: SemanticVerdict?
    @State private var lastVoiceVerdict: VoiceVerdict?
    @State private var showAudioImporter: Bool = false
    @State private var audioError: String?

    public init() {}

    public var body: some View {
        ScrollView {
            VStack(spacing: HIGMetrics.sectionSpacing) {
                photoCheckCard
                linkAdCheckCard
                voiceAndTranscriptCard
            }
            .padding(16)
        }
        .background(HIGPalette.groupedBackground.ignoresSafeArea())
        .navigationTitle(appState.t(.actionQuickCheck))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { dismiss() }
            }
        }
        .onChange(of: selectedPhotoItem) { _, newItem in
            guard let newItem else { return }
            Task {
                if let data = try? await newItem.loadTransferable(type: Data.self) {
                    lastMediaVerdict = appState.inspectImageOffline(data: data, source: .quickCheck)
                }
            }
        }
        .fileImporter(
            isPresented: $showAudioImporter,
            allowedContentTypes: [.audio],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let url = urls.first {
                    inspectAudioFile(url)
                }
            case .failure(let err):
                audioError = err.localizedDescription
            }
        }
    }

    // MARK: - 1. Offline Photo Forensics

    private var photoCheckCard: some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("Check Photo for AI", systemImage: "photo.badge.checkmark")
                    .font(.headline.weight(.bold))
                Text("Inspects C2PA provenance and pixel forensics strictly offline on your iPhone.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                    Label("Select Photo from Library", systemImage: "photo.on.rectangle")
                        .font(.headline.weight(.semibold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity, minHeight: HIGMetrics.minTapTarget)
                        .background(
                            RoundedRectangle(cornerRadius: HIGMetrics.pillCornerRadius, style: .continuous)
                                .fill(HIGPalette.info)
                        )
                }

                if let verdict = lastMediaVerdict {
                    verdictSummaryBox(
                        risk: verdict.riskLevel,
                        reason: verdict.plainReason,
                        confidence: verdict.confidence,
                        elapsedMS: verdict.elapsedMS
                    )
                }
            }
        }
    }

    // MARK: - 2. Offline Ad / Link Stage-2 Test

    private var linkAdCheckCard: some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("Check Suspicious Ad or Link", systemImage: "link.badge.plus")
                    .font(.headline.weight(.bold))

                TextField("Paste URL (https://...)", text: $urlInput)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 12).fill(HIGPalette.elevatedSurface))

                TextField("Ad text or headline (optional)", text: $adTextInput)
                    .padding(12)
                    .background(RoundedRectangle(cornerRadius: 12).fill(HIGPalette.elevatedSurface))

                Toggle("Creative flagged as AI-generated", isOn: $treatAsFlaggedAIAd)
                    .font(.subheadline)

                Button {
                    let decision = appState.inspectLinkOffline(
                        url: urlInput,
                        adText: adTextInput,
                        isAdContainer: true,
                        imageFlagged: treatAsFlaggedAIAd,
                        source: .quickCheck
                    )
                    if decision.shouldBlock {
                        dismiss()
                    }
                } label: {
                    Label("Inspect Link Offline", systemImage: "shield.lefthalf.filled.badge.checkmark")
                }
                .buttonStyle(HIGPrimaryButtonStyle(tint: .orange))
            }
        }
    }

    // MARK: - 3. Offline Voice Note & Call Transcript Check

    private var voiceAndTranscriptCard: some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("Check Voice Note or Call Script", systemImage: "waveform.badge.magnifyingglass")
                    .font(.headline.weight(.bold))

                Button {
                    showAudioImporter = true
                } label: {
                    Label("Import Audio File Offline (.m4a / .wav)", systemImage: "doc.badge.plus")
                }
                .buttonStyle(HIGSecondaryButtonStyle(tint: .blue))

                if let audioError {
                    Text(audioError)
                        .font(.footnote)
                        .foregroundStyle(HIGPalette.danger)
                }

                if let voiceVerdict = lastVoiceVerdict {
                    verdictSummaryBox(
                        risk: voiceVerdict.riskLevel,
                        reason: voiceVerdict.plainReason,
                        confidence: voiceVerdict.confidence,
                        elapsedMS: voiceVerdict.elapsedMS
                    )
                }

                Divider()

                Text("Or paste what a caller said to check for impersonation or secrecy tactics:")
                    .font(.footnote)
                    .foregroundStyle(.secondary)

                TextEditor(text: $transcriptInput)
                    .frame(minHeight: 84)
                    .padding(8)
                    .background(RoundedRectangle(cornerRadius: 12).fill(HIGPalette.elevatedSurface))

                Button {
                    guard !transcriptInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
                    lastSemanticVerdict = appState.inspectTranscriptOffline(transcriptInput)
                } label: {
                    Label("Analyze Call Script Offline", systemImage: "text.magnifyingglass")
                }
                .buttonStyle(HIGSecondaryButtonStyle(tint: HIGPalette.safe))

                if let semantic = lastSemanticVerdict {
                    verdictSummaryBox(
                        risk: semantic.riskLevel,
                        reason: semantic.isScamIntent
                            ? "Matched scam tactics: \(semantic.matchedTactics.joined(separator: ", "))"
                            : "No scam coercion tactics found.",
                        confidence: semantic.confidence,
                        elapsedMS: semantic.elapsedMS
                    )
                }
            }
        }
    }

    private func verdictSummaryBox(risk: RiskLevel, reason: String, confidence: Double, elapsedMS: Double) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HIGPillBadge(
                text: HIGPalette.plainLabel(for: risk),
                systemImage: HIGPalette.symbolName(for: risk),
                tint: HIGPalette.color(for: risk)
            )
            Text(reason)
                .font(.subheadline)
            Text(String(format: "Confidence %d%% • %.1f ms offline", Int((confidence * 100).rounded()), elapsedMS))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(HIGPalette.elevatedSurface))
    }

    private func inspectAudioFile(_ url: URL) {
        audioError = nil
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        do {
            let file = try AVAudioFile(forReading: url)
            let format = file.processingFormat
            let frameCount = AVAudioFrameCount(min(file.length, Int64(format.sampleRate * 6)))
            guard let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: frameCount) else {
                audioError = "Unable to allocate audio buffer."
                return
            }
            try file.read(into: buffer, frameCount: frameCount)
            guard let channel = buffer.floatChannelData?[0] else {
                audioError = "Unsupported audio channel layout."
                return
            }
            let samples = Array(UnsafeBufferPointer(start: channel, count: Int(buffer.frameLength)))
            lastVoiceVerdict = voiceGuard.analyzeOfflineAudioBuffer(
                samples: samples,
                sampleRate: UInt32(format.sampleRate),
                localized: appState.localizedModalStrings
            )
        } catch {
            audioError = "Could not inspect audio file: \(error.localizedDescription)"
        }
    }
}
