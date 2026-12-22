import SwiftUI
import VeriShieldKit

/// Stage-2 full-screen high-contrast Apple HIG blocking modal displayed when a user taps
/// a flagged AI ad or suspicious link. Tactile haptic alert ONLY (zero TTS).
public struct Stage2WarningModalView: View {
    @EnvironmentObject private var appState: AppState
    public let pending: PendingStage2Modal
    public let onTakeMeBack: () -> Void
    public let onAcknowledgeContinue: () -> Void

    public init(
        pending: PendingStage2Modal,
        onTakeMeBack: @escaping () -> Void,
        onAcknowledgeContinue: @escaping () -> Void
    ) {
        self.pending = pending
        self.onTakeMeBack = onTakeMeBack
        self.onAcknowledgeContinue = onAcknowledgeContinue
    }

    private var isPhishingWarning: Bool {
        pending.decision.action == .blockPhishingWithModal
            || pending.decision.modalTitleKey == VeriShieldStringKey.modalPhishingWarningTitle.rawValue
    }

    public var body: some View {
        ZStack {
            Color.black.opacity(0.68)
                .ignoresSafeArea()

            ScrollView {
                VStack(spacing: 20) {
                    Image(systemName: isPhishingWarning ? "exclamationmark.shield.fill" : "exclamationmark.triangle.fill")
                        .font(.system(size: 58, weight: .bold))
                        .symbolRenderingMode(.multicolor)
                        .padding(.top, 8)
                        .accessibilityHidden(true)

                    Text(appState.t(isPhishingWarning ? .modalPhishingWarningTitle : .modalAIWarningTitle))
                        .font(.title.weight(.bold))
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.primary)
                        .accessibilityAddTraits(.isHeader)

                    Text(appState.t(isPhishingWarning ? .modalPhishingWarningBody : .modalAIWarningBody))
                        .font(.title3.weight(.semibold))
                        .multilineTextAlignment(.center)
                        .foregroundStyle(HIGPalette.danger)
                        .fixedSize(horizontal: false, vertical: true)

                    VStack(alignment: .leading, spacing: 8) {
                        Text(pending.decision.plainReason)
                            .font(.body)
                            .foregroundStyle(.primary)
                        if !pending.url.isEmpty {
                            Text(pending.url)
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(3)
                        }
                        Text(String(format: "Offline confidence: %d%% • %.1f ms", Int((pending.decision.confidence * 100).rounded()), pending.decision.elapsedMS))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(HIGPalette.elevatedSurface)
                    )

                    // Oversized Safe Default Primary Action ("Take Me Back")
                    Button(action: onTakeMeBack) {
                        Label(appState.t(.modalTakeMeBack), systemImage: "arrow.uturn.backward.circle.fill")
                    }
                    .buttonStyle(HIGPrimaryButtonStyle(tint: HIGPalette.safe))
                    .accessibilityHint("Safely cancels opening this link and returns you to safety.")

                    // Explicit Secondary Action ("Acknowledge & Continue")
                    Button(action: onAcknowledgeContinue) {
                        Text(appState.t(.modalAcknowledgeContinue))
                    }
                    .buttonStyle(HIGSecondaryButtonStyle(tint: HIGPalette.danger))
                    .accessibilityHint(
                        isPhishingWarning
                            ? "Dismisses this warning after acknowledging the potential phishing scam website risk."
                            : "Dismisses this warning after acknowledging the potential AI scam risk."
                    )
                }
                .padding(24)
                .background(
                    RoundedRectangle(cornerRadius: 26, style: .continuous)
                        .fill(HIGPalette.cardSurface)
                )
                .padding(.horizontal, 18)
                .padding(.vertical, 32)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .accessibilityAddTraits(.isModal)
        .onAppear {
            HIGHaptics.notifyError()
        }
    }
}
