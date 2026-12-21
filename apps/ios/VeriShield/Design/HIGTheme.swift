import SwiftUI
import UIKit
import VeriShieldKit

// MARK: - Strict Apple HIG Semantic Theme & Accessibility Metrics

/// Apple Human Interface Guidelines layout metrics tailored for seniors and Dynamic Type
/// up to `.accessibility5`. Tactile haptics only — zero spoken speech synthesis.
public enum HIGMetrics {
    /// Minimum interactive tap target height (exceeds Apple's 44 pt floor for senior usability).
    public static let minTapTarget: CGFloat = 56
    /// Oversized primary safe action height (e.g., "Take Me Back" and "Call Trusted Family").
    public static let primaryActionHeight: CGFloat = 60
    /// Card corner radius aligned with Apple Health / Home grouped surfaces.
    public static let cardCornerRadius: CGFloat = 20
    /// Compact pill / badge corner radius.
    public static let pillCornerRadius: CGFloat = 14
    /// Standard generous card internal padding.
    public static let cardPadding: CGFloat = 18
    /// Standard section spacing.
    public static let sectionSpacing: CGFloat = 18
}

/// System semantic color palette supporting Light Mode, Dark Mode, and Increased Contrast.
public enum HIGPalette {
    public static let groupedBackground = Color(uiColor: .systemGroupedBackground)
    public static let cardSurface = Color(uiColor: .secondarySystemGroupedBackground)
    public static let elevatedSurface = Color(uiColor: .tertiarySystemGroupedBackground)
    public static let separator = Color(uiColor: .separator)

    public static let safe = Color.green
    public static let caution = Color.orange
    public static let danger = Color.red
    public static let info = Color.blue

    public static func color(for risk: RiskLevel) -> Color {
        switch risk {
        case .safe:
            return .green
        case .caution:
            return .orange
        case .likelyAI, .verifiedAI:
            return .orange
        case .highRiskScam:
            return .red
        }
    }

    public static func symbolName(for risk: RiskLevel) -> String {
        switch risk {
        case .safe:
            return "checkmark.shield.fill"
        case .caution:
            return "exclamationmark.shield.fill"
        case .likelyAI:
            return "sparkles.rectangle.stack.fill"
        case .verifiedAI:
            return "exclamationmark.triangle.fill"
        case .highRiskScam:
            return "hand.raised.shield.fill"
        }
    }

    public static func plainLabel(for risk: RiskLevel) -> String {
        switch risk {
        case .safe:
            return "Verified Safe"
        case .caution:
            return "Use Caution"
        case .likelyAI:
            return "Likely AI-Generated"
        case .verifiedAI:
            return "Verified AI Content"
        case .highRiskScam:
            return "High-Risk Scam"
        }
    }
}

// MARK: - Tactile Haptics Only (ZERO Spoken Speech Synthesis)

@MainActor
public enum HIGHaptics {
    public static func notifySuccess() {
        let generator = UINotificationFeedbackGenerator()
        generator.prepare()
        generator.notificationOccurred(.success)
    }

    public static func notifyWarning() {
        let generator = UINotificationFeedbackGenerator()
        generator.prepare()
        generator.notificationOccurred(.warning)
    }

    public static func notifyError() {
        let generator = UINotificationFeedbackGenerator()
        generator.prepare()
        generator.notificationOccurred(.error)
    }

    public static func impactMedium() {
        let generator = UIImpactFeedbackGenerator(style: .medium)
        generator.prepare()
        generator.impactOccurred()
    }
}

// MARK: - Reusable Apple HIG Components

/// Grouped rounded surface matching Apple Health & Apple Home cards.
public struct HIGCard<Content: View>: View {
    private let content: Content

    public init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    public var body: some View {
        content
            .padding(HIGMetrics.cardPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: HIGMetrics.cardCornerRadius, style: .continuous)
                    .fill(HIGPalette.cardSurface)
            )
    }
}

/// High-contrast >= 56 pt primary action button with generous touch area and VoiceOver traits.
public struct HIGPrimaryButtonStyle: ButtonStyle {
    public let tint: Color

    public init(tint: Color = .green) {
        self.tint = tint
    }

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.headline.weight(.semibold))
            .foregroundStyle(.white)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, minHeight: HIGMetrics.primaryActionHeight)
            .background(
                RoundedRectangle(cornerRadius: HIGMetrics.pillCornerRadius, style: .continuous)
                    .fill(tint.opacity(configuration.isPressed ? 0.82 : 1.0))
            )
            .scaleEffect(configuration.isPressed ? 0.985 : 1.0)
            .animation(.easeOut(duration: 0.14), value: configuration.isPressed)
    }
}

/// Secondary semantic bordered button with >= 56 pt height for explicit secondary choices.
public struct HIGSecondaryButtonStyle: ButtonStyle {
    public let tint: Color

    public init(tint: Color = .blue) {
        self.tint = tint
    }

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.headline.weight(.medium))
            .foregroundStyle(tint)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 18)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, minHeight: HIGMetrics.minTapTarget)
            .background(
                RoundedRectangle(cornerRadius: HIGMetrics.pillCornerRadius, style: .continuous)
                    .fill(tint.opacity(configuration.isPressed ? 0.18 : 0.10))
            )
            .overlay(
                RoundedRectangle(cornerRadius: HIGMetrics.pillCornerRadius, style: .continuous)
                    .strokeBorder(tint.opacity(0.32), lineWidth: 1.5)
            )
    }
}

/// Adaptive horizontal/vertical container using `ViewThatFits` for Dynamic Type `.accessibility5`.
public struct HIGAdaptiveStack<Content: View>: View {
    public let horizontalSpacing: CGFloat
    public let verticalSpacing: CGFloat
    private let content: Content

    public init(
        horizontalSpacing: CGFloat = 12,
        verticalSpacing: CGFloat = 12,
        @ViewBuilder content: () -> Content
    ) {
        self.horizontalSpacing = horizontalSpacing
        self.verticalSpacing = verticalSpacing
        self.content = content()
    }

    public var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: horizontalSpacing) {
                content
            }
            VStack(alignment: .leading, spacing: verticalSpacing) {
                content
            }
        }
    }
}

/// Semantic pill badge for offline status, risk level, or partner certification.
public struct HIGPillBadge: View {
    public let text: String
    public let systemImage: String
    public let tint: Color

    public init(text: String, systemImage: String, tint: Color) {
        self.text = text
        self.systemImage = systemImage
        self.tint = tint
    }

    public var body: some View {
        Label {
            Text(text)
                .font(.footnote.weight(.semibold))
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: systemImage)
                .symbolRenderingMode(.hierarchical)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(
            Capsule(style: .continuous)
                .fill(tint.opacity(0.14))
        )
        .accessibilityElement(children: .combine)
    }
}
