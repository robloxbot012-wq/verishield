import ActivityKit
import SwiftUI
import WidgetKit

@main
struct VeriShieldLiveActivityBundle: WidgetBundle {
    var body: some Widget {
        VoiceGuardLiveActivity()
    }
}

/// WidgetKit + ActivityKit Live Activity & Dynamic Island status pill for live offline Voice Guard.
struct VoiceGuardLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: VoiceGuardActivityAttributes.self) { context in
            lockScreenView(context: context)
                .activityBackgroundTint(
                    context.state.isWarningActive
                        ? Color.red.opacity(0.22)
                        : Color.green.opacity(0.14)
                )
                .activitySystemActionForegroundColor(.primary)
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 6) {
                        Image(systemName: shieldSymbol(for: context.state))
                            .font(.title3)
                            .symbolRenderingMode(.hierarchical)
                            .foregroundStyle(statusColor(for: context.state))
                        Text("VeriShield")
                            .font(.subheadline.weight(.bold))
                            .lineLimit(1)
                    }
                }

                DynamicIslandExpandedRegion(.trailing) {
                    Text(context.state.isWarningActive ? "\(context.state.confidencePercent)%" : "Offline")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(statusColor(for: context.state))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Capsule().fill(statusColor(for: context.state).opacity(0.18)))
                }

                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(context.state.statusTitle)
                            .font(.headline.weight(.bold))
                            .foregroundStyle(context.state.isWarningActive ? .red : .primary)
                            .lineLimit(1)
                        Text(context.state.detailText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            } compactLeading: {
                Image(systemName: shieldSymbol(for: context.state))
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(statusColor(for: context.state))
            } compactTrailing: {
                Text(context.state.isWarningActive ? "AI!" : "Safe")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(statusColor(for: context.state))
            } minimal: {
                Image(systemName: shieldSymbol(for: context.state))
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(statusColor(for: context.state))
            }
            .keylineTint(statusColor(for: context.state))
        }
    }

    @ViewBuilder
    private func lockScreenView(context: ActivityViewContext<VoiceGuardActivityAttributes>) -> some View {
        HStack(spacing: 14) {
            Image(systemName: shieldSymbol(for: context.state))
                .font(.system(size: 30, weight: .semibold))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(statusColor(for: context.state))

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(context.state.statusTitle)
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Spacer()
                    Text(context.attributes.startedAt, style: .timer)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Text(context.state.detailText)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)

                HStack(spacing: 8) {
                    Label("100% Offline", systemImage: "airplane")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.green)
                    if context.state.isWarningActive {
                        Text("Risk \(context.state.confidencePercent)%")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.red)
                    }
                }
            }
        }
        .padding(16)
        .environment(\.layoutDirection, context.attributes.isRTL ? .rightToLeft : .leftToRight)
    }

    private func statusColor(for state: VoiceGuardActivityAttributes.ContentState) -> Color {
        if state.isWarningActive {
            return state.riskLevelRaw == "high_risk_scam" ? .red : .orange
        }
        return .green
    }

    private func shieldSymbol(for state: VoiceGuardActivityAttributes.ContentState) -> String {
        state.isWarningActive ? "exclamationmark.shield.fill" : "checkmark.shield.fill"
    }
}
