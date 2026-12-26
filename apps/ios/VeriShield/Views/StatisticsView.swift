import SwiftUI
import VeriShieldKit

/// Rich Apple HIG elderly-readable Statistics dashboard (2nd Tab).
/// Displays Today / This Week / Total counters in strictly equal-size boxes,
/// dynamic Protection by Source derived from real detections, and a pure SwiftUI 7-day bar chart.
public struct StatisticsView: View {
    @EnvironmentObject private var appState: AppState

    public enum TimeRange: String, CaseIterable, Identifiable {
        case today = "Today"
        case thisWeek = "This Week"
        case total = "Total"

        public var id: String { rawValue }
    }

    @ScaledMetric(relativeTo: .body) private var statBoxHeight: CGFloat = 148
    @State private var selectedRange: TimeRange = .today

    private let uniformTwoColumnGrid: [GridItem] = [
        GridItem(.flexible(), spacing: 12),
        GridItem(.flexible(), spacing: 12)
    ]

    public init() {}

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: HIGMetrics.sectionSpacing) {
                    rangePickerCard
                    blockedCountersGrid
                    appAndSourceBreakdownCard
                    sevenDayActivityChartCard
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(HIGPalette.groupedBackground.ignoresSafeArea())
            .navigationTitle(appState.t(.tabStatistics))
            .navigationBarTitleDisplayMode(.large)
        }
    }

    // MARK: - 1. Timeframe Picker (Today / This Week / Total)

    private var rangePickerCard: some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Protection Overview", systemImage: "shield.lefthalf.filled.badge.checkmark")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.primary)
                    Spacer()
                    HIGPillBadge(
                        text: appState.t(.shieldOfflineBadge),
                        systemImage: "airplane.circle.fill",
                        tint: HIGPalette.safe
                    )
                }

                Picker("Time Range", selection: $selectedRange) {
                    ForEach(TimeRange.allCases) { range in
                        Text(range.rawValue).tag(range)
                    }
                }
                .pickerStyle(.segmented)
                .accessibilityLabel("Statistics Time Range")
            }
        }
    }

    // MARK: - 2. Blocked Today / This Week / Total Counters (4 Pixel-Identical Equal-Size Boxes)

    private var filteredRecords: [ActivityRecord] {
        let now = Date()
        let calendar = Calendar.current
        switch selectedRange {
        case .today:
            return appState.recentActivity.filter { calendar.isDateInToday($0.timestamp) }
        case .thisWeek:
            guard let sevenDaysAgo = calendar.date(byAdding: .day, value: -6, to: calendar.startOfDay(for: now)) else {
                return appState.recentActivity
            }
            return appState.recentActivity.filter { $0.timestamp >= sevenDaysAgo }
        case .total:
            return appState.recentActivity
        }
    }

    private var aiFlaggedCount: UInt64 {
        let fromRecords = UInt64(filteredRecords.filter {
            $0.action == .notifyAIDetected && $0.source != .voiceGuard && $0.source != .callShield
        }.count)
        switch selectedRange {
        case .total:
            return max(fromRecords, appState.impactSnapshot.aiItemsFlagged)
        case .today, .thisWeek:
            return fromRecords
        }
    }

    private var phishingBlockedCount: UInt64 {
        let fromRecords = UInt64(filteredRecords.filter { $0.action == .blockPhishingWithModal }.count)
        switch selectedRange {
        case .total:
            return max(fromRecords, appState.impactSnapshot.phishingSitesBlocked)
        case .today, .thisWeek:
            return fromRecords
        }
    }

    private var aiAdLinksBlockedCount: UInt64 {
        let fromRecords = UInt64(filteredRecords.filter { $0.action == .blockLinkWithModal }.count)
        switch selectedRange {
        case .total:
            return max(fromRecords, appState.impactSnapshot.aiLinksBlocked)
        case .today, .thisWeek:
            return fromRecords
        }
    }

    private var scamCallsBlockedCount: UInt64 {
        let fromRecords = UInt64(filteredRecords.filter {
            ($0.source == .callShield || $0.source == .voiceGuard) && $0.riskLevel.isFlagged
        }.count)
        switch selectedRange {
        case .total:
            return max(fromRecords, appState.impactSnapshot.scamCallsBlocked)
        case .today, .thisWeek:
            return fromRecords
        }
    }

    private var blockedCountersGrid: some View {
        LazyVGrid(columns: uniformTwoColumnGrid, spacing: 12) {
            statCounterCard(
                value: "\(aiFlaggedCount)",
                title: appState.t(.summaryAIFlagged),
                subtitle: "AI media & deepfakes",
                symbol: "sparkles.rectangle.stack.fill",
                tint: .orange
            )
            statCounterCard(
                value: "\(phishingBlockedCount)",
                title: appState.t(.statsPhishingBlocked),
                subtitle: "Scam websites stopped",
                symbol: "exclamationmark.shield.fill",
                tint: .red
            )
            statCounterCard(
                value: "\(aiAdLinksBlockedCount)",
                title: "AI Ad Links Blocked",
                subtitle: "Stage-2 warnings shown",
                symbol: "hand.raised.shield.fill",
                tint: .purple
            )
            statCounterCard(
                value: "\(scamCallsBlockedCount)",
                title: "Scam Calls Blocked",
                subtitle: "\(appState.impactSnapshot.callsScreened) calls screened",
                symbol: "phone.badge.shield.checkmark",
                tint: HIGPalette.safe
            )
        }
    }

    private func statCounterCard(
        value: String,
        title: String,
        subtitle: String,
        symbol: String,
        tint: Color
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Image(systemName: symbol)
                .font(.title2)
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(tint)
            Text(value)
                .font(.largeTitle.weight(.bold))
                .monospacedDigit()
                .foregroundStyle(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)
                .lineLimit(2)
                .minimumScaleFactor(0.85)
                .multilineTextAlignment(.leading)
            Text(subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .minimumScaleFactor(0.85)
                .multilineTextAlignment(.leading)
            Spacer(minLength: 0)
        }
        .padding(14)
        .frame(
            maxWidth: .infinity,
            minHeight: statBoxHeight,
            maxHeight: statBoxHeight,
            alignment: .topLeading
        )
        .background(
            RoundedRectangle(cornerRadius: HIGMetrics.cardCornerRadius, style: .continuous)
                .fill(HIGPalette.cardSurface)
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title): \(value). \(subtitle)")
    }

    // MARK: - 3. Dynamic Protection by Source (Derived Automatically from Detected Threats)

    private var dynamicSources: [DynamicSourceBreakdownItem] {
        ActivityRecord.summarizeBySource(filteredRecords)
    }

    private func tint(for sourceName: String) -> Color {
        let lower = sourceName.lowercased()
        if lower.contains("safari") { return .cyan }
        if lower.contains("chrome") || lower.contains("edge") || lower.contains("bing") || lower.contains("web") || lower.contains("browser") {
            return .blue
        }
        if lower.contains("gmail") || lower.contains("mail") || lower.contains("outlook") || lower.contains("email") {
            return .indigo
        }
        if lower.contains("youtube") { return .red }
        if lower.contains("instagram") { return .pink }
        if lower.contains("call") || lower.contains("phone") || lower.contains("voice") {
            return HIGPalette.safe
        }
        return .orange
    }

    private var appAndSourceBreakdownCard: some View {
        let sources = dynamicSources
        return HIGCard {
            VStack(alignment: .leading, spacing: 14) {
                Text("Protection by Source")
                    .font(.title3.weight(.bold))
                    .accessibilityAddTraits(.isHeader)

                if sources.isEmpty {
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: "checkmark.shield.fill")
                            .font(.title2)
                            .symbolRenderingMode(.hierarchical)
                            .foregroundStyle(HIGPalette.safe)
                            .frame(width: 34)
                            .accessibilityHidden(true)

                        VStack(alignment: .leading, spacing: 4) {
                            Text("All Clear for \(selectedRange.rawValue)")
                                .font(.headline)
                                .foregroundStyle(.primary)
                            Text("No threats have been recorded in this timeframe yet. VeriShield dynamically tracks blocked threats from whatever browser (Chrome, Edge, Bing, Safari), email (Gmail, Apple Mail, Outlook), social app, or phone call they occur in — 100% offline.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(.vertical, 4)
                    .accessibilityElement(children: .combine)
                } else {
                    ForEach(Array(sources.enumerated()), id: \.element.id) { index, row in
                        let rowTint = tint(for: row.sourceName)
                        if index > 0 {
                            Divider()
                        }
                        HStack(spacing: 12) {
                            Image(systemName: row.symbolName)
                                .font(.title2)
                                .symbolRenderingMode(.hierarchical)
                                .foregroundStyle(rowTint)
                                .frame(width: 34)
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: 3) {
                                Text(row.sourceName)
                                    .font(.headline)
                                    .foregroundStyle(.primary)
                                Text(row.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }

                            Spacer(minLength: 8)

                            VStack(alignment: .trailing, spacing: 2) {
                                Text("\(row.blockedCount)")
                                    .font(.title3.weight(.bold))
                                    .monospacedDigit()
                                    .foregroundStyle(rowTint)
                                Text("blocked")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .frame(minHeight: 48)
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel("\(row.sourceName): \(row.blockedCount) threats blocked. \(row.detail)")
                    }
                }
            }
        }
    }

    // MARK: - 4. 7-Day Protection Activity Bar Chart (Pure SwiftUI)

    private struct DayBucket: Identifiable {
        let id: Int
        let shortLabel: String
        let voiceOverLabel: String
        let count: Int
        let isToday: Bool
    }

    private var lastSevenDays: [DayBucket] {
        let calendar = Calendar.current
        let todayStart = calendar.startOfDay(for: Date())
        let formatter = DateFormatter()
        formatter.locale = appState.selectedLocale
        formatter.dateFormat = "EEE"

        let fullFormatter = DateFormatter()
        fullFormatter.locale = appState.selectedLocale
        fullFormatter.dateStyle = .medium

        return (0..<7).reversed().enumerated().map { idx, daysAgo in
            let dayDate = calendar.date(byAdding: .day, value: -daysAgo, to: todayStart) ?? todayStart
            let nextDay = calendar.date(byAdding: .day, value: 1, to: dayDate) ?? dayDate
            let matched = appState.recentActivity.filter { rec in
                rec.timestamp >= dayDate && rec.timestamp < nextDay && (rec.riskLevel.isFlagged || rec.action != .none)
            }.count
            let isToday = (daysAgo == 0)
            return DayBucket(
                id: idx,
                shortLabel: isToday ? "Today" : formatter.string(from: dayDate),
                voiceOverLabel: isToday ? "Today" : fullFormatter.string(from: dayDate),
                count: matched,
                isToday: isToday
            )
        }
    }

    private var sevenDayActivityChartCard: some View {
        let buckets = lastSevenDays
        let maxCount = max(1, buckets.map(\.count).max() ?? 1)

        return HIGCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("7-Day Protection Activity")
                        .font(.title3.weight(.bold))
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                    Text("Offline")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                }

                HStack(alignment: .bottom, spacing: 10) {
                    ForEach(buckets) { bucket in
                        let ratio = CGFloat(bucket.count) / CGFloat(maxCount)
                        let barHeight = max(12, ratio * 110)

                        VStack(spacing: 6) {
                            Text("\(bucket.count)")
                                .font(.caption.weight(.bold))
                                .monospacedDigit()
                                .foregroundStyle(bucket.count > 0 ? .primary : .secondary)

                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(bucket.isToday ? HIGPalette.safe : HIGPalette.info.opacity(bucket.count > 0 ? 0.78 : 0.25))
                                .frame(maxWidth: .infinity)
                                .frame(height: barHeight)

                            Text(bucket.shortLabel)
                                .font(.caption2.weight(bucket.isToday ? .bold : .medium))
                                .foregroundStyle(bucket.isToday ? .primary : .secondary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.75)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel("\(bucket.voiceOverLabel): \(bucket.count) threats blocked")
                    }
                }
                .frame(minHeight: 158, alignment: .bottom)
            }
        }
    }
}
