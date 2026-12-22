import SwiftUI
import VeriShieldKit

/// Rich Apple HIG elderly-readable Statistics dashboard (2nd Tab).
/// Displays Today / This Week / Total counters, protection by app & source,
/// a pure SwiftUI 7-day activity bar chart, and HK$ Gerontech savings summary.
public struct StatisticsView: View {
    @EnvironmentObject private var appState: AppState

    public enum TimeRange: String, CaseIterable, Identifiable {
        case today = "Today"
        case thisWeek = "This Week"
        case total = "Total"

        public var id: String { rawValue }
    }

    @State private var selectedRange: TimeRange = .today

    public init() {}

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: HIGMetrics.sectionSpacing) {
                    rangePickerCard
                    blockedCountersGrid
                    appAndSourceBreakdownCard
                    sevenDayActivityChartCard
                    savingsAndGerontechCard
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

    // MARK: - 2. Blocked Today / This Week / Total Counters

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
        switch selectedRange {
        case .total:
            return appState.impactSnapshot.aiItemsFlagged
        case .today, .thisWeek:
            let fromRecords = UInt64(filteredRecords.filter { $0.action == .notifyAIDetected && $0.source != .voiceGuard && $0.source != .callShield }.count)
            return max(fromRecords, selectedRange == .today ? appState.impactSnapshot.aiItemsFlagged : appState.impactSnapshot.aiItemsFlagged)
        }
    }

    private var phishingBlockedCount: UInt64 {
        switch selectedRange {
        case .total:
            return appState.impactSnapshot.phishingSitesBlocked
        case .today, .thisWeek:
            let fromRecords = UInt64(filteredRecords.filter { $0.action == .blockPhishingWithModal }.count)
            return max(fromRecords, appState.impactSnapshot.phishingSitesBlocked)
        }
    }

    private var aiAdLinksBlockedCount: UInt64 {
        switch selectedRange {
        case .total:
            return appState.impactSnapshot.aiLinksBlocked
        case .today, .thisWeek:
            let fromRecords = UInt64(filteredRecords.filter { $0.action == .blockLinkWithModal }.count)
            return max(fromRecords, appState.impactSnapshot.aiLinksBlocked)
        }
    }

    private var scamCallsAndVoicesBlockedCount: UInt64 {
        switch selectedRange {
        case .total:
            return appState.impactSnapshot.scamCallsBlocked
        case .today, .thisWeek:
            let fromRecords = UInt64(filteredRecords.filter {
                ($0.source == .callShield || $0.source == .voiceGuard) && $0.riskLevel.isFlagged
            }.count)
            return max(fromRecords, appState.impactSnapshot.scamCallsBlocked)
        }
    }

    private var blockedCountersGrid: some View {
        LazyVGrid(
            columns: [GridItem(.adaptive(minimum: 155), spacing: 12)],
            spacing: 12
        ) {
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
                value: "\(scamCallsAndVoicesBlockedCount)",
                title: "Scam Calls & Cloned Voices Blocked",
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
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: symbol)
                .font(.title2)
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(tint)
            Text(value)
                .font(.largeTitle.weight(.bold))
                .monospacedDigit()
                .foregroundStyle(.primary)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Text(subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: 142, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: HIGMetrics.cardCornerRadius, style: .continuous)
                .fill(HIGPalette.cardSurface)
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title): \(value). \(subtitle)")
    }

    // MARK: - 3. Protection by App & Source

    private struct ProtectedAppSourceRow: Identifiable {
        let id: String
        let name: String
        let symbol: String
        let tint: Color
        let detail: String
        let blockedCount: Int
    }

    private var protectedAppSources: [ProtectedAppSourceRow] {
        let flagged = filteredRecords.filter { $0.riskLevel.isFlagged || $0.action != .none }
        func count(for sources: [ActivitySourceKind], hostKeyword: String? = nil) -> Int {
            flagged.filter { rec in
                if sources.contains(rec.source) {
                    if let kw = hostKeyword {
                        return (rec.targetPreview ?? "").lowercased().contains(kw) || rec.summary.lowercased().contains(kw)
                    }
                    return true
                }
                return false
            }.count
        }

        return [
            ProtectedAppSourceRow(
                id: "youtube",
                name: "YouTube",
                symbol: "play.rectangle.fill",
                tint: .red,
                detail: "AI ad creatives & external scam links",
                blockedCount: count(for: [.youtube]) + count(for: [.safariShield, .screenBroadcast], hostKeyword: "youtube")
            ),
            ProtectedAppSourceRow(
                id: "instagram",
                name: "Instagram",
                symbol: "camera.aperture",
                tint: .pink,
                detail: "Sponsored AI posts & phishing bio links",
                blockedCount: count(for: [.instagram]) + count(for: [.safariShield, .screenBroadcast], hostKeyword: "instagram")
            ),
            ProtectedAppSourceRow(
                id: "sms",
                name: "SMS Messages",
                symbol: "message.badge.filled.fill",
                tint: .green,
                detail: "Offline SMS phishing link filter",
                blockedCount: count(for: [.smsFilter])
            ),
            ProtectedAppSourceRow(
                id: "email",
                name: "Mail / Email",
                symbol: "envelope.badge.shield.half.filled.fill",
                tint: .blue,
                detail: "Fake bank & parcel phishing links",
                blockedCount: count(for: [.emailGuard])
            ),
            ProtectedAppSourceRow(
                id: "safari",
                name: "Safari",
                symbol: "safari.fill",
                tint: .cyan,
                detail: "Web AI detection & scam site blocking",
                blockedCount: count(for: [.safariShield])
            ),
            ProtectedAppSourceRow(
                id: "calls",
                name: "Phone Calls",
                symbol: "phone.badge.shield.checkmark",
                tint: .orange,
                detail: "CallKit + Voice Guard cloned voice shield",
                blockedCount: max(count(for: [.callShield, .voiceGuard]), Int(appState.impactSnapshot.scamCallsBlocked))
            )
        ]
    }

    private var appAndSourceBreakdownCard: some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 14) {
                Text("Protection by App & Source")
                    .font(.title3.weight(.bold))
                    .accessibilityAddTraits(.isHeader)

                ForEach(Array(protectedAppSources.enumerated()), id: \.element.id) { index, row in
                    if index > 0 {
                        Divider()
                    }
                    HStack(spacing: 12) {
                        Image(systemName: row.symbol)
                            .font(.title2)
                            .symbolRenderingMode(.hierarchical)
                            .foregroundStyle(row.tint)
                            .frame(width: 34)
                            .accessibilityHidden(true)

                        VStack(alignment: .leading, spacing: 3) {
                            Text(row.name)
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
                                .foregroundStyle(row.blockedCount > 0 ? row.tint : .primary)
                            Text("blocked")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(minHeight: 48)
                    .accessibilityElement(children: .combine)
                    .accessibilityLabel("\(row.name): \(row.blockedCount) threats blocked. \(row.detail)")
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
            let countValue = isToday
                ? max(matched, Int(appState.impactSnapshot.aiItemsFlagged + appState.impactSnapshot.phishingSitesBlocked + appState.impactSnapshot.aiLinksBlocked + appState.impactSnapshot.scamCallsBlocked))
                : matched
            return DayBucket(
                id: idx,
                shortLabel: isToday ? "Today" : formatter.string(from: dayDate),
                voiceOverLabel: isToday ? "Today" : fullFormatter.string(from: dayDate),
                count: countValue,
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

    // MARK: - 5. Estimated Money Saved (HK$) + Gerontech Impact Summary

    private var savingsAndGerontechCard: some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 12) {
                    Image(systemName: "hkd.circle.fill")
                        .font(.system(size: 40))
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(HIGPalette.safe)
                        .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("Estimated Money Saved")
                            .font(.headline.weight(.bold))
                        Text("HK$\(appState.impactSnapshot.estimatedHKDSaved)")
                            .font(.largeTitle.weight(.bold))
                            .monospacedDigit()
                            .foregroundStyle(HIGPalette.safe)
                    }
                }

                Text("Gerontech Impact Summary: All statistics are computed 100% locally on your iPhone with zero personal data, zero ads, and zero cloud tracking.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Divider()

                ShareLink(
                    item: appState.impactSnapshot.exportGrantJSON(),
                    subject: Text("VeriShield Gerontech Impact Summary"),
                    message: Text("Zero-PII offline protection impact counters.")
                ) {
                    Label("Export Zero-PII Grant Summary (JSON)", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(HIGSecondaryButtonStyle(tint: HIGPalette.safe))
            }
        }
    }
}
