import SwiftUI
import VeriShieldKit

/// Rich, reassuring Apple Health & Apple Home–inspired primary dashboard.
/// Works 100% offline, supports Dynamic Type up to `.accessibility5`, full RTL, and VoiceOver.
public struct ShieldHomeView: View {
    @EnvironmentObject private var appState: AppState
    @EnvironmentObject private var authManager: AuthSessionManager
    @EnvironmentObject private var voiceGuard: VoiceGuardEngine
    @Environment(\.openURL) private var openURL
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var showSettings: Bool = false
    @State private var showQuickCheck: Bool = false
    @State private var showPartnerSheet: Bool = false
    @State private var pulseActive: Bool = false

    public init() {}

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: HIGMetrics.sectionSpacing) {
                    heroShieldCard
                    if voiceGuard.isMonitoring {
                        liveVoiceMonitorBanner
                    }
                    todaySummarySection
                    quickFamilyAndPartnerSection
                    recentActivitySection
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(HIGPalette.groupedBackground.ignoresSafeArea())
            .navigationTitle(appState.t(.appName))
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        HIGHaptics.impactMedium()
                        showSettings = true
                    } label: {
                        Label(appState.t(.settingsTitle), systemImage: "gearshape.fill")
                            .labelStyle(.iconOnly)
                            .font(.title3)
                            .frame(minWidth: 44, minHeight: 44)
                    }
                    .accessibilityLabel(appState.t(.settingsTitle))
                    .accessibilityHint("Opens Google account, 125 languages, partner code, and AI engine settings.")
                }
            }
            .sheet(isPresented: $showSettings) {
                NavigationStack {
                    SettingsView()
                }
                .environment(\.locale, appState.selectedLocale)
                .environment(\.layoutDirection, appState.layoutDirection)
            }
            .sheet(isPresented: $showQuickCheck) {
                NavigationStack {
                    QuickOfflineCheckSheet()
                }
                .environment(\.locale, appState.selectedLocale)
                .environment(\.layoutDirection, appState.layoutDirection)
            }
            .sheet(isPresented: $showPartnerSheet) {
                NavigationStack {
                    PartnerActivationView()
                }
                .environment(\.locale, appState.selectedLocale)
                .environment(\.layoutDirection, appState.layoutDirection)
            }
            .sheet(item: $appState.selectedActivityRecord) { record in
                NavigationStack {
                    ActivityDetailSheet(record: record)
                }
                .environment(\.locale, appState.selectedLocale)
                .environment(\.layoutDirection, appState.layoutDirection)
            }
            .onAppear {
                if !reduceMotion {
                    withAnimation(.easeInOut(duration: 2.2).repeatForever(autoreverses: true)) {
                        pulseActive = true
                    }
                }
            }
        }
    }

    // MARK: - Hero Live Shield Card

    private var heroShieldCard: some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 16) {
                HIGAdaptiveStack(horizontalSpacing: 16, verticalSpacing: 14) {
                    ZStack {
                        Circle()
                            .fill(HIGPalette.safe.opacity(pulseActive ? 0.22 : 0.10))
                            .frame(width: 78, height: 78)
                            .scaleEffect(pulseActive && !reduceMotion ? 1.07 : 1.0)
                        Circle()
                            .fill(HIGPalette.safe.opacity(0.20))
                            .frame(width: 60, height: 60)
                        Image(systemName: "checkmark.shield.fill")
                            .font(.system(size: 32, weight: .semibold))
                            .symbolRenderingMode(.hierarchical)
                            .foregroundStyle(HIGPalette.safe)
                    }
                    .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 8) {
                        Text(appState.t(.shieldActiveTitle))
                            .font(.title3.weight(.bold))
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)

                        HIGAdaptiveStack(horizontalSpacing: 8, verticalSpacing: 8) {
                            HIGPillBadge(
                                text: appState.t(.shieldOfflineBadge),
                                systemImage: "airplane.circle.fill",
                                tint: HIGPalette.safe
                            )
                            accountChip
                        }
                    }
                }

                Divider()

                // 4 Live Guard Pills (Safari Shield, Screen Broadcast, Call Shield, Voice Guard)
                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 145), spacing: 10)],
                    spacing: 10
                ) {
                    guardPill(
                        title: "Safari Shield",
                        subtitle: appState.t(.guardLinkGuard),
                        systemImage: "safari.fill",
                        isActive: appState.safariShieldEnabled,
                        tint: .blue
                    ) {
                        appState.safariShieldEnabled.toggle()
                        HIGHaptics.impactMedium()
                    }

                    guardPill(
                        title: "Screen Broadcast",
                        subtitle: appState.t(.guardScreenShield),
                        systemImage: "rectangle.inset.filled.badge.record",
                        isActive: appState.screenBroadcastReady,
                        tint: .green
                    ) {
                        showSettings = true
                        HIGHaptics.impactMedium()
                    }

                    guardPill(
                        title: appState.t(.guardCallShield),
                        subtitle: appState.liveCallerIDEnabled ? "iOS 18 Live + CallKit" : "CallKit Offline",
                        systemImage: "phone.badge.shield.checkmark",
                        isActive: appState.callShieldEnabled,
                        tint: .green
                    ) {
                        appState.reloadCallDirectoryExtension()
                        HIGHaptics.notifySuccess()
                    }

                    guardPill(
                        title: appState.t(.guardVoiceGuard),
                        subtitle: voiceGuard.isMonitoring ? "Listening Live" : "Tap to Start",
                        systemImage: voiceGuard.isMonitoring ? "waveform.circle.fill" : "waveform",
                        isActive: voiceGuard.isMonitoring,
                        tint: voiceGuard.isMonitoring ? HIGPalette.color(for: voiceGuard.currentRisk) : .orange
                    ) {
                        appState.toggleVoiceGuard()
                    }
                }
            }
        }
        .accessibilityElement(children: .contain)
    }

    private var accountChip: some View {
        Button {
            showSettings = true
        } label: {
            HStack(spacing: 6) {
                if let session = authManager.currentSession {
                    Text(session.initials)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(width: 22, height: 22)
                        .background(Circle().fill(HIGPalette.info))
                    Text(session.displayName)
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                } else {
                    Image(systemName: "person.crop.circle.badge.checkmark")
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(HIGPalette.info)
                    Text("Offline Mode")
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(Capsule(style: .continuous).fill(HIGPalette.elevatedSurface))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(
            authManager.currentSession.map { "Signed in as \($0.displayName)" } ?? "Offline guest mode"
        )
        .accessibilityHint("Opens account settings.")
    }

    private func guardPill(
        title: String,
        subtitle: String,
        systemImage: String,
        isActive: Bool,
        tint: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: systemImage)
                    .font(.title3)
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(isActive ? tint : .secondary)
                    .frame(width: 28)

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(isActive ? tint : .secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, minHeight: HIGMetrics.minTapTarget, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: HIGMetrics.pillCornerRadius, style: .continuous)
                    .fill(isActive ? tint.opacity(0.12) : HIGPalette.elevatedSurface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: HIGMetrics.pillCornerRadius, style: .continuous)
                    .strokeBorder(isActive ? tint.opacity(0.32) : .clear, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(title), \(subtitle)")
        .accessibilityAddTraits(isActive ? [.isButton, .isSelected] : [.isButton])
    }

    // MARK: - Live Acoustic Voice Monitor Banner

    private var liveVoiceMonitorBanner: some View {
        let tint = HIGPalette.color(for: voiceGuard.currentRisk)
        return HIGCard {
            VStack(alignment: .leading, spacing: 10) {
                HIGAdaptiveStack {
                    Label(appState.t(.guardVoiceGuard), systemImage: "waveform.badge.magnifyingglass")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(tint)
                    Spacer()
                    HIGPillBadge(
                        text: HIGPalette.plainLabel(for: voiceGuard.currentRisk),
                        systemImage: HIGPalette.symbolName(for: voiceGuard.currentRisk),
                        tint: tint
                    )
                }

                Text(voiceGuard.lastReason)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Button {
                    appState.toggleVoiceGuard()
                } label: {
                    Label("Stop Voice Guard", systemImage: "stop.circle.fill")
                }
                .buttonStyle(HIGSecondaryButtonStyle(tint: .red))
            }
        }
    }

    // MARK: - Today's Protection Summary Grid

    private var todaySummarySection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(appState.t(.summaryTodayTitle))
                .font(.title3.weight(.bold))
                .padding(.horizontal, 4)
                .accessibilityAddTraits(.isHeader)

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 105), spacing: 10)],
                spacing: 10
            ) {
                summaryMetricTile(
                    value: "\(appState.impactSnapshot.aiItemsFlagged)",
                    label: appState.t(.summaryAIFlagged),
                    symbol: "sparkles.rectangle.stack.fill",
                    tint: .orange
                )
                summaryMetricTile(
                    value: "\(appState.impactSnapshot.aiLinksBlocked)",
                    label: appState.t(.summaryLinksBlocked),
                    symbol: "hand.raised.shield.fill",
                    tint: .red
                )
                summaryMetricTile(
                    value: "\(appState.impactSnapshot.callsScreened)",
                    label: appState.t(.summaryCallsScreened),
                    symbol: "phone.badge.checkmark",
                    tint: .green
                )
            }
        }
    }

    private func summaryMetricTile(value: String, label: String, symbol: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: symbol)
                .font(.title2)
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(tint)
            Text(value)
                .font(.title.weight(.bold))
                .monospacedDigit()
                .foregroundStyle(.primary)
            Text(label)
                .font(.footnote.weight(.medium))
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: 110, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(HIGPalette.cardSurface)
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label): \(value)")
    }

    // MARK: - Quick Family & Partner Bar

    private var quickFamilyAndPartnerSection: some View {
        VStack(spacing: 12) {
            HIGAdaptiveStack(horizontalSpacing: 12, verticalSpacing: 12) {
                Button {
                    HIGHaptics.impactMedium()
                    if let dialURL = appState.trustedFamilyContact.dialURL {
                        openURL(dialURL)
                    } else {
                        showSettings = true
                    }
                } label: {
                    Label(appState.t(.actionCallFamily), systemImage: "phone.fill")
                }
                .buttonStyle(HIGPrimaryButtonStyle(tint: HIGPalette.safe))
                .accessibilityHint("Calls \(appState.trustedFamilyContact.name) so you can verify any suspicious message.")

                Button {
                    HIGHaptics.impactMedium()
                    showQuickCheck = true
                } label: {
                    Label(appState.t(.actionQuickCheck), systemImage: "magnifyingglass.circle.fill")
                }
                .buttonStyle(HIGSecondaryButtonStyle(tint: HIGPalette.info))
                .accessibilityHint("Inspect a photo, suspicious link, or call recording 100% offline.")
            }

            // Partner Protection Badge (Offline Ed25519 QR)
            Button {
                HIGHaptics.impactMedium()
                showPartnerSheet = true
            } label: {
                HIGCard {
                    HStack(spacing: 12) {
                        Image(systemName: appState.partnerPass?.verified == true ? "checkmark.seal.fill" : "qrcode.viewfinder")
                            .font(.title2)
                            .symbolRenderingMode(.hierarchical)
                            .foregroundStyle(appState.partnerPass?.verified == true ? HIGPalette.safe : HIGPalette.info)

                        VStack(alignment: .leading, spacing: 3) {
                            if let pass = appState.partnerPass, pass.verified {
                                Text("\(appState.t(.partnerBadgePrefix)): \(pass.partnerName)")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Text("Offline Ed25519 Partner Pass • \(pass.feedChannel)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                Text(appState.t(.settingsPartnerCode))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Text("Scan a bank, telco, or elderly center QR code — 100% free & ad-free")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Spacer()
                        Image(systemName: "chevron.forward")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
            .buttonStyle(.plain)
            .accessibilityHint("Opens offline Ed25519 Partner Protection Code activation.")
        }
    }

    // MARK: - Recent Activity Feed

    private var recentActivitySection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(appState.t(.recentActivityTitle))
                .font(.title3.weight(.bold))
                .padding(.horizontal, 4)
                .accessibilityAddTraits(.isHeader)

            VStack(spacing: 10) {
                ForEach(appState.recentActivity.prefix(8)) { record in
                    Button {
                        HIGHaptics.impactMedium()
                        appState.selectedActivityRecord = record
                    } label: {
                        HIGCard {
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: record.source.symbolName)
                                    .font(.title2)
                                    .symbolRenderingMode(.hierarchical)
                                    .foregroundStyle(HIGPalette.color(for: record.riskLevel))
                                    .frame(width: 32)

                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Text(record.title)
                                            .font(.headline)
                                            .foregroundStyle(.primary)
                                            .lineLimit(2)
                                        Spacer()
                                        Text(record.timestamp, style: .time)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }

                                    Text(record.summary)
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(3)
                                        .multilineTextAlignment(.leading)

                                    HStack(spacing: 8) {
                                        HIGPillBadge(
                                            text: HIGPalette.plainLabel(for: record.riskLevel),
                                            systemImage: HIGPalette.symbolName(for: record.riskLevel),
                                            tint: HIGPalette.color(for: record.riskLevel)
                                        )
                                        Text(String(format: "%.1f ms offline", record.elapsedMS))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.top, 2)
                                }
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .accessibilityElement(children: .combine)
                    .accessibilityHint("Opens plain-language forensic details.")
                }
            }
        }
    }
}

// MARK: - Plain-Language Forensic Detail Sheet

public struct ActivityDetailSheet: View {
    public let record: ActivityRecord
    @Environment(\.dismiss) private var dismiss

    public init(record: ActivityRecord) {
        self.record = record
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HIGCard {
                    VStack(alignment: .leading, spacing: 10) {
                        HIGPillBadge(
                            text: HIGPalette.plainLabel(for: record.riskLevel),
                            systemImage: HIGPalette.symbolName(for: record.riskLevel),
                            tint: HIGPalette.color(for: record.riskLevel)
                        )
                        Text(record.title)
                            .font(.title2.weight(.bold))
                        Text(record.summary)
                            .font(.body)
                            .foregroundStyle(.secondary)
                        if let preview = record.targetPreview, !preview.isEmpty {
                            Text(preview)
                                .font(.footnote.monospaced())
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 10).fill(HIGPalette.elevatedSurface))
                        }
                        HStack {
                            Label(record.source.displayTitle, systemImage: record.source.symbolName)
                            Spacer()
                            Text(String(format: "Confidence %d%% • %.1f ms", Int((record.confidence * 100).rounded()), record.elapsedMS))
                        }
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    }
                }

                if !record.signals.isEmpty {
                    Text("Offline Forensic Signals")
                        .font(.headline)
                        .padding(.horizontal, 4)

                    ForEach(record.signals) { signal in
                        HIGCard {
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(signal.name)
                                        .font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Text(String(format: "%.0f%%", signal.score * 100))
                                        .font(.subheadline.weight(.bold))
                                        .foregroundStyle(signal.score >= 0.65 ? .orange : .green)
                                }
                                Text(signal.detail)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .padding(16)
        }
        .background(HIGPalette.groupedBackground.ignoresSafeArea())
        .navigationTitle("Protection Details")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { dismiss() }
            }
        }
    }
}
