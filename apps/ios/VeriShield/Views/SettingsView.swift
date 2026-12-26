import SwiftUI
import VeriShieldKit

/// Grouped Apple Settings view neatly organizing Google Account Sign-In, 125-language picker,
/// Partner QR / `.vsfeed`, Auto vs. Manual Device Tier AI Engine, Privacy Telemetry,
/// Impact Summary, and iOS Extensions Setup Guide.
public struct SettingsView: View {
    @EnvironmentObject private var appState: AppState
    @EnvironmentObject private var authManager: AuthSessionManager
    @Environment(\.dismiss) private var dismiss

    public let isModal: Bool

    public init(isModal: Bool = false) {
        self.isModal = isModal
    }

    private var engineSummaryLabel: String {
        let tierText = appState.activeDeviceTier == .enhanced ? "Tier 2" : "Tier 1"
        switch appState.engineSelectionMode {
        case .auto:
            return "Auto • \(tierText)"
        case .manualTier1, .manualTier2:
            return "Manual • \(tierText)"
        }
    }

    public var body: some View {
        Form {
            googleAccountSection
            languageAndRegionSection
            partnerAndEngineSection
            privacyAndImpactSection
            setupGuideSection
        }
        .navigationTitle(appState.t(.settingsTitle))
        .navigationBarTitleDisplayMode(.large)
        .toolbar {
            if isModal {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    // MARK: - 1. Google Account Sign-In (Phase 1 Live; Apple ID, Facebook, X Phase 2)

    private var googleAccountSection: some View {
        Section {
            if let session = authManager.currentSession {
                HStack(spacing: 12) {
                    Text(session.initials)
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(width: 44, height: 44)
                        .background(Circle().fill(HIGPalette.info))

                    VStack(alignment: .leading, spacing: 3) {
                        Text(session.displayName)
                            .font(.headline)
                        Text(session.email)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        HIGPillBadge(
                            text: session.isOfflineCached ? "Cached Offline (Keychain)" : "Signed In with Google",
                            systemImage: "lock.shield.fill",
                            tint: HIGPalette.safe
                        )
                    }
                }
                .padding(.vertical, 4)

                Button(role: .destructive) {
                    Task {
                        await authManager.signOut()
                    }
                } label: {
                    Label("Sign Out", systemImage: "rectangle.portrait.and.arrow.right")
                        .frame(minHeight: 44)
                }
            } else {
                Button {
                    Task {
                        await authManager.signInWithGoogle()
                    }
                } label: {
                    HStack {
                        Image(systemName: "person.badge.key.fill")
                            .symbolRenderingMode(.hierarchical)
                            .foregroundStyle(HIGPalette.info)
                        Text(appState.t(.settingsGoogleSignIn))
                            .font(.headline)
                        Spacer()
                        if authManager.isSigningIn {
                            ProgressView()
                        }
                    }
                    .frame(minHeight: 44)
                }
                .disabled(authManager.isSigningIn)
            }

            if let errorMessage = authManager.lastErrorMessage {
                Text(errorMessage)
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
        } header: {
            Text("Account")
        } footer: {
            Text("Sign-in is completely optional — all scam protection works 100% offline in Guest Mode. Apple ID, Facebook & X coming soon.")
        }
    }

    // MARK: - 2. 125 Offline Languages

    private var languageAndRegionSection: some View {
        Section {
            NavigationLink {
                LanguagePickerView()
            } label: {
                HStack {
                    Label(appState.t(.settingsLanguage), systemImage: "globe")
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(appState.activeLanguageOption.nameNative)
                            .foregroundStyle(.primary)
                        Text("\(appState.languageCatalog.languages.count) offline")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(minHeight: 44)
            }
        } header: {
            Text("Language & Reading Direction")
        } footer: {
            Text("All \(appState.languageCatalog.languages.count) world languages (including RTL scripts) are bundled offline.")
        }
    }

    // MARK: - 3. Partner Pass & Auto/Manual Device Tier Engine

    private var partnerAndEngineSection: some View {
        Section("Protection & Sponsorship") {
            NavigationLink {
                PartnerActivationView()
            } label: {
                HStack {
                    Label(appState.t(.settingsPartnerCode), systemImage: "qrcode.viewfinder")
                    Spacer()
                    Text(appState.partnerPass?.partnerName ?? "Free Edition")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .frame(minHeight: 44)
            }

            NavigationLink {
                DeviceTierView()
            } label: {
                HStack {
                    Label(appState.t(.settingsDeviceTier), systemImage: "cpu.fill")
                    Spacer()
                    Text(engineSummaryLabel)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(appState.activeDeviceTier == .enhanced ? HIGPalette.safe : .secondary)
                }
                .frame(minHeight: 44)
            }
        }
    }

    private var totalProtectionsCount: UInt64 {
        appState.impactSnapshot.aiItemsFlagged
            &+ appState.impactSnapshot.phishingSitesBlocked
            &+ appState.impactSnapshot.aiLinksBlocked
            &+ appState.impactSnapshot.scamCallsBlocked
    }

    // MARK: - 4. Opt-In Telemetry (Default OFF) & Gerontech Impact Summary

    private var privacyAndImpactSection: some View {
        Section {
            Toggle(isOn: $appState.telemetryOptIn) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(appState.t(.settingsTelemetry))
                    Text("Default OFF. Shares only salted aggregate scam counts when online — zero personal data.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            NavigationLink {
                ImpactSummaryView()
            } label: {
                HStack {
                    Label(appState.t(.settingsImpact), systemImage: "chart.bar.doc.horizontal.fill")
                    Spacer()
                    Text("\(totalProtectionsCount) stopped")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(HIGPalette.safe)
                }
                .frame(minHeight: 44)
            }
        } header: {
            Text("Privacy & Protection Summary")
        }
    }

    // MARK: - 5. iOS Extensions Setup Guide

    private var setupGuideSection: some View {
        Section("iOS Protection Extensions") {
            NavigationLink {
                SetupGuideView()
            } label: {
                Label("iOS Protection Setup Guide", systemImage: "checklist")
                    .frame(minHeight: 44)
            }
        }
    }
}

/// Zero-PII Protection Impact Summary view with anonymized JSON grant export.
public struct ImpactSummaryView: View {
    @EnvironmentObject private var appState: AppState

    public init() {}

    public var body: some View {
        List {
            Section("Local Zero-PII Aggregate Counters") {
                LabeledContent(appState.t(.summaryAIFlagged), value: "\(appState.impactSnapshot.aiItemsFlagged)")
                LabeledContent(appState.t(.statsPhishingBlocked), value: "\(appState.impactSnapshot.phishingSitesBlocked)")
                LabeledContent(appState.t(.summaryLinksBlocked), value: "\(appState.impactSnapshot.aiLinksBlocked)")
                LabeledContent(appState.t(.summaryCallsScreened), value: "\(appState.impactSnapshot.callsScreened)")
                LabeledContent("Scam Calls Blocked", value: "\(appState.impactSnapshot.scamCallsBlocked)")
            }

            Section {
                ShareLink(
                    item: appState.impactSnapshot.exportGrantJSON(),
                    subject: Text("VeriShield Gerontech Impact Summary"),
                    message: Text("Zero-PII offline protection impact counters.")
                ) {
                    Label("Export Grant Summary (JSON)", systemImage: "square.and.arrow.up")
                        .frame(minHeight: 44)
                }
            } footer: {
                Text("Contains strictly aggregate counts with zero phone numbers, URLs, or personal identifiers.")
            }
        }
        .navigationTitle(appState.t(.settingsImpact))
        .navigationBarTitleDisplayMode(.inline)
    }
}
