import SwiftUI
import VeriShieldKit

/// Grouped Apple Settings view neatly organizing Google Account Sign-In, 125-language picker,
/// Partner QR / `.vsfeed`, Device Tier AI Engine, Privacy Telemetry, Impact Summary, and Setup Guide.
public struct SettingsView: View {
    @EnvironmentObject private var appState: AppState
    @EnvironmentObject private var authManager: AuthSessionManager
    @Environment(\.dismiss) private var dismiss

    @State private var familyNameDraft: String = ""
    @State private var familyPhoneDraft: String = ""

    public init() {}

    public var body: some View {
        Form {
            googleAccountSection
            languageAndRegionSection
            partnerAndEngineSection
            privacyAndImpactSection
            setupAndFamilySection
        }
        .navigationTitle(appState.t(.settingsTitle))
        .navigationBarTitleDisplayMode(.large)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { dismiss() }
            }
        }
        .onAppear {
            familyNameDraft = appState.trustedFamilyContact.name
            familyPhoneDraft = appState.trustedFamilyContact.phoneNumber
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

    // MARK: - 3. Partner Pass & Device Tier Engine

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
                    Text(appState.activeDeviceTier == .enhanced ? "Tier 2 Enhanced" : "Tier 1 Standard")
                        .font(.subheadline)
                        .foregroundStyle(appState.activeDeviceTier == .enhanced ? HIGPalette.safe : .secondary)
                }
                .frame(minHeight: 44)
            }
        }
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
                    Text("HK$\(appState.impactSnapshot.estimatedHKDSaved)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(HIGPalette.safe)
                }
                .frame(minHeight: 44)
            }
        } header: {
            Text("Privacy & Gerontech Impact")
        }
    }

    // MARK: - 5. Extensions Setup Guide & Trusted Family Contact

    private var setupAndFamilySection: some View {
        Section("Extensions & Trusted Family") {
            NavigationLink {
                SetupGuideView()
            } label: {
                Label("iOS Protection Setup Guide", systemImage: "checklist")
                    .frame(minHeight: 44)
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("Trusted Family Contact")
                    .font(.subheadline.weight(.semibold))
                TextField("Contact Name", text: $familyNameDraft)
                    .textFieldStyle(.roundedBorder)
                TextField("Phone Number (+852 ...)", text: $familyPhoneDraft)
                    .keyboardType(.phonePad)
                    .textFieldStyle(.roundedBorder)
                Button("Save Family Contact") {
                    appState.trustedFamilyContact = TrustedFamilyContact(
                        name: familyNameDraft.isEmpty ? "Trusted Family" : familyNameDraft,
                        phoneNumber: familyPhoneDraft,
                        relationship: "Trusted Family"
                    )
                    HIGHaptics.notifySuccess()
                }
                .buttonStyle(.borderedProminent)
                .tint(HIGPalette.safe)
            }
            .padding(.vertical, 6)
        }
    }
}

/// Gerontech & B2B2C Impact Summary view with zero-PII JSON grant export.
public struct ImpactSummaryView: View {
    @EnvironmentObject private var appState: AppState

    public init() {}

    public var body: some View {
        List {
            Section("Local Zero-PII Aggregate Counters") {
                LabeledContent(appState.t(.summaryAIFlagged), value: "\(appState.impactSnapshot.aiItemsFlagged)")
                LabeledContent(appState.t(.summaryLinksBlocked), value: "\(appState.impactSnapshot.aiLinksBlocked)")
                LabeledContent(appState.t(.summaryCallsScreened), value: "\(appState.impactSnapshot.callsScreened)")
                LabeledContent("Scam Calls Blocked", value: "\(appState.impactSnapshot.scamCallsBlocked)")
                LabeledContent("Estimated Loss Avoided", value: "HK$\(appState.impactSnapshot.estimatedHKDSaved)")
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
