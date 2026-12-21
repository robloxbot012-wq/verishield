import SwiftUI
import UniformTypeIdentifiers
import VeriShieldKit

/// Offline B2B2C Partner Protection Code (Ed25519 QR) activation and `.vsfeed` offline delta importer.
public struct PartnerActivationView: View {
    @EnvironmentObject private var appState: AppState
    @State private var qrCodeInput: String = ""
    @State private var showFeedImporter: Bool = false
    @State private var feedStatusMessage: String?

    public init() {}

    public var body: some View {
        Form {
            if let pass = appState.partnerPass, pass.verified {
                Section("Active Partner Certificate") {
                    VStack(alignment: .leading, spacing: 8) {
                        HIGPillBadge(
                            text: "\(appState.t(.partnerBadgePrefix)): \(pass.partnerName)",
                            systemImage: "checkmark.seal.fill",
                            tint: HIGPalette.safe
                        )
                        LabeledContent("Partner ID", value: pass.partnerID)
                        LabeledContent("Region", value: pass.region)
                        LabeledContent("Threat Channel", value: pass.feedChannel)
                        LabeledContent(
                            "Valid Until",
                            value: Date(timeIntervalSince1970: TimeInterval(pass.expiresAt)).formatted(date: .abbreviated, time: .omitted)
                        )
                    }
                    .padding(.vertical, 4)

                    Button(role: .destructive) {
                        appState.clearPartnerPass()
                    } label: {
                        Text("Remove Partner Badge")
                            .frame(minHeight: 44)
                    }
                }
            }

            Section {
                Text("Paste or scan an Ed25519-signed `VS-PARTNER-V1.<payload>.<sig>` certificate provided by your Hong Kong bank, telco, insurer, or elderly center.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                TextEditor(text: $qrCodeInput)
                    .font(.footnote.monospaced())
                    .frame(minHeight: 88)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)

                Button {
                    _ = appState.activatePartnerQR(qrCodeInput)
                } label: {
                    Label("Verify & Activate Offline", systemImage: "checkmark.shield.fill")
                }
                .buttonStyle(HIGPrimaryButtonStyle(tint: HIGPalette.safe))
                .disabled(qrCodeInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                if let msg = appState.lastPartnerMessage {
                    Text(msg)
                        .font(.footnote)
                        .foregroundStyle(appState.partnerPass?.verified == true ? HIGPalette.safe : .orange)
                }
            } header: {
                Text("Offline Ed25519 Partner QR")
            } footer: {
                Text("VeriShield is always 100% free and ad-free for everyone — Partner Passes add institutional co-branding and threat feed channels strictly offline.")
            }

            Section {
                LabeledContent("Active Feed Version", value: "v\(appState.threatFeedVersion)")
                LabeledContent(
                    "Offline Scam Domains",
                    value: "\(OfflineProtectionCore.embeddedScamDomains.count + appState.customScamDomains.count)"
                )

                Button {
                    showFeedImporter = true
                } label: {
                    Label("Import Offline .vsfeed Bundle", systemImage: "square.and.arrow.down.on.square")
                        .frame(minHeight: 44)
                }

                if let feedStatusMessage {
                    Text(feedStatusMessage)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Offline Signed Threat Feed (.vsfeed)")
            } footer: {
                Text("Enforces strict monotonic version numbers to prevent rollback or replay attacks.")
            }
        }
        .navigationTitle(appState.t(.settingsPartnerCode))
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(
            isPresented: $showFeedImporter,
            allowedContentTypes: [.json, .data],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                let accessed = url.startAccessingSecurityScopedResource()
                defer {
                    if accessed { url.stopAccessingSecurityScopedResource() }
                }
                guard let data = try? Data(contentsOf: url) else {
                    feedStatusMessage = "Could not read selected .vsfeed file."
                    return
                }
                switch appState.importOfflineThreatFeed(data: data) {
                case .success(let report):
                    feedStatusMessage = "Updated feed v\(report.previousVersion) → v\(report.newVersion) (+\(report.addedDomains) domains, +\(report.addedPhoneHashes) phones)."
                case .failure(let error):
                    feedStatusMessage = "Rejected feed bundle: \(error.localizedDescription)"
                }
            case .failure(let error):
                feedStatusMessage = "Import cancelled: \(error.localizedDescription)"
            }
        }
    }
}
