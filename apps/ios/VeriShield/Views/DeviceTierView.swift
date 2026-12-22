import SwiftUI
import UniformTypeIdentifiers
import VeriShieldKit

/// Hardware capability auto-detection & Auto Mode vs. Manual Mode (Tier 1 / Tier 2) manager.
public struct DeviceTierView: View {
    @EnvironmentObject private var appState: AppState
    @State private var sideloadTargetModelID: String?
    @State private var showModelImporter: Bool = false

    public init() {}

    private var hardwareEligibleForTier2: Bool {
        OfflineProtectionCore.isHardwareRecommendedForTier2(appState.deviceCapabilities)
    }

    private var formattedRAMGB: String {
        String(format: "%.1f GB (%u MB)", appState.detectedRAMGigabytes, appState.deviceCapabilities.ramMB)
    }

    public var body: some View {
        Form {
            Section("Active Offline AI Protection Engine") {
                VStack(alignment: .leading, spacing: 10) {
                    HIGPillBadge(
                        text: appState.activeDeviceTier == .enhanced
                            ? "Tier 2 Enhanced (Local LLM + DSP)"
                            : "Tier 1 Standard (Universal Fast DSP)",
                        systemImage: appState.activeDeviceTier == .enhanced ? "bolt.shield.fill" : "shield.fill",
                        tint: appState.activeDeviceTier == .enhanced ? HIGPalette.safe : HIGPalette.info
                    )

                    Text(
                        appState.engineSelectionMode == .auto
                            ? "Auto Mode automatically chose \(appState.activeDeviceTier == .enhanced ? "Tier 2 Enhanced" : "Tier 1 Standard") based on your detected iPhone hardware."
                            : "Manual Mode active. Tier 1 runs fast on all iPhones; Tier 2 runs a local AI model for deeper semantic scam detection."
                    )
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.vertical, 4)

                Picker("Engine Selection Mode", selection: $appState.engineSelectionMode) {
                    Text(appState.t(.engineModeAuto))
                        .tag(EngineSelectionMode.auto)
                    Text("Manual — Tier 1 Standard")
                        .tag(EngineSelectionMode.manualTier1)
                    Text("Manual — Tier 2 Enhanced")
                        .tag(EngineSelectionMode.manualTier2)
                }
                .pickerStyle(.inline)
                .accessibilityLabel("AI Protection Engine Mode")

                if appState.engineSelectionMode == .manualTier2 {
                    manualTier2WarningBanner
                }
            }

            Section {
                LabeledContent("Physical RAM", value: formattedRAMGB)
                LabeledContent("CPU Cores", value: "\(appState.deviceCapabilities.cpuCores) cores")
                LabeledContent(
                    "Apple Silicon Neural Engine",
                    value: appState.deviceCapabilities.hasNPUOrFP16 ? "Eligible (FP16 / NPU)" : "Standard CPU"
                )
                LabeledContent(
                    "Auto-Detected Recommendation",
                    value: hardwareEligibleForTier2 ? "Tier 2 Enhanced (6 GB+ RAM)" : "Tier 1 Standard"
                )
                LabeledContent("Battery Level", value: "\(appState.deviceCapabilities.batteryPercent)%")
                LabeledContent("Low Power Mode", value: appState.deviceCapabilities.lowPowerMode ? "Active (Tier 1 Safety)" : "Off")
                LabeledContent("Native Rust FFI Engine", value: VeriShieldBridge.isNativeRustLinked ? "Linked (XCFramework)" : "Swift Offline Core")
            } header: {
                Text("Detected Device Specifications")
            } footer: {
                Text("Detected automatically via iOS ProcessInfo hardware metrics. Automatically falls back to Tier 1 if battery drops below 15% or Low Power Mode is enabled.")
            }

            Section {
                ForEach(appState.offlineModels) { model in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(model.displayName)
                                .font(.subheadline.weight(.semibold))
                            Spacer()
                            Text("\(model.sizeMB) MB")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        HStack {
                            Label(
                                model.isInstalledLocally
                                    ? (model.sha256Verified ? "SHA-256 Verified Offline" : "Installed")
                                    : "Not Installed (Tier 1 Active)",
                                systemImage: model.sha256Verified ? "checkmark.circle.fill" : "internaldrive"
                            )
                            .font(.caption)
                            .foregroundStyle(model.sha256Verified ? HIGPalette.safe : .secondary)
                            Spacer()
                            Button("Sideload File") {
                                sideloadTargetModelID = model.id
                                showModelImporter = true
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    .padding(.vertical, 4)
                }
            } header: {
                Text("Offline GGUF Model Catalog")
            } footer: {
                Text("Sideload quantized GGUF weights locally via Files/AirDrop/USB for 100% offline Tier-2 reasoning with SHA-256 integrity verification.")
            }
        }
        .navigationTitle(appState.t(.settingsDeviceTier))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            appState.refreshDeviceCapabilities()
        }
        .fileImporter(
            isPresented: $showModelImporter,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result,
               let url = urls.first,
               let targetID = sideloadTargetModelID {
                appState.verifySideloadedModel(id: targetID, fileURL: url)
            }
        }
    }

    private var manualTier2WarningBanner: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.title3.weight(.semibold))
                .foregroundStyle(HIGPalette.caution)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 4) {
                Text("Manual Tier 2 Advisory")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.primary)
                Text(appState.t(.engineTier2ManualWarning))
                    .font(.footnote)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(HIGPalette.caution.opacity(0.14))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(HIGPalette.caution.opacity(0.45), lineWidth: 1)
        )
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Advisory: \(appState.t(.engineTier2ManualWarning))")
    }
}
