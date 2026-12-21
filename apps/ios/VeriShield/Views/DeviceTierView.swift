import SwiftUI
import UniformTypeIdentifiers
import VeriShieldKit

/// Hardware capability probe & Tier 1 Standard vs Tier 2 Enhanced offline GGUF manager.
public struct DeviceTierView: View {
    @EnvironmentObject private var appState: AppState
    @State private var sideloadTargetModelID: String?
    @State private var showModelImporter: Bool = false

    public init() {}

    private var hardwareEligibleForTier2: Bool {
        let c = appState.deviceCapabilities
        return c.ramMB >= DeviceCapabilities.minEnhancedRAMMB && c.hasNPUOrFP16
    }

    public var body: some View {
        Form {
            Section("Active Offline AI Protection Engine") {
                VStack(alignment: .leading, spacing: 8) {
                    HIGPillBadge(
                        text: appState.activeDeviceTier == .enhanced
                            ? "Tier 2 Enhanced (Local LLM + DSP)"
                            : "Tier 1 Standard (Universal Fast DSP)",
                        systemImage: appState.activeDeviceTier == .enhanced ? "bolt.shield.fill" : "shield.fill",
                        tint: appState.activeDeviceTier == .enhanced ? HIGPalette.safe : HIGPalette.info
                    )
                    Text("Tier 1 runs at full speed on every iPhone with zero downloads. Flagship devices with 6+ GB RAM and Apple Neural Engine can optionally enable Tier 2 local semantic reasoning.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)

                Toggle(isOn: $appState.tier2OptIn) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Enable Tier 2 Enhanced Engine")
                        Text(hardwareEligibleForTier2
                             ? "Automatically falls back to Tier 1 if battery < 15% or Low Power Mode is on."
                             : "Requires >= 6 GB RAM and Apple Silicon Neural Engine; running Tier 1 Standard.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(!hardwareEligibleForTier2)
            }

            Section("Live Hardware Probe") {
                LabeledContent("Physical RAM", value: "\(appState.deviceCapabilities.ramMB) MB")
                LabeledContent("CPU Cores", value: "\(appState.deviceCapabilities.cpuCores)")
                LabeledContent("Apple Neural Engine / FP16", value: appState.deviceCapabilities.hasNPUOrFP16 ? "Available" : "Standard CPU")
                LabeledContent("Battery Level", value: "\(appState.deviceCapabilities.batteryPercent)%")
                LabeledContent("Low Power Mode", value: appState.deviceCapabilities.lowPowerMode ? "Active (Tier 1 Forced)" : "Off")
                LabeledContent("Native Rust FFI Engine", value: VeriShieldBridge.isNativeRustLinked ? "Linked (XCFramework)" : "Swift Offline Core")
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
}
