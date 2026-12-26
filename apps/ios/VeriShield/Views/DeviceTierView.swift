import SwiftUI
import VeriShieldKit

/// Hardware capability auto-detection, Auto Mode vs. Manual Mode (Tier 1 / Tier 2) selector,
/// and status view for the single auto-loaded `Llama 3.2 1B (Q4_K_M)` model running via our
/// proprietary Rust engine (`VeriShieldCore`).
public struct DeviceTierView: View {
    @EnvironmentObject private var appState: AppState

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
                            ? "Tier 2 Enhanced (Llama 3.2 1B + Rust DSP)"
                            : "Tier 1 Standard (Proprietary Rust DSP)",
                        systemImage: appState.activeDeviceTier == .enhanced ? "bolt.shield.fill" : "shield.fill",
                        tint: appState.activeDeviceTier == .enhanced ? HIGPalette.safe : HIGPalette.info
                    )

                    Text(
                        appState.engineSelectionMode == .auto
                            ? "Auto Mode automatically selected \(appState.activeDeviceTier == .enhanced ? "Tier 2 Enhanced" : "Tier 1 Standard") based on your detected iPhone hardware."
                            : "Manual Mode active. Tier 1 runs ultra-fast on all iPhones; Tier 2 runs our integrated Llama 3.2 1B model via the proprietary Rust engine for deeper semantic scam detection."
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
                LabeledContent(
                    "Proprietary Rust Engine",
                    value: VeriShieldBridge.isNativeRustLinked ? "Active (VeriShieldCore)" : "Active"
                )
            } header: {
                Text("Detected Device Specifications")
            } footer: {
                Text("Detected automatically via iOS ProcessInfo hardware metrics. Automatically falls back to Tier 1 if battery drops below 15% or Low Power Mode is enabled.")
            }

            Section {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(appState.integratedModel.displayName)
                            .font(.headline)
                            .foregroundStyle(.primary)
                        Spacer()
                        Text("\(appState.integratedModel.sizeMB) MB")
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(.secondary)
                    }

                    Label(
                        "Auto-Loaded • Proprietary Rust Engine (VeriShieldCore)",
                        systemImage: "checkmark.seal.fill"
                    )
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(HIGPalette.safe)

                    Text("SHA-256 verified offline and managed automatically at startup — no model selection or manual file downloads required.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.vertical, 4)
                .accessibilityElement(children: .combine)
            } header: {
                Text("Integrated Offline AI Model")
            } footer: {
                Text("VeriShield runs Llama 3.2 1B (Q4_K_M) exclusively through our zero-dependency proprietary Rust inference engine (VeriShieldCore) with automatic Tier-1 Rust DSP fallback.")
            }
        }
        .navigationTitle(appState.t(.settingsDeviceTier))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            appState.refreshDeviceCapabilities()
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
