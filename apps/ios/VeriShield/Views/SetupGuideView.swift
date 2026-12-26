import SwiftUI
import UIKit
import VeriShieldKit

/// Senior-friendly step-by-step Apple HIG setup guide for Passive Cross-App Network Shield
/// (Chrome, Edge, Bing, Gmail, Apple Mail, Outlook, YouTube, Instagram & all apps),
/// Safari Shield, Call Shield (CallKit + iOS 18 Live Caller ID), and Always-On Voice Guard.
public struct SetupGuideView: View {
    @EnvironmentObject private var appState: AppState

    public init() {}

    public var body: some View {
        ScrollView {
            VStack(spacing: HIGMetrics.sectionSpacing) {
                stepCard(
                    number: "1",
                    title: "Passive Cross-App Network Shield",
                    symbol: "globe",
                    tint: .blue,
                    steps: [
                        "Protects Chrome, Edge, Bing, Safari, Gmail, Apple Mail, Outlook, YouTube, Instagram, and all installed apps passively 24/7 in the background.",
                        "Runs locally on your iPhone with zero external servers and zero manual screen recording needed.",
                        "On Full Extensions builds, open iOS Settings → General → VPN & Device Management to verify VeriShield Network Shield is enabled."
                    ],
                    actionTitle: "Open iOS Settings",
                    action: {
                        appState.openSystemSettings()
                    }
                )

                stepCard(
                    number: "2",
                    title: "Enable Safari AI & Link Shield",
                    symbol: "safari.fill",
                    tint: .cyan,
                    steps: [
                        "Open iOS Settings → Apps → Safari → Extensions.",
                        "Tap VeriShield and switch Allow Extension ON.",
                        "Set All Websites to Allow so AI ads and phishing links are blocked offline before a scam page can load."
                    ]
                )

                stepCard(
                    number: "3",
                    title: "Enable Call Shield & iOS 18 Live Caller ID",
                    symbol: "phone.badge.shield.checkmark",
                    tint: HIGPalette.safe,
                    steps: [
                        "Open iOS Settings → Apps → Phone → Call Blocking & Identification.",
                        "Enable VeriShield Call Shield (offline CallKit directory) and VeriShield Live Caller ID.",
                        "Known HK & global scam numbers are identified or blocked offline before your phone rings."
                    ],
                    actionTitle: "Open Call Blocking Settings",
                    action: {
                        appState.openCallBlockingSettings()
                    }
                )

                stepCard(
                    number: "4",
                    title: "Always-On Offline Voice Guard",
                    symbol: "waveform.circle.fill",
                    tint: HIGPalette.safe,
                    steps: [
                        "Voice Guard is ON by default whenever you open VeriShield to detect AI-cloned or synthetic scam voices offline.",
                        "Allow Microphone access when prompted so 16 kHz local acoustic analysis can run strictly on your iPhone.",
                        "All audio stays in memory on device and is never recorded or uploaded; tap Voice Guard on the Home screen anytime to pause or resume."
                    ]
                )
            }
            .padding(16)
        }
        .background(HIGPalette.groupedBackground.ignoresSafeArea())
        .navigationTitle("Setup Guide")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func stepCard(
        number: String,
        title: String,
        symbol: String,
        tint: Color,
        steps: [String],
        actionTitle: String? = nil,
        action: (() -> Void)? = nil
    ) -> some View {
        HIGCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    Image(systemName: symbol)
                        .font(.title2)
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(tint)
                    Text("\(number). \(title)")
                        .font(.headline.weight(.bold))
                }

                VStack(alignment: .leading, spacing: 8) {
                    ForEach(Array(steps.enumerated()), id: \.offset) { idx, line in
                        HStack(alignment: .top, spacing: 8) {
                            Text("\(idx + 1).")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(tint)
                            Text(line)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }

                if let actionTitle, let action {
                    Button(action: action) {
                        Text(actionTitle)
                    }
                    .buttonStyle(HIGSecondaryButtonStyle(tint: tint))
                }
            }
        }
    }
}
