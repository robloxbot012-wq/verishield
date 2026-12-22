import ReplayKit
import SwiftUI
import UIKit
import VeriShieldKit

/// Senior-friendly step-by-step Apple HIG setup guide for enabling Safari Shield,
/// Call Blocking & Identification (CallKit + iOS 18 Live Caller ID), and ReplayKit Screen Broadcast.
public struct SetupGuideView: View {
    @EnvironmentObject private var appState: AppState

    public init() {}

    public var body: some View {
        ScrollView {
            VStack(spacing: HIGMetrics.sectionSpacing) {
                stepCard(
                    number: "1",
                    title: "Enable Safari AI & Link Shield",
                    symbol: "safari.fill",
                    tint: .blue,
                    steps: [
                        "Open iOS Settings → Apps → Safari → Extensions.",
                        "Tap VeriShield and switch Allow Extension ON.",
                        "Set All Websites to Allow so AI ads and scam links are automatically blocked offline."
                    ]
                )

                stepCard(
                    number: "2",
                    title: "Enable Call Blocking & iOS 18 Live Caller ID",
                    symbol: "phone.badge.shield.checkmark",
                    tint: HIGPalette.safe,
                    steps: [
                        "Open iOS Settings → Apps → Phone → Call Blocking & Identification.",
                        "Enable VeriShield Call Shield (offline CallKit directory) and VeriShield Live Caller ID.",
                        "Known HK & global scam numbers will be identified or blocked before your phone rings."
                    ],
                    actionTitle: "Open Call Blocking Settings",
                    action: {
                        appState.openCallBlockingSettings()
                    }
                )

                HIGCard {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 10) {
                            Image(systemName: "rectangle.inset.filled.badge.record")
                                .font(.title2)
                                .symbolRenderingMode(.hierarchical)
                                .foregroundStyle(.orange)
                            Text("3. Start Screen Shield Broadcast")
                                .font(.headline.weight(.bold))
                        }

                        Text("Tap the system Broadcast button below and choose VeriShield Screen Shield to inspect images across WhatsApp, Facebook, and Xiaohongshu 100% offline.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 12) {
                            ReplayKitBroadcastPicker(preferredExtension: "com.verishield.ios.broadcast-extension")
                                .frame(width: 56, height: 56)
                                .background(
                                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                                        .fill(Color.orange.opacity(0.16))
                                )
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Tap Broadcast Icon to Start")
                                    .font(.subheadline.weight(.semibold))
                                Text("All frames stay in memory on your iPhone and are never uploaded.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                stepCard(
                    number: "4",
                    title: "Enable Offline SMS Phishing Filter",
                    symbol: "message.badge.filled.fill",
                    tint: .purple,
                    steps: [
                        "Open iOS Settings → Apps → Messages → Unknown & Spam.",
                        "Turn on Filter Unknown Senders and select VeriShield.",
                        "Incoming SMS phishing links (fake bank, parcel, or subsidy URLs) are screened 100% offline."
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

/// Native `RPSystemBroadcastPickerView` wrapper targeting VeriShield's Broadcast Upload Extension.
public struct ReplayKitBroadcastPicker: UIViewRepresentable {
    public let preferredExtension: String

    public init(preferredExtension: String) {
        self.preferredExtension = preferredExtension
    }

    public func makeUIView(context: Context) -> RPSystemBroadcastPickerView {
        let picker = RPSystemBroadcastPickerView(frame: CGRect(x: 0, y: 0, width: 56, height: 56))
        picker.preferredExtension = preferredExtension
        picker.showsMicrophoneButton = false
        return picker
    }

    public func updateUIView(_ uiView: RPSystemBroadcastPickerView, context: Context) {
        uiView.preferredExtension = preferredExtension
    }
}
