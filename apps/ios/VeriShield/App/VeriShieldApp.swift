import SwiftUI
import VeriShieldKit

@main
struct VeriShieldApp: App {
    @StateObject private var appState = AppState()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootContainerView()
                .environmentObject(appState)
                .environmentObject(appState.authManager)
                .environmentObject(appState.voiceGuardEngine)
                .environment(\.locale, appState.selectedLocale)
                .environment(\.layoutDirection, appState.layoutDirection)
                .task {
                    await NotificationManager.shared.requestAuthorizationIfNeeded()
                }
                .onChange(of: scenePhase) { _, newPhase in
                    if newPhase == .active {
                        appState.refreshDeviceCapabilities()
                        appState.refreshExtensionStatuses()
                    }
                }
                .onOpenURL { url in
                    handleDeepLink(url)
                }
        }
    }

    private func handleDeepLink(_ url: URL) {
        guard url.scheme?.lowercased() == "verishield" else { return }
        if url.host == "voice-guard" {
            appState.toggleVoiceGuard()
        } else if url.host == "refresh" {
            appState.refreshExtensionStatuses()
        }
    }
}

private struct RootContainerView: View {
    @EnvironmentObject private var appState: AppState

    var body: some View {
        ZStack {
            TabView(selection: $appState.selectedTab) {
                ShieldHomeView()
                    .tabItem {
                        Label("Shield", systemImage: "checkmark.shield.fill")
                    }
                    .tag(AppState.RootTab.shield)

                StatisticsView()
                    .tabItem {
                        Label(appState.t(.tabStatistics), systemImage: "chart.bar.fill")
                    }
                    .tag(AppState.RootTab.statistics)

                NavigationStack {
                    SettingsView(isModal: false)
                }
                .tabItem {
                    Label(appState.t(.settingsTitle), systemImage: "gearshape.fill")
                }
                .tag(AppState.RootTab.settings)
            }

            if let pending = appState.pendingStage2Modal {
                Stage2WarningModalView(
                    pending: pending,
                    onTakeMeBack: {
                        HIGHaptics.notifySuccess()
                        appState.pendingStage2Modal = nil
                    },
                    onAcknowledgeContinue: {
                        HIGHaptics.impactMedium()
                        appState.pendingStage2Modal = nil
                    }
                )
                .transition(.opacity.combined(with: .scale(scale: 0.98)))
                .zIndex(100)
            }
        }
        .animation(.easeInOut(duration: 0.2), value: appState.pendingStage2Modal)
    }
}
