import Foundation
import UserNotifications
import VeriShieldKit

/// Dispatches Stage-1 visual + haptic local notifications strictly offline.
/// Zero spoken speech synthesis is ever imported or invoked.
public final class NotificationManager: @unchecked Sendable {
    public static let shared = NotificationManager()

    private init() {}

    public func requestAuthorizationIfNeeded() async {
        let center = UNUserNotificationCenter.current()
        _ = try? await center.requestAuthorization(options: [.alert, .sound, .badge])
    }

    public func postStage1AIDetectedAlert(
        localized: LocalizedModalStrings,
        detail: String? = nil
    ) {
        let content = UNMutableNotificationContent()
        content.title = localized.notifAIDetectedTitle
        content.body = detail.map { "\(localized.notifAIDetectedBody) (\($0))" } ?? localized.notifAIDetectedBody
        content.sound = .default
        content.interruptionLevel = .timeSensitive

        let request = UNNotificationRequest(
            identifier: "verishield.stage1.ai.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }

    public func postVoiceScamAlert(
        localized: LocalizedModalStrings,
        confidencePercent: Int
    ) {
        let content = UNMutableNotificationContent()
        content.title = localized.notifVoiceScamTitle
        content.body = "\(localized.notifVoiceScamBody) (\(confidencePercent)%)"
        content.sound = .default
        content.interruptionLevel = .timeSensitive

        let request = UNNotificationRequest(
            identifier: "verishield.voice.alert.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }
}
