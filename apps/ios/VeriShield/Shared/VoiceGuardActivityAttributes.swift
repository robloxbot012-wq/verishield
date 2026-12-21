import ActivityKit
import Foundation

/// Shared ActivityKit attributes rendered on Lock Screen, StandBy, and Dynamic Island
/// during live offline Voice Guard monitoring.
public struct VoiceGuardActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable {
        public var statusTitle: String
        public var riskLevelRaw: String
        public var confidencePercent: Int
        public var detailText: String
        public var isWarningActive: Bool
        public var isOfflineVerified: Bool
        public var updatedAt: Date

        public init(
            statusTitle: String,
            riskLevelRaw: String,
            confidencePercent: Int,
            detailText: String,
            isWarningActive: Bool,
            isOfflineVerified: Bool = true,
            updatedAt: Date = Date()
        ) {
            self.statusTitle = statusTitle
            self.riskLevelRaw = riskLevelRaw
            self.confidencePercent = confidencePercent
            self.detailText = detailText
            self.isWarningActive = isWarningActive
            self.isOfflineVerified = isOfflineVerified
            self.updatedAt = updatedAt
        }
    }

    public var sessionLabel: String
    public var startedAt: Date
    public var isRTL: Bool

    public init(sessionLabel: String, startedAt: Date = Date(), isRTL: Bool = false) {
        self.sessionLabel = sessionLabel
        self.startedAt = startedAt
        self.isRTL = isRTL
    }
}
