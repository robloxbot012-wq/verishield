import CoreImage
import CoreMedia
import CoreVideo
import Foundation
import ReplayKit
import UserNotifications
import VeriShieldKit

/// ReplayKit Broadcast Upload Extension inspecting screen frames 100% offline.
///
/// Throttles `CMSampleBuffer` video frames, downscales to a compact 256×256 RGBA buffer
/// (~256 KB, staying well below ReplayKit's 50 MB extension cap), calls
/// `VeriShieldBridge.analyzeRgbaFrame`, and dispatches Stage-1 visual + haptic notifications
/// (ZERO spoken speech synthesis).
public final class SampleHandler: RPBroadcastSampleHandler {

    private let sharedStore = SharedProtectionStore()
    private let ciContext = CIContext(options: [.useSoftwareRenderer: false, .cacheIntermediates: false])
    private let targetDimension: Int = 256
    private let frameIntervalSeconds: TimeInterval = 1.5
    private let notificationCooldownSeconds: TimeInterval = 8.0

    private var lastAnalyzedTimestamp: TimeInterval = 0
    private var lastNotificationTimestamp: TimeInterval = 0
    private var rgbaScratch: [UInt8] = [UInt8](repeating: 0, count: 256 * 256 * 4)

    public override func broadcastStarted(withSetupInfo setupInfo: [String: NSObject]?) {
        lastAnalyzedTimestamp = 0
        lastNotificationTimestamp = 0
    }

    public override func broadcastPaused() {
        // No network teardown needed — strictly local processing.
    }

    public override func broadcastResumed() {
        lastAnalyzedTimestamp = 0
    }

    public override func broadcastFinished() {
        // Release scratch state cleanly when broadcast ends.
    }

    public override func processSampleBuffer(
        _ sampleBuffer: CMSampleBuffer,
        with sampleBufferType: RPSampleBufferType
    ) {
        guard sampleBufferType == .video else { return }

        let now = Date().timeIntervalSinceReferenceDate
        guard now - lastAnalyzedTimestamp >= frameIntervalSeconds else { return }
        lastAnalyzedTimestamp = now

        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        guard extractScaledRGBA(from: pixelBuffer) else { return }

        let rgbaData = Data(rgbaScratch)
        let verdict = VeriShieldBridge.analyzeRgbaFrame(
            rgbaData,
            width: UInt32(targetDimension),
            height: UInt32(targetDimension)
        )

        guard verdict.isAIOrScam else { return }

        var impact = sharedStore.loadImpactSnapshot()
        impact.recordAIFlagged()
        sharedStore.saveImpactSnapshot(impact)

        let localized = sharedStore.loadLocalizedModalStrings()
        sharedStore.appendActivityRecord(ActivityRecord(
            source: .screenBroadcast,
            title: localized.notifAIDetectedTitle,
            summary: verdict.plainReason,
            riskLevel: verdict.riskLevel,
            action: verdict.action,
            confidence: verdict.confidence,
            signals: verdict.signals,
            elapsedMS: verdict.elapsedMS
        ))

        if now - lastNotificationTimestamp >= notificationCooldownSeconds {
            lastNotificationTimestamp = now
            postStage1LocalNotification(localized: localized, reason: verdict.plainReason)
        }
    }

    // MARK: - Compact 256×256 RGBA Extraction

    private func extractScaledRGBA(from pixelBuffer: CVPixelBuffer) -> Bool {
        let srcWidth = CVPixelBufferGetWidth(pixelBuffer)
        let srcHeight = CVPixelBufferGetHeight(pixelBuffer)
        guard srcWidth > 0, srcHeight > 0 else { return false }

        let ciImage = CIImage(cvPixelBuffer: pixelBuffer)
        let scaleX = CGFloat(targetDimension) / CGFloat(srcWidth)
        let scaleY = CGFloat(targetDimension) / CGFloat(srcHeight)
        let scaled = ciImage.transformed(by: CGAffineTransform(scaleX: scaleX, y: scaleY))
        let bounds = CGRect(x: 0, y: 0, width: targetDimension, height: targetDimension)

        let bytesPerRow = targetDimension * 4
        let colorSpace = CGColorSpaceCreateDeviceRGB()

        return rgbaScratch.withUnsafeMutableBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return false }
            ciContext.render(
                scaled,
                toBitmap: baseAddress,
                rowBytes: bytesPerRow,
                bounds: bounds,
                format: .RGBA8,
                colorSpace: colorSpace
            )
            return true
        }
    }

    // MARK: - Visual + Haptic Local Notification (ZERO TTS)

    private func postStage1LocalNotification(localized: LocalizedModalStrings, reason: String) {
        let content = UNMutableNotificationContent()
        content.title = localized.notifAIDetectedTitle
        content.body = "\(localized.notifAIDetectedBody) (\(reason))"
        content.sound = .default
        content.interruptionLevel = .timeSensitive

        let request = UNNotificationRequest(
            identifier: "verishield.broadcast.stage1.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }
}
