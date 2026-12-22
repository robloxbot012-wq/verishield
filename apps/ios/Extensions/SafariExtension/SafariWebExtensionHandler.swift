import Foundation
import SafariServices
import VeriShieldKit

/// Native Safari Web Extension messaging handler bridging MV3 scripts to offline `VeriShieldBridge`.
/// Zero network sockets — all image, ad, and link inspections run strictly locally on device.
public final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {

    private let sharedStore = SharedProtectionStore()

    public func beginRequest(with context: NSExtensionContext) {
        let request = context.inputItems.first as? NSExtensionItem
        let message = request?.userInfo?[SFExtensionMessageKey] as? [String: Any] ?? [:]
        let action = (message["type"] as? String) ?? "getLocalizedStrings"

        let payload: [String: Any]
        switch action {
        case "analyzeImage":
            payload = handleAnalyzeImage(message)
        case "evaluateAdLink":
            payload = handleEvaluateAdLink(message)
        case "getLocalizedStrings":
            payload = [
                "ok": true,
                "offline": true,
                "localized": localizedPayload()
            ]
        default:
            payload = [
                "ok": true,
                "offline": true,
                "localized": localizedPayload()
            ]
        }

        let response = NSExtensionItem()
        response.userInfo = [SFExtensionMessageKey: payload]
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }

    private func handleAnalyzeImage(_ message: [String: Any]) -> [String: Any] {
        let base64 = (message["imageBase64"] as? String) ?? ""
        let hintText = (message["altText"] as? String) ?? ""
        let rawData = Data(base64Encoded: base64) ?? Data(hintText.utf8)

        let verdict = VeriShieldBridge.analyzeImageBytes(rawData)
        if verdict.isAIOrScam {
            var impact = sharedStore.loadImpactSnapshot()
            impact.recordAIFlagged()
            sharedStore.saveImpactSnapshot(impact)
            sharedStore.appendActivityRecord(ActivityRecord(
                source: .safariShield,
                title: sharedStore.loadLocalizedModalStrings().notifAIDetectedTitle,
                summary: verdict.plainReason,
                riskLevel: verdict.riskLevel,
                action: verdict.action,
                confidence: verdict.confidence,
                signals: verdict.signals,
                targetPreview: message["pageUrl"] as? String,
                elapsedMS: verdict.elapsedMS
            ))
        }

        return [
            "is_ai_or_scam": verdict.isAIOrScam,
            "risk_level": verdict.riskLevel.rawValue,
            "action": verdict.action.rawValue,
            "confidence": verdict.confidence,
            "plain_reason": verdict.plainReason,
            "elapsed_ms": verdict.elapsedMS,
            "localized": localizedPayload()
        ]
    }

    private func handleEvaluateAdLink(_ message: [String: Any]) -> [String: Any] {
        let url = (message["url"] as? String) ?? ""
        let text = (message["text"] as? String) ?? ""
        let isAdContainer = (message["isAdContainer"] as? Bool) ?? false
        let imageFlagged = (message["imageFlagged"] as? Bool) ?? false

        let decision = VeriShieldBridge.evaluateAdLink(
            url: url,
            text: text,
            isAdContainer: isAdContainer,
            imageFlagged: imageFlagged,
            customScamDomains: sharedStore.loadCustomScamDomains()
        )

        if decision.shouldBlock {
            let localized = sharedStore.loadLocalizedModalStrings()
            var impact = sharedStore.loadImpactSnapshot()
            let isPhishing = decision.action == .blockPhishingWithModal
            if isPhishing {
                impact.recordPhishingBlocked()
            } else {
                impact.recordLinkBlocked()
            }
            sharedStore.saveImpactSnapshot(impact)
            sharedStore.appendActivityRecord(ActivityRecord(
                source: .safariShield,
                title: isPhishing ? localized.phishingModalTitle : localized.modalTitle,
                summary: decision.plainReason,
                riskLevel: decision.riskLevel,
                action: decision.action,
                confidence: decision.confidence,
                signals: decision.signals,
                targetPreview: url,
                elapsedMS: decision.elapsedMS
            ))
        }

        return [
            "should_block": decision.shouldBlock,
            "risk_level": decision.riskLevel.rawValue,
            "action": decision.action.rawValue,
            "modal_title_key": decision.modalTitleKey,
            "modal_body_key": decision.modalBodyKey,
            "confidence": decision.confidence,
            "plain_reason": decision.plainReason,
            "elapsed_ms": decision.elapsedMS,
            "localized": localizedPayload()
        ]
    }

    private func localizedPayload() -> [String: Any] {
        let lang = sharedStore.activeLanguageCode
        let strings = VeriShieldBridge.getLocalizedModal(languageCode: lang)
        return [
            "language_code": strings.languageCode,
            "rtl": strings.rtl,
            "notif_ai_detected_title": strings.notifAIDetectedTitle,
            "notif_ai_detected_body": strings.notifAIDetectedBody,
            "modal_ai_warning_title": strings.modalTitle,
            "modal_ai_warning_body": strings.modalBody,
            "modal_phishing_warning_title": strings.phishingModalTitle,
            "modal_phishing_warning_body": strings.phishingModalBody,
            "modal_take_me_back": strings.takeMeBack,
            "modal_acknowledge_continue": strings.acknowledgeContinue
        ]
    }
}
