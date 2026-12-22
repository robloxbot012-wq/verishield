import Foundation
import IdentityLookup
import VeriShieldKit

/// OS-compliant offline SMS & MMS Phishing Filter (`com.apple.identitylookup.message-filter`).
/// Screens unknown sender SMS/MMS links 100% locally on device with zero external network requests.
public final class MessageFilterExtension: ILMessageFilterExtension, ILMessageFilterQueryHandling {
    private let sharedStore = SharedProtectionStore()

    public func handle(
        _ queryRequest: ILMessageFilterQueryRequest,
        context: ILMessageFilterExtensionContext,
        completion: @escaping (ILMessageFilterQueryResponse) -> Void
    ) {
        let sender = queryRequest.sender ?? ""
        let messageBody = queryRequest.messageBody ?? ""
        let customDomains = sharedStore.loadCustomScamDomains()

        let decision = OfflineProtectionCore.screenSMSOrEmail(
            sender: sender,
            body: messageBody,
            customScamDomains: customDomains
        )

        let response = ILMessageFilterQueryResponse()
        if decision.shouldBlock {
            response.action = .junk
            let localized = sharedStore.loadLocalizedModalStrings()
            var impact = sharedStore.loadImpactSnapshot()
            if decision.action == .blockPhishingWithModal {
                impact.recordPhishingBlocked()
            } else {
                impact.recordLinkBlocked()
            }
            sharedStore.saveImpactSnapshot(impact)
            sharedStore.appendActivityRecord(ActivityRecord(
                source: .smsFilter,
                title: decision.action == .blockPhishingWithModal
                    ? localized.phishingModalTitle
                    : localized.modalTitle,
                summary: decision.plainReason,
                riskLevel: decision.riskLevel,
                action: decision.action,
                confidence: decision.confidence,
                signals: decision.signals,
                targetPreview: String(messageBody.prefix(100)),
                elapsedMS: decision.elapsedMS
            ))
        } else {
            response.action = .allow
        }

        completion(response)
    }
}
