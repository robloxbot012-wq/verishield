import Foundation
import IdentityLookup
import VeriShieldKit

/// iOS 18 Live Caller ID Lookup Extension (`com.apple.live-lookup`) backed by the shared
/// App Group threat store and optional partner Private Information Retrieval (PIR) endpoint.
@available(iOS 18.0, *)
@main
struct LiveCallerIDHandler: LiveCallerIDLookupProtocol {

    /// Supplies privacy-preserving PIR service configuration from the shared App Group store.
    /// Defaults to a non-tracking local configuration when no partner PIR endpoint is provisioned;
    /// offline baseline call protection continues seamlessly via CallKit Call Directory.
    var context: LiveCallerIDLookupExtensionContext {
        let store = SharedProtectionStore()
        let serviceURLString = store.liveCallerIDServiceURLString ?? "https://pir.verishield.local/lookup"
        let issuerURLString = store.liveCallerIDTokenIssuerURLString ?? "https://pir.verishield.local/issuer"

        let serviceURL = URL(string: serviceURLString) ?? URL(string: "https://pir.verishield.local/lookup")!
        let tokenIssuerURL = URL(string: issuerURLString) ?? URL(string: "https://pir.verishield.local/issuer")!

        let partnerTokenPayload = store.loadPartnerPass()?.partnerID ?? "verishield-offline-consumer"
        let userTierToken = Data(partnerTokenPayload.utf8)

        return LiveCallerIDLookupExtensionContext(
            serviceURL: serviceURL,
            tokenIssuerURL: tokenIssuerURL,
            userTierToken: userTierToken
        )
    }
}

/// Offline pre-ring caller evaluator backed by App Group threat records and `VeriShieldBridge`.
public enum OfflineLiveCallerEvaluator {
    public static func evaluateIncomingCaller(
        callerNumber: String,
        userNumber: String,
        recentBurstCount: UInt32 = 1,
        isInContacts: Bool = false
    ) -> CallScreenVerdict {
        let store = SharedProtectionStore()
        let extraNumbers = Set(store.loadAllCallDirectoryEntries().map { "+\($0.phoneNumber)" })
        return VeriShieldBridge.screenCall(
            caller: callerNumber,
            userNumber: userNumber,
            recentBurstCount: recentBurstCount,
            isInContacts: isInContacts,
            extraScamPhones: extraNumbers
        )
    }
}
