import Foundation
import VeriShieldKit

#if VERISHIELD_FFI_LINKED
import VeriShieldFFI
#endif

/// Unified 100% offline bridge between SwiftUI/Extensions and the Rust `verishield-ffi` C-ABI.
///
/// When `VeriShieldCore.xcframework` is built via `scripts/build-xcframework.sh` and linked with
/// `-DVERISHIELD_FFI_LINKED`, calls route directly into the Rust static library. Otherwise,
/// calls execute the contract-equivalent pure-Swift `OfflineProtectionCore` fallback so unsigned
/// XcodeGen CI Simulator builds succeed cleanly without external artifacts.
public enum VeriShieldBridge {

    /// Indicates whether the compiled binary is actively calling into Rust `verishield-ffi`.
    public static var isNativeRustLinked: Bool {
        #if VERISHIELD_FFI_LINKED
        return true
        #else
        return false
        #endif
    }

    // MARK: - Media & Frame Forensics

    public static func analyzeImageBytes(_ data: Data) -> MediaVerdict {
        #if VERISHIELD_FFI_LINKED
        let jsonString: String? = data.withUnsafeBytes { rawBuffer in
            let ptr = rawBuffer.bindMemory(to: UInt8.self).baseAddress
            return consumeCString(verishield_analyze_image_bytes(ptr, data.count))
        }
        if let jsonString, let verdict = OfflineProtectionCore.decodeJSON(MediaVerdict.self, from: jsonString) {
            return verdict
        }
        #endif
        return OfflineProtectionCore.analyzeImageBytes(data)
    }

    public static func analyzeRgbaFrame(_ rgba: Data, width: UInt32, height: UInt32) -> MediaVerdict {
        #if VERISHIELD_FFI_LINKED
        let jsonString: String? = rgba.withUnsafeBytes { rawBuffer in
            let ptr = rawBuffer.bindMemory(to: UInt8.self).baseAddress
            return consumeCString(verishield_analyze_rgba_frame(ptr, rgba.count, width, height))
        }
        if let jsonString, let verdict = OfflineProtectionCore.decodeJSON(MediaVerdict.self, from: jsonString) {
            return verdict
        }
        #endif
        return OfflineProtectionCore.analyzeRGBAFrame(rgba, width: width, height: height)
    }

    // MARK: - Stage-2 Ad & Link Tap Interception

    public static func evaluateAdLink(
        url: String,
        text: String,
        isAdContainer: Bool,
        imageFlagged: Bool,
        customScamDomains: Set<String> = []
    ) -> LinkInterceptDecision {
        #if VERISHIELD_FFI_LINKED
        let jsonString: String? = url.withCString { urlPtr in
            text.withCString { textPtr in
                consumeCString(verishield_evaluate_ad_link(urlPtr, textPtr, isAdContainer, imageFlagged))
            }
        }
        if let jsonString, let decision = OfflineProtectionCore.decodeJSON(LinkInterceptDecision.self, from: jsonString) {
            return decision
        }
        #endif
        return OfflineProtectionCore.evaluateAdLink(
            url: url,
            text: text,
            isAdContainer: isAdContainer,
            imageFlagged: imageFlagged,
            customScamDomains: customScamDomains
        )
    }

    // MARK: - Pre-Ring Call Screening & Voice Guard

    public static func screenCall(
        caller: String,
        userNumber: String,
        recentBurstCount: UInt32,
        isInContacts: Bool,
        extraScamPhones: Set<String> = []
    ) -> CallScreenVerdict {
        #if VERISHIELD_FFI_LINKED
        let jsonString: String? = caller.withCString { callerPtr in
            userNumber.withCString { userPtr in
                consumeCString(verishield_screen_call(callerPtr, userPtr, recentBurstCount, isInContacts))
            }
        }
        if let jsonString, let verdict = OfflineProtectionCore.decodeJSON(CallScreenVerdict.self, from: jsonString) {
            return verdict
        }
        #endif
        return OfflineProtectionCore.screenCall(
            caller: caller,
            userNumber: userNumber,
            recentBurstCount: recentBurstCount,
            isInContacts: isInContacts,
            extraScamPhones: extraScamPhones
        )
    }

    public static func analyzeVoicePcm(samples: [Float], sampleRate: UInt32) -> VoiceVerdict {
        #if VERISHIELD_FFI_LINKED
        let jsonString: String? = samples.withUnsafeBufferPointer { buffer in
            consumeCString(verishield_analyze_voice_pcm(buffer.baseAddress, buffer.count, sampleRate))
        }
        if let jsonString, let verdict = OfflineProtectionCore.decodeJSON(VoiceVerdict.self, from: jsonString) {
            return verdict
        }
        #endif
        return OfflineProtectionCore.analyzeVoicePCM(samples: samples, sampleRate: sampleRate)
    }

    // MARK: - Semantic Coercion Analysis

    public static func analyzeSemanticText(
        transcript: String,
        capabilities: DeviceCapabilities,
        modelReady: Bool = false
    ) -> SemanticVerdict {
        #if VERISHIELD_FFI_LINKED
        let jsonString: String? = transcript.withCString { textPtr in
            consumeCString(verishield_analyze_semantic_text(textPtr, capabilities.ramMB, capabilities.hasNPUOrFP16))
        }
        if let jsonString, let verdict = OfflineProtectionCore.decodeJSON(SemanticVerdict.self, from: jsonString) {
            return verdict
        }
        #endif
        return OfflineProtectionCore.analyzeSemanticText(
            transcript: transcript,
            capabilities: capabilities,
            modelReady: modelReady
        )
    }

    // MARK: - Offline Partner QR & Localized Modal Strings

    public static func verifyPartnerQR(_ qrString: String) -> PartnerPass? {
        #if VERISHIELD_FFI_LINKED
        guard let jsonString = qrString.withCString({ qrPtr in
            consumeCString(verishield_verify_partner_qr(qrPtr))
        }),
              let pass = OfflineProtectionCore.decodeJSON(PartnerPass.self, from: jsonString),
              pass.verified else {
            return nil
        }
        return pass
        #else
        guard let pass = OfflineProtectionCore.verifyPartnerQR(
            qrString,
            trustedPublicKeyBytes: OfflineProtectionCore.defaultPartnerRootPublicKey
        ),
              pass.verified else {
            return nil
        }
        return pass
        #endif
    }

    public static func getLocalizedModal(languageCode: String, catalog: LanguageCatalog? = nil) -> LocalizedModalStrings {
        #if VERISHIELD_FFI_LINKED
        let jsonString: String? = languageCode.withCString { langPtr in
            consumeCString(verishield_get_localized_modal(langPtr))
        }
        if let jsonString, let localized = OfflineProtectionCore.decodeJSON(LocalizedModalStrings.self, from: jsonString) {
            return localized
        }
        #endif
        if let catalog {
            return catalog.modalStrings(for: languageCode)
        }
        return SharedProtectionStore().loadLocalizedModalStrings()
    }

    // MARK: - Private C-String Lifetime Helper

    #if VERISHIELD_FFI_LINKED
    private static func consumeCString(_ rawPtr: UnsafeMutablePointer<CChar>?) -> String? {
        guard let rawPtr else { return nil }
        defer { verishield_string_free(rawPtr) }
        return String(cString: rawPtr)
    }
    #endif
}
