import XCTest
#if canImport(CryptoKit)
import CryptoKit
#endif
@testable import VeriShieldKit

final class PartnerAndLanguageTests: XCTestCase {

    func testPartnerQRVerificationWithEd25519AndTamperRejection() throws {
        #if canImport(CryptoKit)
        let privateKey = Curve25519.Signing.PrivateKey()
        let publicKeyBytes = privateKey.publicKey.rawRepresentation

        let payloadJSON = """
        {
          "partner_id": "hsbc-hk-antiscam",
          "partner_name": "HSBC Hong Kong",
          "tier_badge": "bank_retail",
          "region": "HK",
          "issued_at": 1700000000,
          "expires_at": 1900000000,
          "feed_channel": "hk-banking-v1"
        }
        """
        let payloadB64 = PKCEHelper.base64URLEncode(Data(payloadJSON.utf8))
        let message = Data("\(OfflineProtectionCore.partnerQRPrefix).\(payloadB64)".utf8)
        let signature = try privateKey.signature(for: message)
        let sigB64 = PKCEHelper.base64URLEncode(signature)
        let qrString = "\(OfflineProtectionCore.partnerQRPrefix).\(payloadB64).\(sigB64)"

        let pass = OfflineProtectionCore.verifyPartnerQR(
            qrString,
            trustedPublicKeyBytes: publicKeyBytes,
            nowUnix: 1_760_000_000
        )
        XCTAssertNotNil(pass)
        XCTAssertEqual(pass?.partnerID, "hsbc-hk-antiscam")
        XCTAssertEqual(pass?.partnerName, "HSBC Hong Kong")
        XCTAssertEqual(pass?.verified, true)
        XCTAssertEqual(pass?.isActive(at: 1_760_000_000), true)

        // Expired timestamp marks pass inactive.
        let expiredPass = OfflineProtectionCore.verifyPartnerQR(
            qrString,
            trustedPublicKeyBytes: publicKeyBytes,
            nowUnix: 1_950_000_000
        )
        XCTAssertEqual(expiredPass?.verified, false)

        // Tampered payload must be rejected by Ed25519 verification.
        let tamperedPayloadB64 = PKCEHelper.base64URLEncode(Data(payloadJSON.replacingOccurrences(of: "HSBC Hong Kong", with: "Fake Bank").utf8))
        let tamperedQR = "\(OfflineProtectionCore.partnerQRPrefix).\(tamperedPayloadB64).\(sigB64)"
        XCTAssertNil(OfflineProtectionCore.verifyPartnerQR(tamperedQR, trustedPublicKeyBytes: publicKeyBytes, nowUnix: 1_760_000_000))

        // Forged 64-byte signature must be rejected against default pinned Ed25519 root key.
        let forgedSigB64 = PKCEHelper.base64URLEncode(Data(repeating: 0xAA, count: 64))
        let forgedQR = "\(OfflineProtectionCore.partnerQRPrefix).\(payloadB64).\(forgedSigB64)"
        XCTAssertNil(OfflineProtectionCore.verifyPartnerQR(forgedQR, nowUnix: 1_760_000_000))
        #endif
    }

    func testThreatFeedMonotonicAntiRollback() throws {
        var domains = OfflineProtectionCore.embeddedScamDomains
        var phoneHashes: Set<String> = []
        var aiPHashes: Set<String> = []

        let v2Delta = ThreatFeedDelta(
            version: 2,
            channel: "hk-banking-v1",
            issuedAt: 1_750_000_000,
            expiresAt: 1_900_000_000,
            scamPhoneHashes: ["abcd1234"],
            scamDomains: ["new-fake-fps-hk.xyz"],
            aiPerceptualHashes: ["ffeeddccbbaa9988"]
        )
        let v2Data = try JSONEncoder().encode(v2Delta)
        let report = try OfflineProtectionCore.applyThreatFeedDelta(
            data: v2Data,
            currentVersion: 1,
            domains: &domains,
            phoneHashes: &phoneHashes,
            aiPHashes: &aiPHashes,
            nowUnix: 1_760_000_000
        )
        XCTAssertEqual(report.previousVersion, 1)
        XCTAssertEqual(report.newVersion, 2)
        XCTAssertEqual(report.addedDomains, 1)
        XCTAssertTrue(domains.contains("new-fake-fps-hk.xyz"))

        // Replaying version 2 or rolling back to version 1 must fail.
        XCTAssertThrowsError(try OfflineProtectionCore.applyThreatFeedDelta(
            data: v2Data,
            currentVersion: 2,
            domains: &domains,
            phoneHashes: &phoneHashes,
            aiPHashes: &aiPHashes,
            nowUnix: 1_760_000_000
        )) { error in
            XCTAssertEqual(error as? OfflineProtectionCore.ThreatFeedError, .rollbackRejected(current: 2, incoming: 2))
        }
    }

    func testImpactMetricsGrantSavingsAndZeroPIIExport() throws {
        var impact = ImpactMetricsSnapshot(cohortRegion: "HK", partnerID: "hkcss-elderly-centers")
        impact.recordAIFlagged()
        impact.recordLinkBlocked()
        impact.recordPhishingBlocked()
        impact.recordCallScreened(wasScamBlocked: true)
        impact.recordCallScreened(wasScamBlocked: false)

        XCTAssertEqual(impact.aiItemsFlagged, 1)
        XCTAssertEqual(impact.aiLinksBlocked, 1)
        XCTAssertEqual(impact.phishingSitesBlocked, 1)
        XCTAssertEqual(impact.callsScreened, 2)
        XCTAssertEqual(impact.scamCallsBlocked, 1)
        XCTAssertEqual(impact.estimatedHKDSaved, 20_500)

        let exported = impact.exportGrantJSON()
        let decoded = try JSONDecoder().decode(ImpactMetricsSnapshot.self, from: Data(exported.utf8))
        XCTAssertEqual(decoded, impact)
        XCTAssertTrue(exported.contains("estimated_hkd_saved"))
        XCTAssertTrue(exported.contains("phishing_sites_blocked"))
        XCTAssertTrue(exported.contains("20500"))
    }

    func testBundled125LanguageCatalogAndRTLMetadata() throws {
        // Resolve apps/ios/VeriShield/Resources/languages.json relative to this test file.
        let testFileURL = URL(fileURLWithPath: #filePath)
        let iosRootURL = testFileURL
            .deletingLastPathComponent() // VeriShieldKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // apps/ios
        let languagesURL = iosRootURL
            .appendingPathComponent("VeriShield")
            .appendingPathComponent("Resources")
            .appendingPathComponent("languages.json")

        let data = try Data(contentsOf: languagesURL)
        let catalog = try LanguageCatalog.load(from: data)

        XCTAssertEqual(VeriShieldStringKey.allCases.count, 36)
        XCTAssertGreaterThanOrEqual(catalog.languages.count, 125)
        XCTAssertTrue(catalog.isRTL(languageCode: "ar"))
        XCTAssertTrue(catalog.isRTL(languageCode: "he"))
        XCTAssertTrue(catalog.isRTL(languageCode: "ur"))
        XCTAssertTrue(catalog.isRTL(languageCode: "fa"))
        XCTAssertFalse(catalog.isRTL(languageCode: "en"))
        XCTAssertFalse(catalog.isRTL(languageCode: "zh-HK"))

        // Verify all 36 canonical keys exist and are non-empty across all 125 languages.
        for lang in catalog.languages {
            for key in VeriShieldStringKey.allCases {
                let value = lang.strings[key.rawValue]
                XCTAssertNotNil(value, "Missing key \(key.rawValue) in \(lang.code)")
                XCTAssertFalse((value ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty key \(key.rawValue) in \(lang.code)")
            }
        }

        // Verify localized modal strings include both AI and phishing warning keys.
        let enModal = catalog.modalStrings(for: "en")
        XCTAssertFalse(enModal.phishingModalTitle.isEmpty)
        XCTAssertFalse(enModal.phishingModalBody.isEmpty)
        XCTAssertNotEqual(enModal.phishingModalBody, enModal.modalBody)

        // Verify searchable picker filtering by native and English names.
        let cantoneseHits = catalog.search(query: "香港")
        XCTAssertTrue(cantoneseHits.contains { $0.code == "zh-HK" })
        let arabicHits = catalog.search(query: "Arabic")
        XCTAssertTrue(arabicHits.contains { $0.code == "ar" && $0.rtl })
    }
}
