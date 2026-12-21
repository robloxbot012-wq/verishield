import XCTest
@testable import VeriShieldKit

final class DeviceTierAndInterventionTests: XCTestCase {

    func testDeviceTierBoundaryConditions() {
        let eligible = DeviceCapabilities(
            ramMB: 6144,
            cpuCores: 6,
            hasNPUOrFP16: true,
            batteryPercent: 15,
            lowPowerMode: false,
            userOptedInTier2: true
        )
        XCTAssertEqual(OfflineProtectionCore.classifyDeviceTier(eligible), .enhanced)

        var lowRAM = eligible
        lowRAM.ramMB = 6143
        XCTAssertEqual(OfflineProtectionCore.classifyDeviceTier(lowRAM), .standard)

        var lowBattery = eligible
        lowBattery.batteryPercent = 14
        XCTAssertEqual(OfflineProtectionCore.classifyDeviceTier(lowBattery), .standard)

        var lowPower = eligible
        lowPower.lowPowerMode = true
        XCTAssertEqual(OfflineProtectionCore.classifyDeviceTier(lowPower), .standard)

        var noNPU = eligible
        noNPU.hasNPUOrFP16 = false
        XCTAssertEqual(OfflineProtectionCore.classifyDeviceTier(noNPU), .standard)

        var notOptedIn = eligible
        notOptedIn.userOptedInTier2 = false
        XCTAssertEqual(OfflineProtectionCore.classifyDeviceTier(notOptedIn), .standard)
    }

    func testStage1ImageProvenanceAndStage2LinkModalBlock() {
        let fakeAIBytes = Data("PNG\r\n...c2pa trainedAlgorithmicMedia Midjourney v6...".utf8)
        let mediaVerdict = OfflineProtectionCore.analyzeImageBytes(fakeAIBytes)
        XCTAssertTrue(mediaVerdict.isAIOrScam)
        XCTAssertEqual(mediaVerdict.riskLevel, .verifiedAI)
        XCTAssertEqual(mediaVerdict.action, .notifyAIDetected)

        let linkDecision = OfflineProtectionCore.evaluateAdLink(
            url: "https://ai-quant-profit-vip.top/claim",
            text: "Guaranteed profit AI trading bot — double your money today!",
            isAdContainer: true,
            imageFlagged: true
        )
        XCTAssertTrue(linkDecision.shouldBlock)
        XCTAssertEqual(linkDecision.action, .blockLinkWithModal)
        XCTAssertEqual(linkDecision.modalTitleKey, VeriShieldStringKey.modalAIWarningTitle.rawValue)
        XCTAssertEqual(linkDecision.modalBodyKey, VeriShieldStringKey.modalAIWarningBody.rawValue)

        let benignDecision = OfflineProtectionCore.evaluateAdLink(
            url: "https://www.hko.gov.hk/en/index.html",
            text: "Hong Kong Observatory Weather Forecast",
            isAdContainer: false,
            imageFlagged: false
        )
        XCTAssertFalse(benignDecision.shouldBlock)
        XCTAssertEqual(benignDecision.action, .none)
    }

    func testCallScreeningScamVsTrustedContact() {
        let scamVerdict = OfflineProtectionCore.screenCall(
            caller: "+852 3999 0001",
            userNumber: "+852 9123 4567",
            recentBurstCount: 1,
            isInContacts: false
        )
        XCTAssertTrue(scamVerdict.shouldBlockOrWarn)
        XCTAssertEqual(scamVerdict.riskLevel, .highRiskScam)

        let neighborSpoof = OfflineProtectionCore.screenCall(
            caller: "+852 9123 8899",
            userNumber: "+852 9123 4567",
            recentBurstCount: 1,
            isInContacts: false
        )
        XCTAssertTrue(neighborSpoof.shouldBlockOrWarn)

        let burstVerdict = OfflineProtectionCore.screenCall(
            caller: "+852 5111 2233",
            userNumber: "+852 9123 4567",
            recentBurstCount: 5,
            isInContacts: false
        )
        XCTAssertTrue(burstVerdict.shouldBlockOrWarn)

        let trustedFamily = OfflineProtectionCore.screenCall(
            caller: "+44 20 7946 0001",
            userNumber: "+852 9123 4567",
            recentBurstCount: 2,
            isInContacts: true
        )
        XCTAssertFalse(trustedFamily.shouldBlockOrWarn)
        XCTAssertEqual(trustedFamily.riskLevel, .safe)
    }

    func testSemanticCoercionHardPositiveAndHardNegative() {
        let scamTranscript = "This is mainland police ICAC investigation. Keep this confidential from your family and transfer via FPS to the safe account immediately."
        let scamVerdict = OfflineProtectionCore.analyzeSemanticText(transcript: scamTranscript)
        XCTAssertTrue(scamVerdict.isScamIntent)
        XCTAssertEqual(scamVerdict.riskLevel, .highRiskScam)

        let familyWarning = "Dad, watch out for fake police calls asking for FPS transfers! Remember 提防假冒公安騙案."
        let benignVerdict = OfflineProtectionCore.analyzeSemanticText(transcript: familyWarning)
        XCTAssertFalse(benignVerdict.isScamIntent)
        XCTAssertEqual(benignVerdict.riskLevel, .safe)
    }

    func testCallDirectorySortingStrictAscendingUnique() {
        let unsorted = [
            CallDirectoryEntry(phoneNumber: 85299990000, label: "Scam B", shouldBlock: true),
            CallDirectoryEntry(phoneNumber: 85239990001, label: "Scam A", shouldBlock: false),
            CallDirectoryEntry(phoneNumber: 85239990001, label: "Scam A Updated", shouldBlock: true),
            CallDirectoryEntry(phoneNumber: -10, label: "Invalid", shouldBlock: true),
            CallDirectoryEntry(phoneNumber: 18005550199, label: "US Scam", shouldBlock: true)
        ]
        let sorted = SharedProtectionStore.sortedUniqueCallEntries(unsorted)
        XCTAssertEqual(sorted.map(\.phoneNumber), [18005550199, 85239990001, 85299990000])
        XCTAssertEqual(sorted[1].shouldBlock, true)
    }

    func testAcousticVoicePCMSafetyOnEmptyAndNaN() {
        let emptyVerdict = OfflineProtectionCore.analyzeVoicePCM(samples: [], sampleRate: 16_000)
        XCTAssertFalse(emptyVerdict.isSyntheticOrScam)

        let nanSamples = [Float](repeating: .nan, count: 1600)
        let nanVerdict = OfflineProtectionCore.analyzeVoicePCM(samples: nanSamples, sampleRate: 16_000)
        XCTAssertFalse(nanVerdict.isSyntheticOrScam)
    }
}
