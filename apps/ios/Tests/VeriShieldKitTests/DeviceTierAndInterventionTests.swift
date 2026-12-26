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

    func testAutoVsManualEngineSelectionMode() {
        let flagship = DeviceCapabilities(
            ramMB: 8192,
            cpuCores: 6,
            hasNPUOrFP16: true,
            batteryPercent: 80,
            lowPowerMode: false,
            userOptedInTier2: false
        )
        let entryLevel = DeviceCapabilities(
            ramMB: 4096,
            cpuCores: 6,
            hasNPUOrFP16: true,
            batteryPercent: 80,
            lowPowerMode: false,
            userOptedInTier2: false
        )

        // Auto Mode selects Tier 2 on >= 6 GB RAM + NPU, Tier 1 on < 6 GB RAM.
        XCTAssertEqual(OfflineProtectionCore.resolveDeviceTier(capabilities: flagship, mode: .auto), .enhanced)
        XCTAssertEqual(OfflineProtectionCore.resolveDeviceTier(capabilities: entryLevel, mode: .auto), .standard)

        // Manual Tier 1 forces Tier 1 even on flagship hardware.
        XCTAssertEqual(OfflineProtectionCore.resolveDeviceTier(capabilities: flagship, mode: .manualTier1), .standard)

        // Manual Tier 2 overrides hardware RAM threshold when battery & power allow.
        XCTAssertEqual(OfflineProtectionCore.resolveDeviceTier(capabilities: entryLevel, mode: .manualTier2), .enhanced)

        // Low Power Mode forces Tier 1 safety fallback in both Auto and Manual Tier 2.
        var lowPowerFlagship = flagship
        lowPowerFlagship.lowPowerMode = true
        XCTAssertEqual(OfflineProtectionCore.resolveDeviceTier(capabilities: lowPowerFlagship, mode: .auto), .standard)
        XCTAssertEqual(OfflineProtectionCore.resolveDeviceTier(capabilities: lowPowerFlagship, mode: .manualTier2), .standard)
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

    func testSeparatePhishingWebsiteAndSMSBlockingModal() {
        let phishingDecision = OfflineProtectionCore.evaluateAdLink(
            url: "https://hsbc-hk-security-verify.xyz/login",
            text: "Urgent: Verify bank account immediately to avoid suspension.",
            isAdContainer: false,
            imageFlagged: false
        )
        XCTAssertTrue(phishingDecision.shouldBlock)
        XCTAssertEqual(phishingDecision.riskLevel, .highRiskScam)
        XCTAssertEqual(phishingDecision.action, .blockPhishingWithModal)
        XCTAssertEqual(phishingDecision.modalTitleKey, VeriShieldStringKey.modalPhishingWarningTitle.rawValue)
        XCTAssertEqual(phishingDecision.modalBodyKey, VeriShieldStringKey.modalPhishingWarningBody.rawValue)

        let smsPhishing = OfflineProtectionCore.screenSMSOrEmail(
            sender: "+852 6000 1234",
            body: "[HKPost] Parcel redelivery fee required. Pay now at https://hkpost-parcel-redelivery.cc/pay"
        )
        XCTAssertTrue(smsPhishing.shouldBlock)
        XCTAssertEqual(smsPhishing.action, .blockPhishingWithModal)

        let normalSMS = OfflineProtectionCore.screenSMSOrEmail(
            sender: "+852 9123 4567",
            body: "Hi Mom, dinner at 7pm tonight!"
        )
        XCTAssertFalse(normalSMS.shouldBlock)
        XCTAssertEqual(normalSMS.action, .none)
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

    func testSingleAutoLoadedLlamaModelCatalog() throws {
        let catalog = OfflineModelDescriptor.defaultCatalog
        XCTAssertEqual(catalog.count, 1)

        let model = try XCTUnwrap(catalog.first)
        XCTAssertEqual(model, OfflineModelDescriptor.integratedLlamaModel)
        XCTAssertEqual(model.id, "llama-3.2-1b-instruct-q4_k_m")
        XCTAssertTrue(model.displayName.contains("Llama 3.2 1B"))
        XCTAssertTrue(model.isInstalledLocally)
        XCTAssertTrue(model.sha256Verified)
        XCTAssertFalse(catalog.contains { $0.displayName.lowercased().contains("qwen") })
        XCTAssertFalse(catalog.contains { $0.displayName.lowercased().contains("whisper") })
    }

    func testDynamicProtectionBySourceGroupingAndEmptyState() {
        let safeOnly = [
            ActivityRecord(
                source: .networkShield,
                appName: "Web & Browsers",
                title: "Ready",
                summary: "Safe status entry",
                riskLevel: .safe,
                action: .none,
                confidence: 0.99
            )
        ]
        XCTAssertTrue(ActivityRecord.summarizeBySource(safeOnly).isEmpty)

        let mixedRecords = [
            ActivityRecord(
                source: .networkShield,
                appName: "Chrome",
                title: "Scam Website Warning",
                summary: "Blocked phishing URL",
                riskLevel: .highRiskScam,
                action: .blockPhishingWithModal,
                confidence: 0.96,
                targetPreview: "https://hsbc.com.hk.verify-login-security.invalid/oauth"
            ),
            ActivityRecord(
                source: .networkShield,
                appName: "Chrome",
                title: "Scam Website Warning",
                summary: "Blocked punycode phishing URL",
                riskLevel: .highRiskScam,
                action: .blockPhishingWithModal,
                confidence: 0.94,
                targetPreview: "https://xn--hsb-8na.verify-account.invalid/login"
            ),
            ActivityRecord(
                source: .emailGuard,
                appName: "Gmail",
                title: "Scam Website Warning",
                summary: "Fake parcel customs link",
                riskLevel: .highRiskScam,
                action: .blockPhishingWithModal,
                confidence: 0.92,
                targetPreview: "https://sf-express-hk-customs.invalid/pay-card"
            ),
            ActivityRecord(
                source: .networkShield,
                appName: nil,
                title: "AI-Generated Content Warning",
                summary: "Flagged YouTube ad link",
                riskLevel: .verifiedAI,
                action: .blockLinkWithModal,
                confidence: 0.91,
                targetPreview: "https://youtube.com/redirect?q=scam"
            ),
            ActivityRecord(
                source: .callShield,
                appName: "Phone Calls",
                title: "Scam Call Blocked",
                summary: "Known scam caller",
                riskLevel: .highRiskScam,
                action: .notifyAIDetected,
                confidence: 0.98
            ),
            ActivityRecord(
                source: .networkShield,
                appName: "Edge",
                title: "Scam Website Warning",
                summary: "Phishing link blocked in Edge",
                riskLevel: .highRiskScam,
                action: .blockPhishingWithModal,
                confidence: 0.95
            )
        ]

        let breakdown = ActivityRecord.summarizeBySource(mixedRecords)
        XCTAssertEqual(breakdown.count, 5)
        XCTAssertEqual(breakdown.first?.sourceName, "Chrome")
        XCTAssertEqual(breakdown.first?.blockedCount, 2)
        XCTAssertTrue(breakdown.contains { $0.sourceName == "Gmail" && $0.blockedCount == 1 })
        XCTAssertTrue(breakdown.contains { $0.sourceName == "Edge" && $0.blockedCount == 1 })
        XCTAssertTrue(breakdown.contains { $0.sourceName == "YouTube" && $0.blockedCount == 1 })
        XCTAssertTrue(breakdown.contains { $0.sourceName == "Phone Calls" && $0.blockedCount == 1 })
    }

    func testVoiceGuardEnabledByDefaultInSharedStore() throws {
        let suiteName = "com.verishield.tests.voiceguard.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = SharedProtectionStore(userDefaults: defaults)
        XCTAssertTrue(store.voiceGuardEnabled)

        store.voiceGuardEnabled = false
        XCTAssertFalse(store.voiceGuardEnabled)

        store.voiceGuardEnabled = true
        XCTAssertTrue(store.voiceGuardEnabled)
    }

    func testOfflineDNSFilterPacketCodecAndSafePhishingTestDomains() throws {
        let phishingDomains = [
            "hsbc.com.hk.verify-login-security.invalid",
            "sf-express-hk-customs.invalid",
            "xn--hsb-8na.verify-account.invalid"
        ]
        for domain in phishingDomains {
            let packet = OfflineDNSFilterPacket.buildTestDNSQueryPacket(domain: domain)
            XCTAssertEqual(OfflineDNSFilterPacket.extractQueryDomain(from: packet), domain)

            let decision = OfflineProtectionCore.evaluateAdLink(
                url: "https://\(domain)/login",
                text: domain,
                isAdContainer: false,
                imageFlagged: false
            )
            XCTAssertTrue(decision.shouldBlock, "Expected phishing domain \(domain) to be blocked")
            XCTAssertEqual(decision.action, .blockPhishingWithModal)

            let nxPacket = try XCTUnwrap(OfflineDNSFilterPacket.buildNXDomainResponse(for: packet))
            let nxBytes = [UInt8](nxPacket)
            XCTAssertGreaterThanOrEqual(nxBytes.count, 40)
            // Source port swapped to 53, QR=1, RCODE=3 (NXDOMAIN).
            let srcPort = (UInt16(nxBytes[20]) << 8) | UInt16(nxBytes[21])
            XCTAssertEqual(srcPort, 53)
            XCTAssertNotEqual(nxBytes[30] & 0x80, 0)
            XCTAssertEqual(nxBytes[31] & 0x0F, 3)
        }

        let officialDomains = [
            "mail.google.com",
            "outlook.live.com",
            "www.hsbc.com.hk",
            "www.police.gov.hk",
            "www.bing.com"
        ]
        for safeDomain in officialDomains {
            let packet = OfflineDNSFilterPacket.buildTestDNSQueryPacket(domain: safeDomain)
            XCTAssertEqual(OfflineDNSFilterPacket.extractQueryDomain(from: packet), safeDomain)

            let decision = OfflineProtectionCore.evaluateAdLink(
                url: "https://\(safeDomain)/",
                text: safeDomain,
                isAdContainer: false,
                imageFlagged: false
            )
            XCTAssertFalse(decision.shouldBlock, "Official domain \(safeDomain) must not false-positive")
        }

        // Malformed / truncated packets must fail safely with nil.
        XCTAssertNil(OfflineDNSFilterPacket.parseDNSQuery(from: Data()))
        XCTAssertNil(OfflineDNSFilterPacket.parseDNSQuery(from: Data([0x45, 0x00, 0x00, 0x10])))
        XCTAssertNil(OfflineDNSFilterPacket.buildNXDomainResponse(from: Data(repeating: 0xFF, count: 64)))
    }
}
