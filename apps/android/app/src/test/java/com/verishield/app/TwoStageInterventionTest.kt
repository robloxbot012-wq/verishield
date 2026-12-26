package com.verishield.app

import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.model.AppSourceResolver
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.MediaVerdict
import com.verishield.app.model.RiskLevel
import com.verishield.app.services.LinkGuardAccessibilityService
import com.verishield.app.services.ModalResolution
import com.verishield.app.services.Stage1EvaluationResult
import com.verishield.app.services.Stage2EvaluationResult
import com.verishield.app.services.TwoStageInterventionCoordinator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TwoStageInterventionTest {

    @Test
    fun stage1EmitsVisualHapticAlertAndRespectsCooldown() {
        var nowMs = 100_000L
        val coordinator = TwoStageInterventionCoordinator(
            clockMs = { nowMs },
            stage1CooldownMs = 10_000L,
            flaggedVisualWindowMs = 30_000L,
        )

        val flaggedVerdict = MediaVerdict(
            isAiOrScam = true,
            riskLevel = RiskLevel.VERIFIED_AI,
            action = InterventionAction.NOTIFY_AI_DETECTED,
            confidence = 0.99,
            signals = emptyList(),
            plainReason = "C2PA AI credential found.",
            elapsedMs = 3.2,
        )

        // First flagged visual triggers Stage-1 alert
        val first = coordinator.onMediaVerdict(flaggedVerdict)
        assertTrue(first is Stage1EvaluationResult.EmitVisualHapticAlert)
        assertTrue(coordinator.isScreenRecentlyFlaggedAsAi())

        // Within cooldown: suppresses duplicate notification while keeping flagged state fresh
        nowMs += 4_000L
        val second = coordinator.onMediaVerdict(flaggedVerdict)
        assertTrue(second is Stage1EvaluationResult.NoAlert)
        assertTrue(coordinator.isScreenRecentlyFlaggedAsAi())

        // After cooldown expires: emits again
        nowMs += 11_000L
        val third = coordinator.onMediaVerdict(flaggedVerdict)
        assertTrue(third is Stage1EvaluationResult.EmitVisualHapticAlert)
    }

    @Test
    fun stage2BlocksFlaggedAiAdLinkWithAiModalAndTakeMeBackNavigatesBack() {
        val nowMs = 200_000L
        val coordinator = TwoStageInterventionCoordinator(clockMs = { nowMs })

        val decision = VeriShieldNativeBridge.evaluateAdLink(
            url = "https://miracle-returns-promo.xyz/offer",
            text = "Guaranteed return! Double your money today.",
            isAdContainer = true,
            imageFlagged = true,
        )

        assertTrue(decision.shouldBlock)
        assertEquals(InterventionAction.BLOCK_LINK_WITH_MODAL, decision.action)
        assertEquals("modal_ai_warning_title", decision.modalTitleKey)
        assertEquals("modal_ai_warning_body", decision.modalBodyKey)
        assertFalse(decision.isPhishingWebsite)

        val stage2 = coordinator.onLinkTapEvaluated(
            targetUrl = "https://miracle-returns-promo.xyz/offer",
            decision = decision,
            sourceAppName = "YouTube",
        )
        assertTrue(stage2 is Stage2EvaluationResult.BlockWithModal)
        val modal = coordinator.activeModal.value
        assertNotNull(modal)
        assertFalse(modal!!.isPhishingWarning)
        assertEquals("modal_ai_warning_title", modal.modalTitleKey)
        assertEquals("modal_ai_warning_body", modal.modalBodyKey)
        assertEquals("YouTube", modal.sourceAppName)

        var backPressed = false
        coordinator.onTakeMeBack { backPressed = true }

        assertTrue(backPressed)
        assertEquals(1, coordinator.backNavigationInvocations)
        assertEquals(ModalResolution.TAKE_ME_BACK, coordinator.lastResolution)
        assertNull(coordinator.activeModal.value)
    }

    @Test
    fun stage2BlocksPhishingWebsiteWithSeparateScamWebsiteWarningModalAcrossApps() {
        val nowMs = 300_000L
        val coordinator = TwoStageInterventionCoordinator(clockMs = { nowMs })

        // Phishing banking lookalike link clicked in Gmail (no AI image flagged)
        val decision = VeriShieldNativeBridge.evaluateAdLink(
            url = "https://hsbc.com.hk.verify-login-security.invalid/oauth",
            text = "Urgent bank verification required",
            isAdContainer = false,
            imageFlagged = false,
        )

        assertTrue(decision.shouldBlock)
        assertEquals(RiskLevel.HIGH_RISK_SCAM, decision.riskLevel)
        assertEquals(InterventionAction.BLOCK_PHISHING_WITH_MODAL, decision.action)
        assertEquals("modal_phishing_warning_title", decision.modalTitleKey)
        assertEquals("modal_phishing_warning_body", decision.modalBodyKey)
        assertTrue(decision.isPhishingWebsite)

        val stage2 = coordinator.onLinkTapEvaluated(
            targetUrl = "https://hsbc.com.hk.verify-login-security.invalid/oauth",
            decision = decision,
            sourceAppName = "Gmail",
        )
        assertTrue(stage2 is Stage2EvaluationResult.BlockWithModal)
        val modal = coordinator.activeModal.value
        assertNotNull(modal)
        assertTrue(modal!!.isPhishingWarning)
        assertEquals(InterventionAction.BLOCK_PHISHING_WITH_MODAL, modal.action)
        assertEquals("modal_phishing_warning_title", modal.modalTitleKey)
        assertEquals("modal_phishing_warning_body", modal.modalBodyKey)
        assertEquals("Gmail", modal.sourceAppName)

        var backPressed = false
        coordinator.onTakeMeBack { backPressed = true }
        assertTrue(backPressed)
        assertEquals(ModalResolution.TAKE_ME_BACK, coordinator.lastResolution)
        assertNull(coordinator.activeModal.value)
    }

    @Test
    fun universalLinkGuardMonitorsAllInstalledAppsAndResolvesDynamicLabels() {
        // Browsers (Chrome, Edge, Bing, Firefox, Brave), Email (Gmail, Outlook, Proton), Social, and arbitrary apps
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.android.chrome"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.microsoft.emmx"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.microsoft.bing"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.google.android.gm"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.microsoft.office.outlook"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.google.android.youtube"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.instagram.android"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.whatsapp"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("ch.protonmail.android"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.example.any_third_party_browser"))

        // Self & Android system UI excluded so VeriShield never self-blocks
        assertFalse(LinkGuardAccessibilityService.isMonitoredPackage("com.verishield.app"))
        assertFalse(LinkGuardAccessibilityService.isMonitoredPackage("com.android.systemui"))
        assertFalse(LinkGuardAccessibilityService.isMonitoredPackage(""))

        // Dynamic app label resolution (prefers real system PackageManager label when supplied)
        assertEquals("Chrome", AppSourceResolver.resolveDisplayName("com.android.chrome"))
        assertEquals("Microsoft Edge", AppSourceResolver.resolveDisplayName("com.microsoft.emmx"))
        assertEquals("Bing", AppSourceResolver.resolveDisplayName("com.microsoft.bing"))
        assertEquals("Gmail", AppSourceResolver.resolveDisplayName("com.google.android.gm"))
        assertEquals("Outlook", AppSourceResolver.resolveDisplayName("com.microsoft.office.outlook"))
        assertEquals("YouTube", AppSourceResolver.resolveDisplayName("com.google.android.youtube"))
        assertEquals("Instagram", AppSourceResolver.resolveDisplayName("com.instagram.android"))
        assertEquals("Custom Mail", AppSourceResolver.resolveDisplayName("com.acme.custom_mail"))
        assertEquals("Vivaldi Browser", AppSourceResolver.resolveDisplayName("com.vivaldi.browser", systemAppLabel = "Vivaldi Browser"))
    }

    @Test
    fun stage2AcknowledgeAndContinueGrantsTemporaryGracePeriodThenReArms() {
        var nowMs = 500_000L
        val coordinator = TwoStageInterventionCoordinator(
            clockMs = { nowMs },
            acknowledgedUrlGraceMs = 60_000L,
        )
        val suspectUrl = "https://miracle-crypto-double.top/ad"
        val decision = VeriShieldNativeBridge.evaluateAdLink(
            url = suspectUrl,
            text = "Double your money with guaranteed profit!",
            isAdContainer = true,
            imageFlagged = false,
        )

        assertTrue(coordinator.onLinkTapEvaluated(suspectUrl, decision, "Chrome") is Stage2EvaluationResult.BlockWithModal)

        var continued = false
        coordinator.onAcknowledgeAndContinue { continued = true }
        assertTrue(continued)
        assertEquals(ModalResolution.ACKNOWLEDGE_AND_CONTINUE, coordinator.lastResolution)
        assertNull(coordinator.activeModal.value)

        // Immediately tapping again within grace window does not trap user
        nowMs += 15_000L
        assertTrue(coordinator.onLinkTapEvaluated(suspectUrl, decision, "Chrome") is Stage2EvaluationResult.AllowNavigation)

        // After grace window expires, protection re-arms automatically
        nowMs += 60_000L
        assertTrue(coordinator.onLinkTapEvaluated(suspectUrl, decision, "Chrome") is Stage2EvaluationResult.BlockWithModal)
    }

    @Test
    fun phishingTestInvalidDomainsBlockedWhileOfficialWebsitesPassCleanly() {
        val phishingTestUrls = listOf(
            "https://hsbc.com.hk.verify-login-security.invalid/oauth",
            "https://sf-express-hk-customs.invalid/pay-card",
            "https://xn--hsb-8na.verify-account.invalid/login",
        )
        for (url in phishingTestUrls) {
            val decision = VeriShieldNativeBridge.evaluateAdLink(
                url = url,
                text = "Verify your account immediately",
                isAdContainer = false,
                imageFlagged = false,
            )
            assertTrue("Expected phishing URL to be blocked: $url", decision.shouldBlock)
            assertEquals(InterventionAction.BLOCK_PHISHING_WITH_MODAL, decision.action)
            assertTrue(decision.isPhishingWebsite)
        }

        val officialUrls = listOf(
            "https://www.hko.gov.hk/en/index.html",
            "https://www.police.gov.hk/ppp_en/",
            "https://www.hsbc.com.hk/",
            "https://mail.google.com/mail/u/0/",
            "https://outlook.live.com/mail/0/",
        )
        val coordinator = TwoStageInterventionCoordinator()
        for (url in officialUrls) {
            val safeDecision = VeriShieldNativeBridge.evaluateAdLink(
                url = url,
                text = "Official website navigation",
                isAdContainer = false,
                imageFlagged = false,
            )
            assertFalse("Official URL must not be blocked: $url", safeDecision.shouldBlock)
            assertEquals(InterventionAction.NONE, safeDecision.action)
            assertTrue(
                coordinator.onLinkTapEvaluated(url, safeDecision, "Chrome")
                    is Stage2EvaluationResult.AllowNavigation,
            )
        }
        assertNull(coordinator.activeModal.value)
    }
}
