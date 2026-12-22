package com.verishield.app

import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.MediaVerdict
import com.verishield.app.model.MonitoredAppSource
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
            sourceApp = MonitoredAppSource.YOUTUBE,
        )
        assertTrue(stage2 is Stage2EvaluationResult.BlockWithModal)
        val modal = coordinator.activeModal.value
        assertNotNull(modal)
        assertFalse(modal!!.isPhishingWarning)
        assertEquals("modal_ai_warning_title", modal.modalTitleKey)
        assertEquals("modal_ai_warning_body", modal.modalBodyKey)
        assertEquals(MonitoredAppSource.YOUTUBE, modal.sourceApp)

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

        // Phishing banking lookalike link clicked in SMS Messages (no AI image flagged)
        val decision = VeriShieldNativeBridge.evaluateAdLink(
            url = "https://hsbc-account-unlock.xyz/verify",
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
            targetUrl = "https://hsbc-account-unlock.xyz/verify",
            decision = decision,
            sourceApp = MonitoredAppSource.SMS_MESSAGES,
        )
        assertTrue(stage2 is Stage2EvaluationResult.BlockWithModal)
        val modal = coordinator.activeModal.value
        assertNotNull(modal)
        assertTrue(modal!!.isPhishingWarning)
        assertEquals(InterventionAction.BLOCK_PHISHING_WITH_MODAL, modal.action)
        assertEquals("modal_phishing_warning_title", modal.modalTitleKey)
        assertEquals("modal_phishing_warning_body", modal.modalBodyKey)
        assertEquals(MonitoredAppSource.SMS_MESSAGES, modal.sourceApp)

        var backPressed = false
        coordinator.onTakeMeBack { backPressed = true }
        assertTrue(backPressed)
        assertEquals(ModalResolution.TAKE_ME_BACK, coordinator.lastResolution)
        assertNull(coordinator.activeModal.value)
    }

    @Test
    fun linkGuardExplicitlyMonitorsYouTubeInstagramSmsEmailWhatsAppAndBrowsers() {
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.google.android.youtube"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.instagram.android"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.google.android.apps.messaging"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.google.android.gm"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.whatsapp"))
        assertTrue(LinkGuardAccessibilityService.isMonitoredPackage("com.android.chrome"))
        assertFalse(LinkGuardAccessibilityService.isMonitoredPackage("com.verishield.app"))

        assertEquals(MonitoredAppSource.YOUTUBE, MonitoredAppSource.fromPackageName("com.google.android.youtube"))
        assertEquals(MonitoredAppSource.INSTAGRAM, MonitoredAppSource.fromPackageName("com.instagram.android"))
        assertEquals(MonitoredAppSource.SMS_MESSAGES, MonitoredAppSource.fromPackageName("com.google.android.apps.messaging"))
        assertEquals(MonitoredAppSource.SMS_MESSAGES, MonitoredAppSource.fromPackageName("com.whatsapp"))
        assertEquals(MonitoredAppSource.EMAIL, MonitoredAppSource.fromPackageName("com.google.android.gm"))
        assertEquals(MonitoredAppSource.WEB_BROWSER, MonitoredAppSource.fromPackageName("com.android.chrome"))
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

        assertTrue(coordinator.onLinkTapEvaluated(suspectUrl, decision) is Stage2EvaluationResult.BlockWithModal)

        var continued = false
        coordinator.onAcknowledgeAndContinue { continued = true }
        assertTrue(continued)
        assertEquals(ModalResolution.ACKNOWLEDGE_AND_CONTINUE, coordinator.lastResolution)
        assertNull(coordinator.activeModal.value)

        // Immediately tapping again within grace window does not trap user
        nowMs += 15_000L
        assertTrue(coordinator.onLinkTapEvaluated(suspectUrl, decision) is Stage2EvaluationResult.AllowNavigation)

        // After grace window expires, protection re-arms automatically
        nowMs += 60_000L
        assertTrue(coordinator.onLinkTapEvaluated(suspectUrl, decision) is Stage2EvaluationResult.BlockWithModal)
    }

    @Test
    fun safeNonAdLinkPassesWithoutBlocking() {
        val coordinator = TwoStageInterventionCoordinator()
        val safeDecision = VeriShieldNativeBridge.evaluateAdLink(
            url = "https://www.hko.gov.hk/en/index.html",
            text = "Hong Kong Observatory Weather Forecast",
            isAdContainer = false,
            imageFlagged = false,
        )

        assertFalse(safeDecision.shouldBlock)
        assertEquals(InterventionAction.NONE, safeDecision.action)
        assertTrue(
            coordinator.onLinkTapEvaluated("https://www.hko.gov.hk/en/index.html", safeDecision)
                is Stage2EvaluationResult.AllowNavigation,
        )
        assertNull(coordinator.activeModal.value)
    }
}
