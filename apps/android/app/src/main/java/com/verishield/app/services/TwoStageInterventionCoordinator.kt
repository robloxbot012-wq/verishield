package com.verishield.app.services

import com.verishield.app.model.AppSourceResolver
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.LinkInterceptDecision
import com.verishield.app.model.MediaVerdict
import com.verishield.app.model.RiskLevel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Active Stage-2 full-screen blocking modal state for either:
 * - AI-Generated Content / Ad (`InterventionAction.BLOCK_LINK_WITH_MODAL`)
 * - Phishing / Scam Website (`InterventionAction.BLOCK_PHISHING_WITH_MODAL`)
 */
data class BlockingModalState(
    val targetUrl: String,
    val riskLevel: RiskLevel,
    val confidence: Double,
    val action: InterventionAction = InterventionAction.BLOCK_LINK_WITH_MODAL,
    val modalTitleKey: String = "modal_ai_warning_title",
    val modalBodyKey: String = "modal_ai_warning_body",
    val plainReason: String,
    val triggeredAtEpochMs: Long,
    val sourceAppName: String = "Chrome",
) {
    val isPhishingWarning: Boolean
        get() = action == InterventionAction.BLOCK_PHISHING_WITH_MODAL ||
            modalTitleKey == "modal_phishing_warning_title"
}

enum class ModalResolution {
    TAKE_ME_BACK,
    ACKNOWLEDGE_AND_CONTINUE,
}

sealed interface Stage1EvaluationResult {
    data object NoAlert : Stage1EvaluationResult
    data class EmitVisualHapticAlert(val verdict: MediaVerdict) : Stage1EvaluationResult
}

sealed interface Stage2EvaluationResult {
    data object AllowNavigation : Stage2EvaluationResult
    data class BlockWithModal(val modalState: BlockingModalState) : Stage2EvaluationResult
}

/**
 * Pure, deterministic state machine governing VeriShield's Two-Stage Automatic Background Intervention:
 *
 * - Stage 1: When AI-generated content appears on screen, records recent flagged screen context
 *   and requests a calm visual + haptic alert (`NOTIFY_AI_DETECTED`, rate-limited to avoid spam).
 * - Stage 2: When the user taps a flagged AI ad (`BLOCK_LINK_WITH_MODAL`) or phishing/scam website
 *   (`BLOCK_PHISHING_WITH_MODAL`) across Chrome, Edge, Bing, Gmail, Outlook, YouTube, Instagram,
 *   or any other installed app, intercepts navigation with a full-screen high-contrast Apple HIG
 *   modal offering oversized `"Take Me Back"` (safe default) and explicit `"Acknowledge & Continue"`
 *   (grants a brief user-acknowledged pass so the user is never trapped in a loop).
 */
class TwoStageInterventionCoordinator(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val stage1CooldownMs: Long = 10_000L,
    private val flaggedVisualWindowMs: Long = 30_000L,
    private val acknowledgedUrlGraceMs: Long = 60_000L,
) {
    private val _activeModal = MutableStateFlow<BlockingModalState?>(null)
    val activeModal: StateFlow<BlockingModalState?> = _activeModal.asStateFlow()

    @Volatile
    private var lastStage1AlertMs: Long = Long.MIN_VALUE / 4

    @Volatile
    private var lastFlaggedScreenMs: Long = Long.MIN_VALUE / 4

    private val acknowledgedUrls = HashMap<String, Long>()

    var lastResolution: ModalResolution? = null
        private set

    var backNavigationInvocations: Int = 0
        private set

    fun isScreenRecentlyFlaggedAsAi(): Boolean {
        val now = clockMs()
        return (now - lastFlaggedScreenMs) in 0..flaggedVisualWindowMs
    }

    fun onMediaVerdict(verdict: MediaVerdict): Stage1EvaluationResult {
        if (!verdict.isAiOrScam || verdict.action != InterventionAction.NOTIFY_AI_DETECTED) {
            return Stage1EvaluationResult.NoAlert
        }
        val now = clockMs()
        lastFlaggedScreenMs = now
        if (now - lastStage1AlertMs < stage1CooldownMs) {
            return Stage1EvaluationResult.NoAlert
        }
        lastStage1AlertMs = now
        return Stage1EvaluationResult.EmitVisualHapticAlert(verdict)
    }

    fun onLinkTapEvaluated(
        targetUrl: String,
        decision: LinkInterceptDecision,
        sourceAppName: String = AppSourceResolver.UNKNOWN_APP,
    ): Stage2EvaluationResult {
        val normalizedUrl = targetUrl.trim().lowercase()
        val now = clockMs()

        synchronized(acknowledgedUrls) {
            val ackUntil = acknowledgedUrls[normalizedUrl]
            if (ackUntil != null && now < ackUntil) {
                return Stage2EvaluationResult.AllowNavigation
            }
            if (ackUntil != null && now >= ackUntil) {
                acknowledgedUrls.remove(normalizedUrl)
            }
        }

        if (!decision.shouldBlock || !decision.action.isBlockingModal) {
            return Stage2EvaluationResult.AllowNavigation
        }

        val modal = BlockingModalState(
            targetUrl = targetUrl,
            riskLevel = decision.riskLevel,
            confidence = decision.confidence,
            action = decision.action,
            modalTitleKey = decision.modalTitleKey,
            modalBodyKey = decision.modalBodyKey,
            plainReason = decision.plainReason,
            triggeredAtEpochMs = now,
            sourceAppName = sourceAppName.trim().ifEmpty { AppSourceResolver.UNKNOWN_APP },
        )
        _activeModal.value = modal
        return Stage2EvaluationResult.BlockWithModal(modal)
    }

    fun onTakeMeBack(performBackNavigation: () -> Unit) {
        lastResolution = ModalResolution.TAKE_ME_BACK
        backNavigationInvocations += 1
        _activeModal.value = null
        performBackNavigation()
    }

    fun onAcknowledgeAndContinue(onContinue: () -> Unit = {}) {
        val current = _activeModal.value
        lastResolution = ModalResolution.ACKNOWLEDGE_AND_CONTINUE
        if (current != null) {
            synchronized(acknowledgedUrls) {
                acknowledgedUrls[current.targetUrl.trim().lowercase()] = clockMs() + acknowledgedUrlGraceMs
            }
        }
        _activeModal.value = null
        onContinue()
    }

    fun dismissModal() {
        _activeModal.value = null
    }

    companion object {
        val Shared = TwoStageInterventionCoordinator()
    }
}
