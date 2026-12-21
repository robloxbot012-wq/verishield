package com.verishield.app.services

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.model.GuardKind
import java.util.regex.Pattern

/**
 * Stage-2 Offline Link & AI Ad Guard (`AccessibilityService`).
 *
 * Monitors browser and social feed ad containers, URLs, and click events locally with zero
 * network calls. When the user taps a flagged AI ad or suspicious phishing link, immediately
 * launches [BlockingOverlayController] presenting `"This is AI-generated. This might be a scam."`
 * with oversized `"Take Me Back"` wired directly to `GLOBAL_ACTION_BACK`.
 */
class LinkGuardAccessibilityService : AccessibilityService() {

    private lateinit var overlayController: BlockingOverlayController
    private val coordinator = TwoStageInterventionCoordinator.Shared

    @Volatile
    private var lastObservedAdContext: Boolean = false

    @Volatile
    private var lastObservedUrl: String = ""

    override fun onServiceConnected() {
        super.onServiceConnected()
        overlayController = BlockingOverlayController(this, coordinator)
        VeriShieldStateStore.setGuardActive(
            kind = GuardKind.LINK_GUARD,
            active = true,
            detail = "Accessibility Link Guard active offline",
        )
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString().orEmpty()
        // Never block interactions inside VeriShield itself
        if (pkg == packageName) return

        when (event.eventType) {
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            -> inspectVisibleWindow(event)

            AccessibilityEvent.TYPE_VIEW_CLICKED -> handleLinkOrAdClick(event)
        }
    }

    private fun inspectVisibleWindow(event: AccessibilityEvent) {
        val root = rootInActiveWindow ?: event.source ?: return
        try {
            val extracted = extractTextAndUrls(root, maxNodes = 40)
            lastObservedAdContext = containsAdMarker(extracted.combinedText)
            if (extracted.firstUrl.isNotEmpty()) {
                lastObservedUrl = extracted.firstUrl
            }
        } finally {
            if (root !== event.source) {
                @Suppress("DEPRECATION")
                root.recycle()
            }
        }
    }

    private fun handleLinkOrAdClick(event: AccessibilityEvent) {
        val clickedText = buildString {
            event.text?.forEach { append(it).append(' ') }
            event.contentDescription?.let { append(it).append(' ') }
            event.source?.text?.let { append(it).append(' ') }
        }.trim()

        val candidateUrl = extractFirstUrl(clickedText).ifEmpty { lastObservedUrl }
        val isAd = lastObservedAdContext || containsAdMarker(clickedText)
        val imageFlagged = coordinator.isScreenRecentlyFlaggedAsAi()

        if (candidateUrl.isEmpty() && !isAd && !imageFlagged) return

        val decision = VeriShieldNativeBridge.evaluateAdLink(
            url = candidateUrl.ifEmpty { "https://ad-container.local/sponsored" },
            text = clickedText,
            isAdContainer = isAd,
            imageFlagged = imageFlagged,
        )

        when (val result = coordinator.onLinkTapEvaluated(candidateUrl.ifEmpty { clickedText }, decision)) {
            is Stage2EvaluationResult.BlockWithModal -> {
                VeriShieldStateStore.recordLinkBlocked(
                    headline = "Suspicious AI ad or link intercepted",
                    plainSummary = decision.plainReason,
                    sourceLabel = "Link Guard · Stage-2 Modal",
                    riskLevel = decision.riskLevel,
                    confidence = decision.confidence,
                    signals = decision.signals,
                )
                if (::overlayController.isInitialized) {
                    overlayController.show(
                        modalState = result.modalState,
                        onTakeMeBack = {
                            performGlobalAction(GLOBAL_ACTION_BACK)
                        },
                        onAcknowledgeAndContinue = {
                            // User explicitly acknowledged risk; temporary grace period recorded by coordinator
                        },
                    )
                }
            }
            Stage2EvaluationResult.AllowNavigation -> Unit
        }
    }

    override fun onInterrupt() {
        if (::overlayController.isInitialized) {
            overlayController.dismiss()
        }
    }

    override fun onDestroy() {
        if (::overlayController.isInitialized) {
            overlayController.dismiss()
        }
        VeriShieldStateStore.setGuardActive(
            kind = GuardKind.LINK_GUARD,
            active = false,
            detail = "Accessibility Link Guard disconnected",
        )
        super.onDestroy()
    }

    private data class WindowTextSummary(
        val combinedText: String,
        val firstUrl: String,
    )

    private fun extractTextAndUrls(root: AccessibilityNodeInfo, maxNodes: Int): WindowTextSummary {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        val textBuilder = StringBuilder()
        var foundUrl = ""
        var visited = 0

        while (queue.isNotEmpty() && visited < maxNodes) {
            val node = queue.removeFirst()
            visited++
            val nodeText = node.text?.toString().orEmpty()
            val desc = node.contentDescription?.toString().orEmpty()
            if (nodeText.isNotEmpty()) {
                textBuilder.append(nodeText).append(' ')
                if (foundUrl.isEmpty()) {
                    foundUrl = extractFirstUrl(nodeText)
                }
            }
            if (desc.isNotEmpty()) {
                textBuilder.append(desc).append(' ')
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
        return WindowTextSummary(
            combinedText = textBuilder.toString(),
            firstUrl = foundUrl,
        )
    }

    companion object {
        private val AD_CONTAINER_MARKERS = listOf(
            "sponsored",
            "promoted",
            "advertisement",
            "廣告",
            "赞助",
            "贊助",
            "إعلان",
            "anuncio",
            "publicité",
        )

        private val URL_PATTERN: Pattern = Pattern.compile(
            "(https?://[\\w\\-._~:/?#\\[\\]@!$&'()*+,;=%]+|(?:www\\.)?[a-zA-Z0-9-]+\\.[a-zA-Z]{2,}(?:/[^\\s]*)?)",
        )

        internal fun containsAdMarker(text: String): Boolean {
            val lower = text.lowercase()
            return AD_CONTAINER_MARKERS.any { lower.contains(it) }
        }

        internal fun extractFirstUrl(text: String): String {
            val matcher = URL_PATTERN.matcher(text)
            return if (matcher.find()) matcher.group(1).orEmpty() else ""
        }
    }
}
