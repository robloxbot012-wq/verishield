package com.verishield.app.services

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.model.GuardKind
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.MonitoredAppSource
import java.util.regex.Pattern

/**
 * Stage-2 Offline Link, AI Ad & Phishing Website Guard (`AccessibilityService`).
 *
 * Explicitly monitors YouTube, Instagram, SMS/Messages, Gmail/Email clients, WhatsApp, and
 * web browsers locally with zero network calls:
 * - For **AI-Generated Content / Ads** (`BLOCK_LINK_WITH_MODAL`): displays
 *   `"This is AI-generated. This might be a scam."`
 * - For **Phishing / Scam Websites** (`BLOCK_PHISHING_WITH_MODAL`): displays
 *   `"This is a scam website. It might steal your personal information or money."`
 *
 * Both modals present the oversized `"Take Me Back"` primary button wired directly to
 * `GLOBAL_ACTION_BACK` plus an explicit `"Acknowledge & Continue"` secondary button.
 */
class LinkGuardAccessibilityService : AccessibilityService() {

    private lateinit var overlayController: BlockingOverlayController
    private val coordinator = TwoStageInterventionCoordinator.Shared

    @Volatile
    private var lastObservedAdContext: Boolean = false

    @Volatile
    private var lastObservedUrl: String = ""

    @Volatile
    private var lastObservedPackage: String = ""

    override fun onServiceConnected() {
        super.onServiceConnected()
        overlayController = BlockingOverlayController(this, coordinator)
        VeriShieldStateStore.setGuardActive(
            kind = GuardKind.LINK_GUARD,
            active = true,
            detail = "Monitoring YouTube, Instagram, SMS, Email, WhatsApp & Browsers offline",
        )
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString().orEmpty()
        // Never block interactions inside VeriShield itself
        if (pkg == packageName) return
        if (pkg.isNotEmpty() && !isMonitoredPackage(pkg)) return

        if (pkg.isNotEmpty()) {
            lastObservedPackage = pkg
        }

        when (event.eventType) {
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            -> inspectVisibleWindow(event)

            AccessibilityEvent.TYPE_VIEW_CLICKED -> handleLinkOrAdClick(event, pkg.ifEmpty { lastObservedPackage })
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

    private fun handleLinkOrAdClick(event: AccessibilityEvent, activePackage: String) {
        val clickedText = buildString {
            event.text?.forEach { append(it).append(' ') }
            event.contentDescription?.let { append(it).append(' ') }
            event.source?.text?.let { append(it).append(' ') }
        }.trim()

        val candidateUrl = extractFirstUrl(clickedText).ifEmpty { lastObservedUrl }
        val isAd = lastObservedAdContext || containsAdMarker(clickedText)
        val imageFlagged = coordinator.isScreenRecentlyFlaggedAsAi()

        if (candidateUrl.isEmpty() && !isAd && !imageFlagged) return

        val sourceApp = MonitoredAppSource.fromPackageName(activePackage)
        val decision = VeriShieldNativeBridge.evaluateAdLink(
            url = candidateUrl.ifEmpty { "https://ad-container.local/sponsored" },
            text = clickedText,
            isAdContainer = isAd,
            imageFlagged = imageFlagged,
        )

        when (val result = coordinator.onLinkTapEvaluated(candidateUrl.ifEmpty { clickedText }, decision, sourceApp)) {
            is Stage2EvaluationResult.BlockWithModal -> {
                if (decision.action == InterventionAction.BLOCK_PHISHING_WITH_MODAL) {
                    VeriShieldStateStore.recordPhishingBlocked(
                        headline = "Scam website blocked in ${sourceApp.displayName}",
                        plainSummary = decision.plainReason,
                        sourceLabel = "Link Guard · ${sourceApp.displayName}",
                        riskLevel = decision.riskLevel,
                        confidence = decision.confidence,
                        signals = decision.signals,
                        sourceApp = sourceApp,
                    )
                } else {
                    VeriShieldStateStore.recordLinkBlocked(
                        headline = "Suspicious AI ad link blocked in ${sourceApp.displayName}",
                        plainSummary = decision.plainReason,
                        sourceLabel = "Link Guard · ${sourceApp.displayName}",
                        riskLevel = decision.riskLevel,
                        confidence = decision.confidence,
                        signals = decision.signals,
                        sourceApp = sourceApp,
                    )
                }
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
        val MONITORED_PACKAGES: Set<String> = setOf(
            // YouTube & Instagram
            "com.google.android.youtube",
            "com.instagram.android",
            // SMS & Messaging (including WhatsApp)
            "com.google.android.apps.messaging",
            "com.samsung.android.messaging",
            "com.android.mms",
            "com.whatsapp",
            "com.whatsapp.w4b",
            // Gmail & Email clients
            "com.google.android.gm",
            "com.microsoft.office.outlook",
            "com.yahoo.mobile.client.android.mail",
            "com.samsung.android.email.provider",
            // Web Browsers
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.microsoft.emmx",
            "com.sec.android.app.sbrowser",
            "com.opera.browser",
            "com.brave.browser",
            "com.duckduckgo.mobile.android",
        )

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

        fun isMonitoredPackage(packageName: String): Boolean = packageName in MONITORED_PACKAGES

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
