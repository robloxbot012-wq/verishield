package com.verishield.app.services

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.model.AppSourceResolver
import com.verishield.app.model.GuardKind
import com.verishield.app.model.InterventionAction
import java.util.regex.Pattern

/**
 * Stage-2 Universal Offline Link, AI Ad & Phishing Website Guard (`AccessibilityService`).
 *
 * Passively monitors ALL installed browsers (Chrome, Microsoft Edge, Bing, Firefox, Brave,
 * Samsung Internet, Opera, etc.), email clients (Gmail, Outlook, Yahoo Mail, Proton Mail),
 * social/video apps (YouTube, Instagram, WhatsApp, Telegram, Facebook), and every other user app
 * locally with zero network calls and dynamically resolves each foreground app's real label for
 * [com.verishield.app.ui.stats.StatisticsScreen]:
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

    @Volatile
    private var lastObservedAppLabel: String = AppSourceResolver.UNKNOWN_APP

    override fun onServiceConnected() {
        super.onServiceConnected()
        overlayController = BlockingOverlayController(this, coordinator)
        VeriShieldStateStore.setGuardActive(
            kind = GuardKind.LINK_GUARD,
            active = true,
            detail = "Monitoring Chrome, Edge, Bing, Gmail, Outlook, YouTube, Instagram & all apps offline",
        )
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString().orEmpty()
        // Never block interactions inside VeriShield itself or core Android system chrome/IME
        if (pkg == packageName) return
        if (pkg.isNotEmpty() && !isMonitoredPackage(pkg)) return

        if (pkg.isNotEmpty() && pkg != lastObservedPackage) {
            lastObservedPackage = pkg
            lastObservedAppLabel = resolveForegroundAppLabel(pkg)
            VeriShieldStateStore.updateForegroundAppName(lastObservedAppLabel)
        }

        when (event.eventType) {
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED,
            -> inspectVisibleWindow(event)

            AccessibilityEvent.TYPE_VIEW_CLICKED -> {
                val activePkg = pkg.ifEmpty { lastObservedPackage }
                val activeAppLabel = if (pkg.isNotEmpty()) {
                    resolveForegroundAppLabel(pkg)
                } else {
                    lastObservedAppLabel
                }
                handleLinkOrAdClick(event, activePkg, activeAppLabel)
            }
        }
    }

    private fun resolveForegroundAppLabel(targetPackage: String): String {
        val systemLabel = runCatching {
            val appInfo = packageManager.getApplicationInfo(targetPackage, 0)
            packageManager.getApplicationLabel(appInfo)?.toString()?.trim()
        }.getOrNull()
        return AppSourceResolver.resolveDisplayName(
            packageName = targetPackage,
            systemAppLabel = systemLabel,
        )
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

    private fun handleLinkOrAdClick(
        event: AccessibilityEvent,
        activePackage: String,
        activeAppLabel: String,
    ) {
        val clickedText = buildString {
            event.text?.forEach { append(it).append(' ') }
            event.contentDescription?.let { append(it).append(' ') }
            event.source?.text?.let { append(it).append(' ') }
        }.trim()

        val candidateUrl = extractFirstUrl(clickedText).ifEmpty { lastObservedUrl }
        val isAd = lastObservedAdContext || containsAdMarker(clickedText)
        val imageFlagged = coordinator.isScreenRecentlyFlaggedAsAi()

        if (candidateUrl.isEmpty() && !isAd && !imageFlagged) return

        val appLabel = activeAppLabel.ifBlank { AppSourceResolver.resolveDisplayName(activePackage) }
        val decision = VeriShieldNativeBridge.evaluateAdLink(
            url = candidateUrl.ifEmpty { "https://ad-container.local/sponsored" },
            text = clickedText,
            isAdContainer = isAd,
            imageFlagged = imageFlagged,
        )

        when (val result = coordinator.onLinkTapEvaluated(candidateUrl.ifEmpty { clickedText }, decision, appLabel)) {
            is Stage2EvaluationResult.BlockWithModal -> {
                if (decision.action == InterventionAction.BLOCK_PHISHING_WITH_MODAL) {
                    VeriShieldStateStore.recordPhishingBlocked(
                        headline = "Scam website blocked in $appLabel",
                        plainSummary = decision.plainReason,
                        sourceLabel = "Link Guard · $appLabel",
                        riskLevel = decision.riskLevel,
                        confidence = decision.confidence,
                        signals = decision.signals,
                        sourceAppName = appLabel,
                    )
                } else {
                    VeriShieldStateStore.recordLinkBlocked(
                        headline = "Suspicious AI ad link blocked in $appLabel",
                        plainSummary = decision.plainReason,
                        sourceLabel = "Link Guard · $appLabel",
                        riskLevel = decision.riskLevel,
                        confidence = decision.confidence,
                        signals = decision.signals,
                        sourceAppName = appLabel,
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
        private const val SELF_PACKAGE = "com.verishield.app"

        /**
         * Non-content system UI, launcher, and IME keyboard packages excluded from passive link
         * interception. Every other installed Android app (Chrome, Edge, Bing, Gmail, Outlook,
         * YouTube, Instagram, WhatsApp, or any third-party browser/email/social app) is monitored
         * dynamically.
         */
        private val EXCLUDED_SYSTEM_PACKAGES: Set<String> = setOf(
            SELF_PACKAGE,
            "android",
            "com.android.systemui",
            "com.android.launcher",
            "com.android.launcher3",
            "com.google.android.apps.nexuslauncher",
            "com.sec.android.app.launcher",
            "com.miui.home",
            "com.google.android.inputmethod.latin",
            "com.samsung.android.honeyboard",
            "com.touchtype.swiftkey",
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

        fun isMonitoredPackage(packageName: String): Boolean {
            val trimmed = packageName.trim()
            if (trimmed.isEmpty()) return false
            return trimmed !in EXCLUDED_SYSTEM_PACKAGES
        }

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
