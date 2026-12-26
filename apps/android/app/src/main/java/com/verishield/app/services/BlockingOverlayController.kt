package com.verishield.app.services

import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import com.verishield.app.R

/**
 * Full-screen `SYSTEM_ALERT_WINDOW` high-contrast Apple HIG Stage-2 warning modal controller.
 *
 * Displays:
 * - High-contrast warning badge + `R.string.modal_ai_warning_title`
 * - `R.string.modal_ai_warning_body` ("This is AI-generated. This might be a scam.")
 * - Plain-language reason pill
 * - Oversized (>= 60 dp) safe primary button `R.string.modal_take_me_back` ("Take Me Back")
 * - Explicit secondary button `R.string.modal_acknowledge_continue` ("Acknowledge & Continue")
 *
 * Uses visual contrast + tactile haptics ONLY — ZERO spoken speech synthesis.
 */
class BlockingOverlayController(
    private val context: Context,
    private val coordinator: TwoStageInterventionCoordinator = TwoStageInterventionCoordinator.Shared,
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val windowManager: WindowManager?
        get() = context.getSystemService(Context.WINDOW_SERVICE) as? WindowManager

    @Volatile
    private var overlayView: View? = null

    val isShowing: Boolean
        get() = overlayView != null

    fun canDrawOverlays(): Boolean = Settings.canDrawOverlays(context)

    fun show(
        modalState: BlockingModalState,
        onTakeMeBack: () -> Unit,
        onAcknowledgeAndContinue: () -> Unit = {},
    ): Boolean {
        if (!canDrawOverlays()) {
            // Gracefully fall back to high-visibility Stage-1 alert when overlay permission is not granted yet.
            NotificationHelper.postStage1AiContentAlert(context, modalState.plainReason)
            return false
        }

        mainHandler.post {
            dismissImmediate()
            NotificationHelper.triggerWarningHaptic(context)

            val view = buildAppleHigModalView(
                modalState = modalState,
                onTakeMeBack = {
                    dismissImmediate()
                    coordinator.onTakeMeBack(onTakeMeBack)
                },
                onAcknowledge = {
                    dismissImmediate()
                    coordinator.onAcknowledgeAndContinue(onAcknowledgeAndContinue)
                },
            )

            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                    WindowManager.LayoutParams.FLAG_WATCH_OUTSIDE_TOUCH,
                PixelFormat.TRANSLUCENT,
            ).apply {
                gravity = Gravity.CENTER
            }

            runCatching {
                windowManager?.addView(view, params)
                overlayView = view
            }.onFailure {
                NotificationHelper.postStage1AiContentAlert(context, modalState.plainReason)
            }
        }
        return true
    }

    fun dismiss() {
        mainHandler.post { dismissImmediate() }
    }

    private fun dismissImmediate() {
        val current = overlayView ?: return
        runCatching { windowManager?.removeViewImmediate(current) }
        overlayView = null
    }

    private fun buildAppleHigModalView(
        modalState: BlockingModalState,
        onTakeMeBack: () -> Unit,
        onAcknowledge: () -> Unit,
    ): View {
        val root = FrameLayout(context).apply {
            setBackgroundColor(Color.parseColor("#E6141418"))
            isClickable = true
            isFocusable = true
            val pad = dp(20)
            setPadding(pad, pad, pad, pad)
        }

        val card = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            val padH = dp(24)
            val padV = dp(28)
            setPadding(padH, padV, padH, padV)
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(28).toFloat()
                setStroke(dp(2), Color.parseColor("#FF3B30"))
            }
            elevation = dp(12).toFloat()
        }

        val warningIcon = TextView(context).apply {
            text = "⚠"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 36f)
            gravity = Gravity.CENTER
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.parseColor("#FF3B30"))
            }
        }
        card.addView(
            warningIcon,
            LinearLayout.LayoutParams(dp(76), dp(76)).apply {
                bottomMargin = dp(18)
            },
        )

        val titleRes = if (modalState.isPhishingWarning) {
            R.string.modal_phishing_warning_title
        } else {
            R.string.modal_ai_warning_title
        }
        val bodyRes = if (modalState.isPhishingWarning) {
            R.string.modal_phishing_warning_body
        } else {
            R.string.modal_ai_warning_body
        }

        val titleView = TextView(context).apply {
            text = context.getString(titleRes)
            setTextColor(Color.parseColor("#1C1C1E"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 24f)
            setTypeface(Typeface.DEFAULT_BOLD)
            gravity = Gravity.CENTER
        }
        card.addView(
            titleView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(12)
            },
        )

        val bodyView = TextView(context).apply {
            text = context.getString(bodyRes)
            setTextColor(Color.parseColor("#1C1C1E"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
            gravity = Gravity.CENTER
            setLineSpacing(dp(4).toFloat(), 1.1f)
        }
        card.addView(
            bodyView,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(16)
            },
        )

        val reasonBadge = TextView(context).apply {
            val reason = modalState.plainReason.ifBlank { context.getString(R.string.shield_offline_badge) }
            text = if (modalState.sourceAppName.isNotBlank()) {
                "${modalState.sourceAppName} · $reason"
            } else {
                reason
            }
            setTextColor(Color.parseColor("#8A4B00"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            gravity = Gravity.CENTER
            setPadding(dp(14), dp(10), dp(14), dp(10))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#FFF4E5"))
                cornerRadius = dp(14).toFloat()
                setStroke(dp(1), Color.parseColor("#FF9500"))
            }
        }
        card.addView(
            reasonBadge,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(24)
            },
        )

        // Primary Safe Default Action: Oversized >= 60dp "Take Me Back"
        val takeMeBackButton = Button(context).apply {
            text = context.getString(R.string.modal_take_me_back)
            isAllCaps = false
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
            setTypeface(Typeface.DEFAULT_BOLD)
            minHeight = dp(60)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#007AFF"))
                cornerRadius = dp(18).toFloat()
            }
            setOnClickListener { onTakeMeBack() }
        }
        card.addView(
            takeMeBackButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(14)
            },
        )

        // Secondary Explicit Action: >= 56dp "Acknowledge & Continue"
        val acknowledgeButton = Button(context).apply {
            text = context.getString(R.string.modal_acknowledge_continue)
            isAllCaps = false
            setTextColor(Color.parseColor("#3A3A3C"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            minHeight = dp(56)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#F2F2F7"))
                cornerRadius = dp(16).toFloat()
                setStroke(dp(1), Color.parseColor("#C7C7CC"))
            }
            setOnClickListener { onAcknowledge() }
        }
        card.addView(
            acknowledgeButton,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ),
        )

        val cardParams = FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.CENTER,
        )
        root.addView(card, cardParams)
        return root
    }

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        context.resources.displayMetrics,
    ).toInt()
}
