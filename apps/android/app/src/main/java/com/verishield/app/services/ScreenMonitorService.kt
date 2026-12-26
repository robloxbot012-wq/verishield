package com.verishield.app.services

import android.app.Activity
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.Image
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import com.verishield.app.R
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.model.GuardKind
import kotlin.math.abs

/**
 * Stage-1 Automatic Background Screen Shield (`foregroundServiceType="mediaProjection"`).
 *
 * Captures adaptive change-throttled 256×256 RGBA frames locally on-device with zero network
 * usage, skips static frames to preserve battery on low-end phones, analyzes frames through
 * [VeriShieldNativeBridge.analyzeRgbaFrame], and emits calm Stage-1 visual + haptic alerts
 * (ZERO TTS!).
 */
class ScreenMonitorService : Service() {

    private var mediaProjection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var imageReader: ImageReader? = null
    private var captureThread: HandlerThread? = null
    private var captureHandler: Handler? = null

    private var lastAnalyzedTimestampMs: Long = 0L
    private var lastFrameSignature: Long = Long.MIN_VALUE

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }

        val notification = NotificationHelper.buildForegroundGuardNotification(
            context = this,
            title = getString(R.string.guard_screen_shield),
            body = getString(R.string.shield_offline_badge),
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NotificationHelper.NOTIF_ID_SCREEN_FOREGROUND,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION,
            )
        } else {
            startForeground(NotificationHelper.NOTIF_ID_SCREEN_FOREGROUND, notification)
        }

        val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED)
            ?: Activity.RESULT_CANCELED
        val projectionData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(EXTRA_PROJECTION_DATA, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(EXTRA_PROJECTION_DATA)
        }

        if (resultCode == Activity.RESULT_OK && projectionData != null) {
            startProjectionCapture(resultCode, projectionData)
            VeriShieldStateStore.setGuardActive(
                kind = GuardKind.SCREEN_SHIELD,
                active = true,
                detail = "Live 256×256 offline screen analysis active",
            )
        } else {
            VeriShieldStateStore.setGuardActive(
                kind = GuardKind.SCREEN_SHIELD,
                active = false,
                detail = "Awaiting MediaProjection permission",
            )
            stopSelf()
        }

        return START_NOT_STICKY
    }

    private fun startProjectionCapture(resultCode: Int, data: Intent) {
        stopProjectionCapture()

        val manager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
            ?: return
        val projection = manager.getMediaProjection(resultCode, data) ?: return
        mediaProjection = projection

        val thread = HandlerThread("VeriShieldScreenCapture").apply { start() }
        captureThread = thread
        val handler = Handler(thread.looper)
        captureHandler = handler

        projection.registerCallback(
            object : MediaProjection.Callback() {
                override fun onStop() {
                    stopSelf()
                }
            },
            handler,
        )

        val reader = ImageReader.newInstance(
            CAPTURE_WIDTH,
            CAPTURE_HEIGHT,
            PixelFormat.RGBA_8888,
            2,
        )
        imageReader = reader

        reader.setOnImageAvailableListener(
            { imgReader ->
                val image = runCatching { imgReader.acquireLatestImage() }.getOrNull() ?: return@setOnImageAvailableListener
                try {
                    processCapturedImage(image)
                } finally {
                    image.close()
                }
            },
            handler,
        )

        val densityDpi = resources.displayMetrics.densityDpi
        virtualDisplay = projection.createVirtualDisplay(
            "VeriShieldScreenShield",
            CAPTURE_WIDTH,
            CAPTURE_HEIGHT,
            densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            reader.surface,
            null,
            handler,
        )
    }

    private fun processCapturedImage(image: Image) {
        val now = System.currentTimeMillis()
        if (now - lastAnalyzedTimestampMs < MIN_ANALYZE_INTERVAL_MS) return

        val rgba = extractTightRgbaBuffer(image, CAPTURE_WIDTH, CAPTURE_HEIGHT) ?: return
        val signature = computeQuickFrameSignature(rgba)
        if (lastFrameSignature != Long.MIN_VALUE && abs(signature - lastFrameSignature) < FRAME_DELTA_THRESHOLD) {
            return
        }

        lastAnalyzedTimestampMs = now
        lastFrameSignature = signature

        val verdict = VeriShieldNativeBridge.analyzeRgbaFrame(rgba, CAPTURE_WIDTH, CAPTURE_HEIGHT)
        when (val stage1 = TwoStageInterventionCoordinator.Shared.onMediaVerdict(verdict)) {
            is Stage1EvaluationResult.EmitVisualHapticAlert -> {
                NotificationHelper.postStage1AiContentAlert(this, stage1.verdict.plainReason)
                val activeApp = VeriShieldStateStore.lastForegroundAppName ?: "Visual Shield"
                VeriShieldStateStore.recordAiMediaFlagged(
                    headline = getString(R.string.notif_ai_detected_title),
                    plainSummary = stage1.verdict.plainReason,
                    sourceLabel = "Email & Apps · $activeApp",
                    riskLevel = stage1.verdict.riskLevel,
                    confidence = stage1.verdict.confidence,
                    signals = stage1.verdict.signals,
                    sourceAppName = activeApp,
                )
            }
            Stage1EvaluationResult.NoAlert -> Unit
        }
    }

    private fun extractTightRgbaBuffer(image: Image, width: Int, height: Int): ByteArray? {
        val plane = image.planes.firstOrNull() ?: return null
        val buffer = plane.buffer ?: return null
        val pixelStride = plane.pixelStride
        val rowStride = plane.rowStride
        val out = ByteArray(width * height * 4)

        val rowBytes = ByteArray(rowStride)
        for (y in 0 until height) {
            val rowStart = y * rowStride
            if (rowStart + width * pixelStride > buffer.limit()) break
            buffer.position(rowStart)
            val copyLen = minOf(rowStride, buffer.remaining())
            buffer.get(rowBytes, 0, copyLen)
            for (x in 0 until width) {
                val src = x * pixelStride
                val dst = (y * width + x) * 4
                if (src + 3 < copyLen) {
                    out[dst] = rowBytes[src]
                    out[dst + 1] = rowBytes[src + 1]
                    out[dst + 2] = rowBytes[src + 2]
                    out[dst + 3] = rowBytes[src + 3]
                }
            }
        }
        return out
    }

    private fun stopProjectionCapture() {
        runCatching { virtualDisplay?.release() }
        virtualDisplay = null
        runCatching { imageReader?.close() }
        imageReader = null
        runCatching { mediaProjection?.stop() }
        mediaProjection = null
        runCatching { captureThread?.quitSafely() }
        captureThread = null
        captureHandler = null
    }

    override fun onDestroy() {
        stopProjectionCapture()
        VeriShieldStateStore.setGuardActive(
            kind = GuardKind.SCREEN_SHIELD,
            active = false,
            detail = "Screen Shield stopped",
        )
        super.onDestroy()
    }

    companion object {
        const val CAPTURE_WIDTH = 256
        const val CAPTURE_HEIGHT = 256
        const val MIN_ANALYZE_INTERVAL_MS = 1_500L
        const val FRAME_DELTA_THRESHOLD = 48L

        const val ACTION_START = "com.verishield.app.action.START_SCREEN_MONITOR"
        const val ACTION_STOP = "com.verishield.app.action.STOP_SCREEN_MONITOR"
        const val EXTRA_RESULT_CODE = "extra_result_code"
        const val EXTRA_PROJECTION_DATA = "extra_projection_data"

        fun createStartIntent(context: Context, resultCode: Int, projectionData: Intent): Intent =
            Intent(context, ScreenMonitorService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_RESULT_CODE, resultCode)
                putExtra(EXTRA_PROJECTION_DATA, projectionData)
            }

        fun createStopIntent(context: Context): Intent =
            Intent(context, ScreenMonitorService::class.java).apply {
                action = ACTION_STOP
            }

        internal fun computeQuickFrameSignature(rgba: ByteArray): Long {
            if (rgba.size < 4) return 0L
            var acc = 0L
            val step = maxOf(4, (rgba.size / 256) and 0xFFFFFFFC.toInt())
            var i = 0
            while (i + 2 < rgba.size) {
                val r = rgba[i].toInt() and 0xFF
                val g = rgba[i + 1].toInt() and 0xFF
                val b = rgba[i + 2].toInt() and 0xFF
                acc += (r + g + b)
                i += step
            }
            return acc
        }
    }
}
