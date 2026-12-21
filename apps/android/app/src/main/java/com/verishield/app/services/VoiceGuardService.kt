package com.verishield.app.services

import android.Manifest
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import com.verishield.app.R
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.model.GuardKind
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Live Offline Acoustic Voice Guard (`foregroundServiceType="microphone"`).
 *
 * Captures 16 kHz mono 16-bit PCM speakerphone / VoIP audio in 20 ms frames (320 samples),
 * accumulates 1-second offline analysis windows for [VeriShieldNativeBridge.analyzeVoicePcm],
 * and posts Stage-1 visual + tactile haptic alerts when synthetic AI voice patterns appear
 * (ZERO TTS, ZERO cloud audio uploads!).
 */
class VoiceGuardService : Service() {

    private val running = AtomicBoolean(false)
    private var workerThread: Thread? = null
    private var lastAlertEpochMs: Long = 0L

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }

        val hasMicPermission = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED

        if (!hasMicPermission) {
            VeriShieldStateStore.setGuardActive(
                kind = GuardKind.VOICE_GUARD,
                active = false,
                detail = "Microphone permission required for live voice guard",
            )
            stopSelf()
            return START_NOT_STICKY
        }

        val notification = NotificationHelper.buildForegroundGuardNotification(
            context = this,
            title = getString(R.string.guard_voice_guard),
            body = getString(R.string.shield_offline_badge),
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            startForeground(
                NotificationHelper.NOTIF_ID_VOICE_FOREGROUND,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
            )
        } else {
            startForeground(NotificationHelper.NOTIF_ID_VOICE_FOREGROUND, notification)
        }

        startAudioCaptureLoop()
        return START_NOT_STICKY
    }

    private fun startAudioCaptureLoop() {
        if (!running.compareAndSet(false, true)) return

        VeriShieldStateStore.setGuardActive(
            kind = GuardKind.VOICE_GUARD,
            active = true,
            detail = "Listening locally at 16 kHz (20 ms PCM frames)",
        )

        workerThread = Thread({
            val minBufBytes = AudioRecord.getMinBufferSize(
                SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(FRAME_SAMPLES_20MS * 4)

            val recorder = runCatching {
                AudioRecord(
                    MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                    SAMPLE_RATE_HZ,
                    AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT,
                    minBufBytes * 2,
                )
            }.getOrNull()

            if (recorder == null || recorder.state != AudioRecord.STATE_INITIALIZED) {
                running.set(false)
                stopSelf()
                return@Thread
            }

            val frame20ms = ShortArray(FRAME_SAMPLES_20MS)
            val analysisWindow = ShortArray(ANALYSIS_WINDOW_SAMPLES)
            var filled = 0

            try {
                recorder.startRecording()
                while (running.get()) {
                    val read = recorder.read(frame20ms, 0, frame20ms.size)
                    if (read <= 0) continue

                    val toCopy = minOf(read, analysisWindow.size - filled)
                    System.arraycopy(frame20ms, 0, analysisWindow, filled, toCopy)
                    filled += toCopy

                    if (filled >= analysisWindow.size) {
                        val verdict = VeriShieldNativeBridge.analyzeVoicePcm(analysisWindow, SAMPLE_RATE_HZ)
                        val now = System.currentTimeMillis()
                        if (verdict.isSyntheticOrScam && now - lastAlertEpochMs >= ALERT_COOLDOWN_MS) {
                            lastAlertEpochMs = now
                            NotificationHelper.postStage1VoiceScamAlert(this, verdict.plainReason)
                            VeriShieldStateStore.recordVoiceAlert(
                                headline = getString(R.string.notif_voice_scam_title),
                                plainSummary = verdict.plainReason,
                                riskLevel = verdict.riskLevel,
                                confidence = verdict.confidence,
                                signals = verdict.signals,
                            )
                        }
                        filled = 0
                    }
                }
            } finally {
                runCatching { recorder.stop() }
                runCatching { recorder.release() }
            }
        }, "VeriShieldVoiceGuard").apply { start() }
    }

    override fun onDestroy() {
        running.set(false)
        workerThread?.interrupt()
        workerThread = null
        VeriShieldStateStore.setGuardActive(
            kind = GuardKind.VOICE_GUARD,
            active = false,
            detail = "Voice Guard stopped",
        )
        super.onDestroy()
    }

    companion object {
        const val SAMPLE_RATE_HZ = 16_000
        const val FRAME_SAMPLES_20MS = 320 // 16,000 Hz * 0.020 s
        const val ANALYSIS_WINDOW_SAMPLES = 16_000 // 1.0 s window (50 × 20 ms frames)
        const val ALERT_COOLDOWN_MS = 12_000L

        const val ACTION_START = "com.verishield.app.action.START_VOICE_GUARD"
        const val ACTION_STOP = "com.verishield.app.action.STOP_VOICE_GUARD"

        fun createStartIntent(context: Context): Intent =
            Intent(context, VoiceGuardService::class.java).apply { action = ACTION_START }

        fun createStopIntent(context: Context): Intent =
            Intent(context, VoiceGuardService::class.java).apply { action = ACTION_STOP }
    }
}
