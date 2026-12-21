package com.verishield.app.services

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.core.app.NotificationCompat
import com.verishield.app.MainActivity
import com.verishield.app.R

/**
 * High-visibility visual + gentle haptic alert helper for Stage-1 notifications and foreground guards.
 *
 * Strictly visual + tactile vibration ONLY — ZERO spoken speech synthesis anywhere.
 */
object NotificationHelper {

    const val CHANNEL_STAGE1_ALERTS = "verishield_stage1_alerts"
    const val CHANNEL_FOREGROUND_GUARDS = "verishield_foreground_guards"

    const val NOTIF_ID_SCREEN_FOREGROUND = 1001
    const val NOTIF_ID_VOICE_FOREGROUND = 1002
    const val NOTIF_ID_STAGE1_AI_CONTENT = 2001
    const val NOTIF_ID_STAGE1_VOICE_SCAM = 2002
    const val NOTIF_ID_CALL_SCREEN_WARNING = 2003

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return

        val stage1Channel = NotificationChannel(
            CHANNEL_STAGE1_ALERTS,
            context.getString(R.string.notif_ai_detected_title),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = context.getString(R.string.notif_ai_detected_body)
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 120, 80, 160)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }

        val foregroundChannel = NotificationChannel(
            CHANNEL_FOREGROUND_GUARDS,
            context.getString(R.string.shield_active_title),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = context.getString(R.string.shield_offline_badge)
            setShowBadge(false)
        }

        manager.createNotificationChannel(stage1Channel)
        manager.createNotificationChannel(foregroundChannel)
    }

    fun buildForegroundGuardNotification(
        context: Context,
        title: String,
        body: String,
    ): Notification {
        ensureChannels(context)
        return NotificationCompat.Builder(context, CHANNEL_FOREGROUND_GUARDS)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(createLaunchPendingIntent(context))
            .build()
    }

    fun postStage1AiContentAlert(context: Context, plainReason: String) {
        ensureChannels(context)
        triggerWarningHaptic(context)

        val title = context.getString(R.string.notif_ai_detected_title)
        val baseBody = context.getString(R.string.notif_ai_detected_body)
        val expandedBody = if (plainReason.isNotBlank()) "$baseBody\n$plainReason" else baseBody

        val notification = NotificationCompat.Builder(context, CHANNEL_STAGE1_ALERTS)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(title)
            .setContentText(baseBody)
            .setStyle(NotificationCompat.BigTextStyle().bigText(expandedBody))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(createLaunchPendingIntent(context))
            .build()

        postSafely(context, NOTIF_ID_STAGE1_AI_CONTENT, notification)
    }

    fun postStage1VoiceScamAlert(context: Context, plainReason: String) {
        ensureChannels(context)
        triggerWarningHaptic(context)

        val title = context.getString(R.string.notif_voice_scam_title)
        val baseBody = context.getString(R.string.notif_voice_scam_body)
        val expandedBody = if (plainReason.isNotBlank()) "$baseBody\n$plainReason" else baseBody

        val notification = NotificationCompat.Builder(context, CHANNEL_STAGE1_ALERTS)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(title)
            .setContentText(baseBody)
            .setStyle(NotificationCompat.BigTextStyle().bigText(expandedBody))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setAutoCancel(true)
            .setContentIntent(createLaunchPendingIntent(context))
            .build()

        postSafely(context, NOTIF_ID_STAGE1_VOICE_SCAM, notification)
    }

    fun postCallScreenWarning(context: Context, callerDisplay: String, reason: String) {
        ensureChannels(context)
        triggerWarningHaptic(context)

        val title = context.getString(R.string.guard_call_shield)
        val body = "$callerDisplay · $reason"

        val notification = NotificationCompat.Builder(context, CHANNEL_STAGE1_ALERTS)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setAutoCancel(true)
            .setContentIntent(createLaunchPendingIntent(context))
            .build()

        postSafely(context, NOTIF_ID_CALL_SCREEN_WARNING, notification)
    }

    fun triggerWarningHaptic(context: Context) {
        runCatching {
            val effect = VibrationEffect.createWaveform(
                longArrayOf(0L, 110L, 70L, 150L),
                intArrayOf(0, 180, 0, 220),
                -1,
            )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vm = context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
                vm?.defaultVibrator?.vibrate(effect)
            } else {
                @Suppress("DEPRECATION")
                val vibrator = context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
                vibrator?.vibrate(effect)
            }
        }
    }

    private fun postSafely(context: Context, id: Int, notification: Notification) {
        runCatching {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            manager?.notify(id, notification)
        }
    }

    private fun createLaunchPendingIntent(context: Context): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }
}
