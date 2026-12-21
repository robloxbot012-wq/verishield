package com.verishield.app.services

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.ContactsContract
import android.telecom.Call
import android.telecom.CallScreeningService
import androidx.core.content.ContextCompat
import com.verishield.app.bridge.VeriShieldNativeBridge
import com.verishield.app.data.VeriShieldStateStore
import com.verishield.app.model.CallScreenVerdict
import com.verishield.app.model.RiskLevel

/**
 * Pure, JVM-testable pre-ring offline call-screening evaluator backed by [VeriShieldNativeBridge.screenCall].
 * Tracks recent call bursts in memory with zero network access.
 */
class CallScreeningEvaluator(
    private val burstWindowMs: Long = 10 * 60_000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val bridgeScreenCall: (
        callerNumber: String,
        userNumber: String,
        recentBurstCount: Int,
        isInContacts: Boolean,
    ) -> CallScreenVerdict = VeriShieldNativeBridge::screenCall,
) {
    private val recentAttempts = HashMap<String, MutableList<Long>>()

    data class ScreeningAction(
        val verdict: CallScreenVerdict,
        val disallowCall: Boolean,
        val rejectCall: Boolean,
        val silenceCall: Boolean,
        val recentBurstCount: Int,
    )

    fun evaluateIncomingCall(
        callerNumber: String,
        userNumber: String,
        isInContacts: Boolean,
    ): ScreeningAction {
        val now = clockMs()
        val key = callerNumber.filter { it.isDigit() || it == '+' }.ifEmpty { "unknown" }
        val burstCount = synchronized(recentAttempts) {
            val timestamps = recentAttempts.getOrPut(key) { mutableListOf() }
            timestamps.removeAll { now - it > burstWindowMs }
            timestamps.add(now)
            timestamps.size
        }

        val verdict = bridgeScreenCall(callerNumber, userNumber, burstCount, isInContacts)
        val disallow = verdict.shouldBlockOrWarn && verdict.riskLevel == RiskLevel.HIGH_RISK_SCAM
        val silence = verdict.shouldBlockOrWarn && !disallow

        return ScreeningAction(
            verdict = verdict,
            disallowCall = disallow,
            rejectCall = disallow,
            silenceCall = silence,
            recentBurstCount = burstCount,
        )
    }
}

/**
 * Native Android [CallScreeningService] running 100% offline pre-ring scam call verification.
 */
class VeriShieldCallScreeningService : CallScreeningService() {

    private val evaluator = CallScreeningEvaluator()

    override fun onScreenCall(callDetails: Call.Details) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            callDetails.callDirection != Call.Details.DIRECTION_INCOMING
        ) {
            respondToCall(callDetails, CallResponse.Builder().build())
            return
        }

        val callerNumber = callDetails.handle?.schemeSpecificPart.orEmpty()
        val isInContacts = isNumberInContacts(this, callerNumber)
        val action = evaluator.evaluateIncomingCall(
            callerNumber = callerNumber,
            userNumber = "",
            isInContacts = isInContacts,
        )

        val response = CallResponse.Builder()
            .setDisallowCall(action.disallowCall)
            .setRejectCall(action.rejectCall)
            .setSilenceCall(action.silenceCall)
            .setSkipCallLog(false)
            .setSkipNotification(false)
            .build()

        respondToCall(callDetails, response)

        val primaryReason = action.verdict.reasons.firstOrNull() ?: "Screened offline"
        val displayCaller = callerNumber.ifBlank { "Unknown Caller" }
        VeriShieldStateStore.recordCallScreened(
            wasBlockedOrWarned = action.verdict.shouldBlockOrWarn,
            headline = if (action.disallowCall) {
                "Blocked suspected scam call ($displayCaller)"
            } else if (action.verdict.shouldBlockOrWarn) {
                "Warned on suspicious caller ($displayCaller)"
            } else {
                "Screened safe call ($displayCaller)"
            },
            plainSummary = primaryReason,
            riskLevel = action.verdict.riskLevel,
            confidence = action.verdict.confidence,
        )

        if (action.verdict.shouldBlockOrWarn) {
            NotificationHelper.postCallScreenWarning(this, displayCaller, primaryReason)
        }
    }

    private fun isNumberInContacts(context: Context, phoneNumber: String): Boolean {
        if (phoneNumber.isBlank()) return false
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS) ==
            PackageManager.PERMISSION_GRANTED
        if (!granted) return false

        return runCatching {
            val uri = Uri.withAppendedPath(
                ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
                Uri.encode(phoneNumber),
            )
            context.contentResolver.query(
                uri,
                arrayOf(ContactsContract.PhoneLookup._ID),
                null,
                null,
                null,
            )?.use { cursor ->
                cursor.moveToFirst()
            } ?: false
        }.getOrDefault(false)
    }
}
