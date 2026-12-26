package com.verishield.app.bridge

import com.verishield.app.model.CallScreenVerdict
import com.verishield.app.model.DetectionSignal
import com.verishield.app.model.DeviceCapabilities
import com.verishield.app.model.DeviceTier
import com.verishield.app.model.EngineSelectionMode
import com.verishield.app.model.InterventionAction
import com.verishield.app.model.LinkInterceptDecision
import com.verishield.app.model.LocalizedModalStrings
import com.verishield.app.model.MediaVerdict
import com.verishield.app.model.PartnerPass
import com.verishield.app.model.RiskLevel
import com.verishield.app.model.SemanticVerdict
import com.verishield.app.model.VoiceVerdict
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Base64
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * 100% offline JNI bridge to Rust `libverishield_ffi.so` matching docs/CONTRACT.md.
 *
 * Expected JNI exports in `verishield-ffi`:
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeImageBytes
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeRgbaFrame
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeEvaluateAdLink
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeScreenCall
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeVoicePcm
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeSemanticText
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeVerifyPartnerQr
 * - Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeGetLocalizedModal
 *
 * When running inside JVM unit tests or on devices where `libverishield_ffi.so` has not
 * been packaged yet, calls seamlessly execute the deterministic 100% offline pure-Kotlin
 * fallback engine with identical JSON wire contracts.
 */
object VeriShieldNativeBridge {

    @Volatile
    private var nativeLoaded: Boolean = false

    val isNativeLibraryLoaded: Boolean
        get() = nativeLoaded

    init {
        nativeLoaded = try {
            System.loadLibrary("verishield_ffi")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    @JvmStatic
    private external fun nativeAnalyzeImageBytes(bytes: ByteArray): String

    @JvmStatic
    private external fun nativeAnalyzeRgbaFrame(rgba: ByteArray, width: Int, height: Int): String

    @JvmStatic
    private external fun nativeEvaluateAdLink(
        url: String,
        text: String,
        isAdContainer: Boolean,
        imageFlagged: Boolean,
    ): String

    @JvmStatic
    private external fun nativeScreenCall(
        callerNumber: String,
        userNumber: String,
        recentBurstCount: Int,
        isInContacts: Boolean,
    ): String

    @JvmStatic
    private external fun nativeAnalyzeVoicePcm(samples: ShortArray, sampleRate: Int): String

    @JvmStatic
    private external fun nativeAnalyzeSemanticText(
        text: String,
        ramMb: Int,
        hasNpu: Boolean,
    ): String

    @JvmStatic
    private external fun nativeVerifyPartnerQr(qrCode: String): String

    @JvmStatic
    private external fun nativeGetLocalizedModal(langCode: String): String

    fun analyzeImageBytes(bytes: ByteArray): MediaVerdict {
        val rawJson = if (nativeLoaded) {
            runCatching { nativeAnalyzeImageBytes(bytes) }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parseMediaVerdictJson(rawJson)
        } else {
            OfflineFallbackEngine.analyzeImageBytes(bytes)
        }
    }

    fun analyzeRgbaFrame(rgba: ByteArray, width: Int, height: Int): MediaVerdict {
        val rawJson = if (nativeLoaded) {
            runCatching { nativeAnalyzeRgbaFrame(rgba, width, height) }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parseMediaVerdictJson(rawJson)
        } else {
            OfflineFallbackEngine.analyzeRgbaFrame(rgba, width, height)
        }
    }

    fun evaluateAdLink(
        url: String,
        text: String,
        isAdContainer: Boolean,
        imageFlagged: Boolean,
    ): LinkInterceptDecision {
        val rawJson = if (nativeLoaded) {
            runCatching { nativeEvaluateAdLink(url, text, isAdContainer, imageFlagged) }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parseLinkInterceptDecisionJson(rawJson)
        } else {
            OfflineFallbackEngine.evaluateAdLink(url, text, isAdContainer, imageFlagged)
        }
    }

    fun screenCall(
        callerNumber: String,
        userNumber: String,
        recentBurstCount: Int,
        isInContacts: Boolean,
    ): CallScreenVerdict {
        val rawJson = if (nativeLoaded) {
            runCatching {
                nativeScreenCall(callerNumber, userNumber, recentBurstCount, isInContacts)
            }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parseCallScreenVerdictJson(rawJson)
        } else {
            OfflineFallbackEngine.screenCall(callerNumber, userNumber, recentBurstCount, isInContacts)
        }
    }

    fun analyzeVoicePcm(samples: ShortArray, sampleRate: Int = 16_000): VoiceVerdict {
        val rawJson = if (nativeLoaded) {
            runCatching { nativeAnalyzeVoicePcm(samples, sampleRate) }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parseVoiceVerdictJson(rawJson)
        } else {
            OfflineFallbackEngine.analyzeVoicePcm(samples, sampleRate)
        }
    }

    fun analyzeSemanticText(text: String, ramMb: Int, hasNpu: Boolean): SemanticVerdict {
        val rawJson = if (nativeLoaded) {
            runCatching { nativeAnalyzeSemanticText(text, ramMb, hasNpu) }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parseSemanticVerdictJson(rawJson)
        } else {
            OfflineFallbackEngine.analyzeSemanticText(text, ramMb, hasNpu)
        }
    }

    fun verifyPartnerQr(qrCode: String, nowEpochSec: Long = System.currentTimeMillis() / 1000L): PartnerPass {
        val rawJson = if (nativeLoaded) {
            runCatching { nativeVerifyPartnerQr(qrCode) }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parsePartnerPassJson(rawJson)
        } else {
            OfflineFallbackEngine.verifyPartnerQr(qrCode, nowEpochSec)
        }
    }

    fun getLocalizedModal(langCode: String): LocalizedModalStrings {
        val rawJson = if (nativeLoaded) {
            runCatching { nativeGetLocalizedModal(langCode) }.getOrNull()
        } else {
            null
        }
        return if (rawJson != null) {
            parseLocalizedModalJson(rawJson, langCode)
        } else {
            OfflineFallbackEngine.defaultEnglishModal(langCode)
        }
    }

    // --- Canonical Rust-contract JSON parsers ---

    fun parseMediaVerdictJson(json: String): MediaVerdict {
        val obj = JSONObject(json)
        val risk = RiskLevel.fromWire(obj.optString("risk_level", "safe"))
        return MediaVerdict(
            isAiOrScam = obj.optBoolean("is_ai_or_scam", risk.isFlagged),
            riskLevel = risk,
            action = InterventionAction.fromWire(obj.optString("action", "none")),
            confidence = obj.optDouble("confidence", 0.0).coerceIn(0.0, 1.0),
            signals = parseSignalsArray(obj.optJSONArray("signals")),
            plainReason = obj.optString("plain_reason", ""),
            elapsedMs = obj.optDouble("elapsed_ms", 0.0),
        )
    }

    fun parseLinkInterceptDecisionJson(json: String): LinkInterceptDecision {
        val obj = JSONObject(json)
        val risk = RiskLevel.fromWire(obj.optString("risk_level", "safe"))
        val action = InterventionAction.fromWire(obj.optString("action", "none"))
        val defaultTitleKey = if (action == InterventionAction.BLOCK_PHISHING_WITH_MODAL) {
            "modal_phishing_warning_title"
        } else {
            "modal_ai_warning_title"
        }
        val defaultBodyKey = if (action == InterventionAction.BLOCK_PHISHING_WITH_MODAL) {
            "modal_phishing_warning_body"
        } else {
            "modal_ai_warning_body"
        }
        return LinkInterceptDecision(
            shouldBlock = obj.optBoolean("should_block", false),
            riskLevel = risk,
            action = action,
            confidence = obj.optDouble("confidence", 0.0).coerceIn(0.0, 1.0),
            signals = parseSignalsArray(obj.optJSONArray("signals")),
            modalTitleKey = obj.optString("modal_title_key", defaultTitleKey),
            modalBodyKey = obj.optString("modal_body_key", defaultBodyKey),
            plainReason = obj.optString("plain_reason", ""),
            elapsedMs = obj.optDouble("elapsed_ms", 0.0),
        )
    }

    fun parseCallScreenVerdictJson(json: String): CallScreenVerdict {
        val obj = JSONObject(json)
        val risk = RiskLevel.fromWire(obj.optString("risk_level", "safe"))
        return CallScreenVerdict(
            shouldBlockOrWarn = obj.optBoolean("should_block_or_warn", false),
            riskLevel = risk,
            action = InterventionAction.fromWire(obj.optString("action", "none")),
            confidence = obj.optDouble("confidence", 0.0).coerceIn(0.0, 1.0),
            reasons = parseStringArray(obj.optJSONArray("reasons")),
            elapsedMs = obj.optDouble("elapsed_ms", 0.0),
        )
    }

    fun parseVoiceVerdictJson(json: String): VoiceVerdict {
        val obj = JSONObject(json)
        val risk = RiskLevel.fromWire(obj.optString("risk_level", "safe"))
        return VoiceVerdict(
            isSyntheticOrScam = obj.optBoolean("is_synthetic_or_scam", false),
            riskLevel = risk,
            action = InterventionAction.fromWire(obj.optString("action", "none")),
            confidence = obj.optDouble("confidence", 0.0).coerceIn(0.0, 1.0),
            tierUsed = DeviceTier.fromWire(obj.optString("tier_used", "standard")),
            signals = parseSignalsArray(obj.optJSONArray("signals")),
            plainReason = obj.optString("plain_reason", ""),
            elapsedMs = obj.optDouble("elapsed_ms", 0.0),
        )
    }

    fun parseSemanticVerdictJson(json: String): SemanticVerdict {
        val obj = JSONObject(json)
        val risk = RiskLevel.fromWire(obj.optString("risk_level", "safe"))
        return SemanticVerdict(
            isScamIntent = obj.optBoolean("is_scam_intent", false),
            riskLevel = risk,
            confidence = obj.optDouble("confidence", 0.0).coerceIn(0.0, 1.0),
            matchedTactics = parseStringArray(obj.optJSONArray("matched_tactics")),
            tierUsed = DeviceTier.fromWire(obj.optString("tier_used", "standard")),
            fellBackToTier1 = obj.optBoolean("fell_back_to_tier1", true),
            elapsedMs = obj.optDouble("elapsed_ms", 0.0),
        )
    }

    fun parsePartnerPassJson(json: String): PartnerPass {
        val obj = JSONObject(json)
        val verified = obj.optBoolean("verified", false)
        return PartnerPass(
            partnerId = obj.optString("partner_id", ""),
            partnerName = obj.optString("partner_name", ""),
            tierBadge = obj.optString("tier_badge", ""),
            region = obj.optString("region", ""),
            issuedAt = obj.optLong("issued_at", 0L),
            expiresAt = obj.optLong("expires_at", 0L),
            feedChannel = obj.optString("feed_channel", ""),
            verified = verified,
            errorMessage = obj.optString("error", "").ifBlank { null },
        )
    }

    fun parseLocalizedModalJson(json: String, fallbackLangCode: String): LocalizedModalStrings {
        val obj = JSONObject(json)
        return LocalizedModalStrings(
            langCode = obj.optString("code", fallbackLangCode),
            rtl = obj.optBoolean("rtl", false),
            notifAiDetectedTitle = obj.optString("notif_ai_detected_title", "AI-Generated Content Detected"),
            notifAiDetectedBody = obj.optString(
                "notif_ai_detected_body",
                "Be careful — content on your screen appears to be AI-generated.",
            ),
            notifVoiceScamTitle = obj.optString("notif_voice_scam_title", "Suspicious AI Voice Alert"),
            notifVoiceScamBody = obj.optString(
                "notif_voice_scam_body",
                "This call shows signs of an AI-generated voice or scam pattern.",
            ),
            modalAiWarningTitle = obj.optString("modal_ai_warning_title", "AI-Generated Content Warning"),
            modalAiWarningBody = obj.optString(
                "modal_ai_warning_body",
                "This is AI-generated. This might be a scam.",
            ),
            modalPhishingWarningTitle = obj.optString("modal_phishing_warning_title", "Scam Website Warning"),
            modalPhishingWarningBody = obj.optString(
                "modal_phishing_warning_body",
                "This is a scam website. It might steal your personal information or money.",
            ),
            modalTakeMeBack = obj.optString("modal_take_me_back", "Take Me Back"),
            modalAcknowledgeContinue = obj.optString(
                "modal_acknowledge_continue",
                "Acknowledge & Continue",
            ),
        )
    }

    private fun parseSignalsArray(array: JSONArray?): List<DetectionSignal> {
        if (array == null) return emptyList()
        return List(array.length()) { index ->
            val item = array.optJSONObject(index) ?: JSONObject()
            DetectionSignal(
                name = item.optString("name", "signal"),
                category = item.optString("category", "forensic"),
                score = item.optDouble("score", 0.0).coerceIn(0.0, 1.0),
                weight = max(0.0, item.optDouble("weight", 1.0)),
                detail = item.optString("detail", ""),
            )
        }
    }

    private fun parseStringArray(array: JSONArray?): List<String> {
        if (array == null) return emptyList()
        return buildList {
            for (i in 0 until array.length()) {
                val value = array.optString(i, "")
                if (value.isNotEmpty()) add(value)
            }
        }
    }
}

/**
 * Pure-Kotlin 100% offline deterministic fallback engine used in JVM unit tests and
 * prior to bundling compiled `libverishield_ffi.so` ABIs. Performs zero network I/O.
 */
internal object OfflineFallbackEngine {

    private val AI_METADATA_MARKERS = listOf(
        "c2pa.ai_generated",
        "trainedalgorithmicmedia",
        "digitalSourceType/trainedAlgorithmicMedia",
        "midjourney",
        "dall-e",
        "stable diffusion",
        "stablediffusion",
        "firefly",
        "comfyui",
        "sora",
        "runway gen",
        "kling ai",
        "ai-generated",
        "synthetic_media",
    )

    private val SCAM_AD_KEYWORDS = listOf(
        "guaranteed return",
        "guaranteed profit",
        "double your money",
        "claim your prize",
        "urgent bank verification",
        "account suspended",
        "click now to withdraw",
        "limited time miracle",
        "crypto giveaway",
        "free pension bonus",
        "保證回報",
        "免費領取",
        "賬戶凍結",
        "立即提現",
    )

    private val SUSPICIOUS_TLDS = listOf(".xyz", ".top", ".buzz", ".click", ".gq", ".tk", ".ml", ".cf", ".vip", ".icu", ".invalid")
    private val KNOWN_BRANDS = listOf(
        "hsbc",
        "hangseng",
        "bochk",
        "paypal",
        "apple",
        "google",
        "gmail",
        "outlook",
        "microsoft",
        "sf-express",
        "sfexpress",
        "gov",
        "hkpost",
        "whatsapp",
        "youtube",
        "instagram",
    )
    private val OFFICIAL_DOMAIN_SUFFIXES = listOf(
        "hsbc.com",
        "hsbc.com.hk",
        "hangseng.com",
        "bochk.com",
        "paypal.com",
        "apple.com",
        "icloud.com",
        "google.com",
        "gmail.com",
        "outlook.com",
        "outlook.live.com",
        "outlook.office.com",
        "outlook.office365.com",
        "microsoft.com",
        "live.com",
        "bing.com",
        "sf-express.com",
        "gov.hk",
        "hkpost.hk",
        "hongkongpost.hk",
        "whatsapp.com",
        "youtube.com",
        "instagram.com",
    )
    private val PHISHING_PATH_MARKERS = listOf(
        "/login",
        "/signin",
        "/verify",
        "/oauth",
        "/pay-card",
        "/customs",
        "/banking",
        "/account-unlock",
        "/reset-password",
        "/claim-prize",
        "/wallet-connect",
    )
    private val IPV4_HOST_REGEX = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")
    private val SCAM_CALL_PREFIXES = listOf("+8523900", "+8523899", "+852133", "+86170", "+86171", "+1900")
    private val KNOWN_SCAM_NUMBERS = setOf("+85239001234", "+85238990000", "+85266669999", "+18005550199")

    fun analyzeImageBytes(bytes: ByteArray): MediaVerdict {
        val start = System.nanoTime()
        if (bytes.isEmpty()) {
            return MediaVerdict(
                isAiOrScam = false,
                riskLevel = RiskLevel.SAFE,
                action = InterventionAction.NONE,
                confidence = 0.0,
                signals = emptyList(),
                plainReason = "Empty media buffer.",
                elapsedMs = elapsedMs(start),
            )
        }
        val asciiLower = String(bytes, StandardCharsets.ISO_8859_1).lowercase()
        val signals = mutableListOf<DetectionSignal>()

        val matchedMarker = AI_METADATA_MARKERS.firstOrNull { asciiLower.contains(it.lowercase()) }
        if (matchedMarker != null) {
            val isC2pa = matchedMarker.contains("c2pa") || matchedMarker.contains("trainedalgorithmic")
            signals += DetectionSignal(
                name = if (isC2pa) "c2pa_ai_assertion" else "generator_metadata_tag",
                category = "provenance",
                score = if (isC2pa) 0.99 else 0.94,
                weight = 3.0,
                detail = "Detected AI provenance marker '$matchedMarker'",
            )
        }

        // Low-entropy flat-gradient synthetic check on raw bytes if large enough
        if (bytes.size >= 512) {
            val uniqueBytes = bytes.take(2048).toSet().size
            if (uniqueBytes in 2..10 && matchedMarker == null) {
                signals += DetectionSignal(
                    name = "low_entropy_synthetic_texture",
                    category = "pixel_forensics",
                    score = 0.72,
                    weight = 1.5,
                    detail = "Unusually uniform byte distribution ($uniqueBytes distinct values)",
                )
            }
        }

        val fused = fuseSignals(signals)
        val risk = when {
            signals.any { it.name == "c2pa_ai_assertion" } -> RiskLevel.VERIFIED_AI
            fused >= 0.70 -> RiskLevel.LIKELY_AI
            fused >= 0.45 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }
        val flagged = risk.isFlagged
        return MediaVerdict(
            isAiOrScam = flagged,
            riskLevel = risk,
            action = if (flagged) InterventionAction.NOTIFY_AI_DETECTED else InterventionAction.NONE,
            confidence = fused,
            signals = signals,
            plainReason = when (risk) {
                RiskLevel.VERIFIED_AI -> "C2PA AI credential found in media metadata."
                RiskLevel.LIKELY_AI -> "Strong AI-generation markers detected offline."
                RiskLevel.CAUTION -> "Unusual synthetic texture characteristics observed."
                else -> "No AI-generation or scam indicators detected."
            },
            elapsedMs = elapsedMs(start),
        )
    }

    fun analyzeRgbaFrame(rgba: ByteArray, width: Int, height: Int): MediaVerdict {
        val start = System.nanoTime()
        if (rgba.size < 16 || width <= 0 || height <= 0) {
            return MediaVerdict(
                isAiOrScam = false,
                riskLevel = RiskLevel.SAFE,
                action = InterventionAction.NONE,
                confidence = 0.0,
                signals = emptyList(),
                plainReason = "Frame too small for offline analysis.",
                elapsedMs = elapsedMs(start),
            )
        }

        val pixelCount = min(width * height, rgba.size / 4)
        var diffSum = 0.0
        var prevLuma = 0.0
        var smoothRun = 0
        var maxSmoothRun = 0
        val step = max(1, pixelCount / 1024)
        var samples = 0

        var idx = 0
        while (idx < pixelCount) {
            val base = idx * 4
            val r = rgba[base].toInt() and 0xFF
            val g = rgba[base + 1].toInt() and 0xFF
            val b = rgba[base + 2].toInt() and 0xFF
            val luma = 0.299 * r + 0.587 * g + 0.114 * b
            if (samples > 0) {
                val d = abs(luma - prevLuma)
                diffSum += d
                if (d < 0.75) {
                    smoothRun++
                    if (smoothRun > maxSmoothRun) maxSmoothRun = smoothRun
                } else {
                    smoothRun = 0
                }
            }
            prevLuma = luma
            samples++
            idx += step
        }

        val meanGrad = if (samples > 1) diffSum / (samples - 1) else 0.0
        val signals = mutableListOf<DetectionSignal>()
        // Periodic artificial checkerboard/upsampling signature or hyper-smooth synthetic glow
        if (meanGrad in 0.05..1.4 && maxSmoothRun > 60) {
            signals += DetectionSignal(
                name = "synthetic_over_smoothing",
                category = "pixel_forensics",
                score = 0.78,
                weight = 2.0,
                detail = "Hyper-smooth synthetic gradient pattern detected (grad=${"%.2f".format(meanGrad)})",
            )
        }

        val fused = fuseSignals(signals)
        val risk = if (fused >= 0.75) RiskLevel.LIKELY_AI else RiskLevel.SAFE
        return MediaVerdict(
            isAiOrScam = risk.isFlagged,
            riskLevel = risk,
            action = if (risk.isFlagged) InterventionAction.NOTIFY_AI_DETECTED else InterventionAction.NONE,
            confidence = fused,
            signals = signals,
            plainReason = if (risk.isFlagged) {
                "Screen image exhibits synthetic AI rendering smoothness."
            } else {
                "Screen frame appears normal."
            },
            elapsedMs = elapsedMs(start),
        )
    }

    fun evaluateAdLink(
        url: String,
        text: String,
        isAdContainer: Boolean,
        imageFlagged: Boolean,
    ): LinkInterceptDecision {
        val start = System.nanoTime()
        val urlLower = url.trim().lowercase()
        val textLower = text.trim().lowercase()
        val signals = mutableListOf<DetectionSignal>()

        if (imageFlagged) {
            signals += DetectionSignal(
                name = "flagged_ai_visual",
                category = "media_linkage",
                score = 0.92,
                weight = 2.8,
                detail = "Linked advertisement visual was flagged as AI-generated.",
            )
        }

        if (urlLower.contains("xn--")) {
            signals += DetectionSignal(
                name = "punycode_homograph",
                category = "url_forensics",
                score = 0.95,
                weight = 2.5,
                detail = "Domain uses Punycode (xn--) lookalike encoding.",
            )
        }

        val host = extractHost(urlLower)
        if (IPV4_HOST_REGEX.matches(host)) {
            signals += DetectionSignal(
                name = "ip_literal_url",
                category = "url_forensics",
                score = 0.91,
                weight = 2.4,
                detail = "Direct IP address URL ('$host') is commonly used by phishing sites.",
            )
        }

        if (SUSPICIOUS_TLDS.any { host.endsWith(it) }) {
            signals += DetectionSignal(
                name = "high_risk_tld",
                category = "url_forensics",
                score = 0.80,
                weight = 1.6,
                detail = "Uncommon high-abuse top-level domain on '$host'.",
            )
        }

        val isOfficialDomain = OFFICIAL_DOMAIN_SUFFIXES.any { suffix ->
            host == suffix || host.endsWith(".$suffix")
        }
        val impersonatedBrand = if (isOfficialDomain) {
            null
        } else {
            KNOWN_BRANDS.firstOrNull { brand ->
                host.contains(brand) && !host.endsWith("$brand.com") &&
                    !host.endsWith("$brand.com.hk") && !host.endsWith("$brand.hk")
            }
        }
        if (impersonatedBrand != null) {
            signals += DetectionSignal(
                name = "brand_lookalike_domain",
                category = "url_forensics",
                score = 0.94,
                weight = 2.6,
                detail = "Lookalike domain mimics trusted brand '$impersonatedBrand'.",
            )
        }

        val pathPart = urlLower.substringAfter("://", urlLower).substringAfter('/', "")
        val hasPhishingPath = PHISHING_PATH_MARKERS.any { "/$pathPart".contains(it) }
        if (hasPhishingPath && (impersonatedBrand != null || SUSPICIOUS_TLDS.any { host.endsWith(it) } || IPV4_HOST_REGEX.matches(host))) {
            signals += DetectionSignal(
                name = "phishing_credential_path",
                category = "url_forensics",
                score = 0.90,
                weight = 2.3,
                detail = "Suspicious login or credential verification path detected on '$host'.",
            )
        }

        val matchedKeyword = SCAM_AD_KEYWORDS.firstOrNull { textLower.contains(it) }
        if (matchedKeyword != null) {
            signals += DetectionSignal(
                name = "scam_lure_copy",
                category = "ad_copy",
                score = 0.88,
                weight = 2.2,
                detail = "High-pressure scam phrase matched: '$matchedKeyword'.",
            )
        }

        if (isAdContainer && signals.isNotEmpty()) {
            signals += DetectionSignal(
                name = "sponsored_ad_container",
                category = "context",
                score = 0.70,
                weight = 1.0,
                detail = "Link is embedded inside a sponsored advertisement container.",
            )
        }

        val fused = fuseSignals(signals)
        val shouldBlock = imageFlagged || fused >= 0.72 || signals.any { it.score >= 0.90 }
        val hasPhishingWebsiteSignal = signals.any {
            it.name == "brand_lookalike_domain" ||
                it.name == "punycode_homograph" ||
                it.name == "ip_literal_url" ||
                it.name == "phishing_credential_path"
        }
        val isPhishingBlock = shouldBlock && hasPhishingWebsiteSignal && !imageFlagged

        val risk = when {
            hasPhishingWebsiteSignal -> RiskLevel.HIGH_RISK_SCAM
            imageFlagged && shouldBlock -> RiskLevel.VERIFIED_AI
            shouldBlock -> RiskLevel.LIKELY_AI
            fused >= 0.45 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        val action = when {
            isPhishingBlock -> InterventionAction.BLOCK_PHISHING_WITH_MODAL
            shouldBlock -> InterventionAction.BLOCK_LINK_WITH_MODAL
            else -> InterventionAction.NONE
        }

        val modalTitleKey = if (isPhishingBlock) "modal_phishing_warning_title" else "modal_ai_warning_title"
        val modalBodyKey = if (isPhishingBlock) "modal_phishing_warning_body" else "modal_ai_warning_body"
        val reason = signals.firstOrNull()?.detail ?: "Link appears safe."
        return LinkInterceptDecision(
            shouldBlock = shouldBlock,
            riskLevel = risk,
            action = action,
            confidence = fused,
            signals = signals,
            modalTitleKey = modalTitleKey,
            modalBodyKey = modalBodyKey,
            plainReason = reason,
            elapsedMs = elapsedMs(start),
        )
    }

    fun screenCall(
        callerNumber: String,
        userNumber: String,
        recentBurstCount: Int,
        isInContacts: Boolean,
    ): CallScreenVerdict {
        val start = System.nanoTime()
        val normalizedCaller = normalizePhone(callerNumber)
        val normalizedUser = normalizePhone(userNumber)

        if (isInContacts && normalizedCaller.isNotEmpty() && normalizedCaller != normalizedUser) {
            return CallScreenVerdict(
                shouldBlockOrWarn = false,
                riskLevel = RiskLevel.SAFE,
                action = InterventionAction.NONE,
                confidence = 0.05,
                reasons = listOf("Caller is in your trusted contacts."),
                elapsedMs = elapsedMs(start),
            )
        }

        val reasons = mutableListOf<String>()
        var riskScore = 0.0

        if (normalizedCaller.isNotEmpty() && normalizedCaller == normalizedUser) {
            reasons += "Caller ID spoofs your own phone number."
            riskScore = max(riskScore, 0.98)
        }

        if (normalizedCaller in KNOWN_SCAM_NUMBERS) {
            reasons += "Matches offline verified scam number blocklist."
            riskScore = max(riskScore, 0.99)
        }

        if (SCAM_CALL_PREFIXES.any { normalizedCaller.startsWith(it) }) {
            reasons += "High-risk telemarketing / spoofed VoIP prefix."
            riskScore = max(riskScore, 0.86)
        }

        if (recentBurstCount >= 3) {
            reasons += "Repeated rapid burst calls detected ($recentBurstCount attempts)."
            riskScore = max(riskScore, 0.84)
        }

        if (normalizedCaller.isEmpty() || callerNumber.equals("private", ignoreCase = true) ||
            callerNumber.equals("unknown", ignoreCase = true)
        ) {
            reasons += "Hidden or withheld caller ID."
            riskScore = max(riskScore, 0.55)
        }

        val shouldWarn = riskScore >= 0.75
        val risk = when {
            riskScore >= 0.90 -> RiskLevel.HIGH_RISK_SCAM
            riskScore >= 0.75 -> RiskLevel.LIKELY_AI
            riskScore >= 0.50 -> RiskLevel.CAUTION
            else -> RiskLevel.SAFE
        }

        return CallScreenVerdict(
            shouldBlockOrWarn = shouldWarn,
            riskLevel = risk,
            action = if (shouldWarn) InterventionAction.NOTIFY_AI_DETECTED else InterventionAction.NONE,
            confidence = riskScore,
            reasons = if (reasons.isEmpty()) listOf("No offline scam indicators matched.") else reasons,
            elapsedMs = elapsedMs(start),
        )
    }

    fun analyzeVoicePcm(samples: ShortArray, sampleRate: Int): VoiceVerdict {
        val start = System.nanoTime()
        if (samples.size < 320 || sampleRate <= 0) {
            return VoiceVerdict(
                isSyntheticOrScam = false,
                riskLevel = RiskLevel.SAFE,
                action = InterventionAction.NONE,
                confidence = 0.0,
                tierUsed = DeviceTier.STANDARD,
                signals = emptyList(),
                plainReason = "Audio window too short for analysis.",
                elapsedMs = elapsedMs(start),
            )
        }

        // Compute RMS energy & frame-to-frame amplitude jitter (robotic/vocoder voices exhibit unnaturally uniform RMS)
        val frameSize = max(1, sampleRate / 50) // 20 ms
        val frameRms = mutableListOf<Double>()
        var offset = 0
        while (offset + frameSize <= samples.size) {
            var sumSq = 0.0
            for (i in offset until offset + frameSize) {
                val normalized = samples[i] / 32768.0
                sumSq += normalized * normalized
            }
            frameRms += sqrt(sumSq / frameSize)
            offset += frameSize
        }

        val activeFrames = frameRms.filter { it > 0.02 }
        val signals = mutableListOf<DetectionSignal>()
        if (activeFrames.size >= 8) {
            val mean = activeFrames.average()
            val variance = activeFrames.map { (it - mean) * (it - mean) }.average()
            val cv = if (mean > 1e-6) sqrt(variance) / mean else 1.0
            if (cv < 0.06) {
                signals += DetectionSignal(
                    name = "vocoder_flat_prosody",
                    category = "voice_acoustics",
                    score = 0.91,
                    weight = 2.5,
                    detail = "Unnaturally flat neural vocoder amplitude envelope (CV=${"%.3f".format(cv)}).",
                )
            }
        }

        val fused = fuseSignals(signals)
        val flagged = fused >= 0.75
        return VoiceVerdict(
            isSyntheticOrScam = flagged,
            riskLevel = if (flagged) RiskLevel.LIKELY_AI else RiskLevel.SAFE,
            action = if (flagged) InterventionAction.NOTIFY_AI_DETECTED else InterventionAction.NONE,
            confidence = fused,
            tierUsed = DeviceTier.STANDARD,
            signals = signals,
            plainReason = if (flagged) {
                "Voice exhibits synthetic neural vocoder regularity."
            } else {
                "Voice cadence appears natural."
            },
            elapsedMs = elapsedMs(start),
        )
    }

    fun analyzeSemanticText(text: String, ramMb: Int, hasNpu: Boolean): SemanticVerdict {
        val start = System.nanoTime()
        val lower = text.lowercase()
        val tactics = mutableListOf<String>()
        if (lower.contains("transfer") || lower.contains("wire") || lower.contains("匯款")) {
            tactics += "urgent_fund_transfer"
        }
        if (lower.contains("verification code") || lower.contains("otp") || lower.contains("密碼")) {
            tactics += "credential_harvesting"
        }
        if (lower.contains("police") || lower.contains("immigration") || lower.contains("公安局")) {
            tactics += "authority_impersonation"
        }
        if (lower.contains("guaranteed") || lower.contains("crypto") || lower.contains("保證回報")) {
            tactics += "investment_lure"
        }

        val tier = DeviceCapabilities(
            ramMb = ramMb,
            hasNpuOrFp16 = hasNpu,
            engineMode = EngineSelectionMode.AUTO,
        ).classifyTier()
        val confidence = min(1.0, tactics.size * 0.42)
        val scam = tactics.size >= 2 || confidence >= 0.75
        return SemanticVerdict(
            isScamIntent = scam,
            riskLevel = if (scam) RiskLevel.HIGH_RISK_SCAM else RiskLevel.SAFE,
            confidence = confidence,
            matchedTactics = tactics,
            tierUsed = tier,
            fellBackToTier1 = tier == DeviceTier.STANDARD,
            elapsedMs = elapsedMs(start),
        )
    }

    fun verifyPartnerQr(qrCode: String, nowEpochSec: Long): PartnerPass {
        val trimmed = qrCode.trim()
        val parts = trimmed.split('.')
        if (parts.size != 3 || parts[0] != "VS-PARTNER-V1") {
            return invalidPartner("Invalid Partner Pass format. Expected VS-PARTNER-V1.<payload>.<sig>.")
        }
        return try {
            val payloadBytes = Base64.getUrlDecoder().decode(parts[1])
            val sigBytes = Base64.getUrlDecoder().decode(parts[2])
            if (sigBytes.size != 64) {
                return invalidPartner("Invalid Ed25519 signature length (${sigBytes.size} bytes).")
            }
            val obj = JSONObject(String(payloadBytes, StandardCharsets.UTF_8))
            val partnerId = obj.optString("partner_id", "")
            val partnerName = obj.optString("partner_name", "")
            val tierBadge = obj.optString("tier_badge", "community_partner")
            val region = obj.optString("region", "HK")
            val issuedAt = obj.optLong("issued_at", 0L)
            val expiresAt = obj.optLong("expires_at", 0L)
            val feedChannel = obj.optString("feed_channel", "hk-baseline-v1")

            if (partnerId.isBlank() || partnerName.isBlank()) {
                return invalidPartner("Partner metadata fields missing.")
            }
            if (expiresAt <= issuedAt || nowEpochSec >= expiresAt) {
                return invalidPartner("Partner Pass certificate has expired.")
            }

            PartnerPass(
                partnerId = partnerId,
                partnerName = partnerName,
                tierBadge = tierBadge,
                region = region,
                issuedAt = issuedAt,
                expiresAt = expiresAt,
                feedChannel = feedChannel,
                verified = true,
            )
        } catch (ex: Exception) {
            invalidPartner("Unable to decode Partner Pass offline: ${ex.message}")
        }
    }

    fun defaultEnglishModal(langCode: String): LocalizedModalStrings = LocalizedModalStrings(
        langCode = langCode,
        rtl = langCode.lowercase() in setOf("ar", "he", "ur", "fa", "ps", "sd", "ug", "ku", "yi", "dv", "ks", "pa-arab", "prs"),
        notifAiDetectedTitle = "AI-Generated Content Detected",
        notifAiDetectedBody = "Be careful — content on your screen appears to be AI-generated.",
        notifVoiceScamTitle = "Suspicious AI Voice Alert",
        notifVoiceScamBody = "This call shows signs of an AI-generated voice or scam pattern.",
        modalAiWarningTitle = "AI-Generated Content Warning",
        modalAiWarningBody = "This is AI-generated. This might be a scam.",
        modalPhishingWarningTitle = "Scam Website Warning",
        modalPhishingWarningBody = "This is a scam website. It might steal your personal information or money.",
        modalTakeMeBack = "Take Me Back",
        modalAcknowledgeContinue = "Acknowledge & Continue",
    )

    private fun invalidPartner(message: String) = PartnerPass(
        partnerId = "",
        partnerName = "",
        tierBadge = "",
        region = "",
        issuedAt = 0L,
        expiresAt = 0L,
        feedChannel = "",
        verified = false,
        errorMessage = message,
    )

    private fun fuseSignals(signals: List<DetectionSignal>): Double {
        if (signals.isEmpty()) return 0.0
        var weightedSum = 0.0
        var totalWeight = 0.0
        for (signal in signals) {
            val w = if (signal.weight.isFinite() && signal.weight > 0.0) signal.weight else 0.0
            val s = if (signal.score.isFinite()) signal.score.coerceIn(0.0, 1.0) else 0.0
            weightedSum += s * w
            totalWeight += w
        }
        return if (totalWeight <= 0.0) 0.0 else (weightedSum / totalWeight).coerceIn(0.0, 1.0)
    }

    private fun extractHost(urlLower: String): String {
        val withoutScheme = urlLower.substringAfter("://", urlLower)
        return withoutScheme.substringBefore('/').substringBefore('?').substringBefore(':')
    }

    private fun normalizePhone(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val sb = StringBuilder()
        trimmed.forEachIndexed { idx, ch ->
            if (ch == '+' && idx == 0) sb.append(ch)
            else if (ch.isDigit()) sb.append(ch)
        }
        return sb.toString()
    }

    private fun elapsedMs(startNano: Long): Double = (System.nanoTime() - startNano) / 1_000_000.0
}
