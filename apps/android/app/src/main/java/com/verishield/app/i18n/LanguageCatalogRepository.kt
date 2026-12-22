package com.verishield.app.i18n

import android.content.Context
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import com.verishield.app.model.LanguageOption
import com.verishield.app.model.LocalizedModalStrings
import org.json.JSONObject
import java.io.InputStream
import java.nio.charset.StandardCharsets

/**
 * 100% offline repository for all 125 bundled VeriShield languages (`assets/languages.json`)
 * and live per-app locale switching via `AppCompatDelegate.setApplicationLocales`.
 */
class LanguageCatalogRepository(
    val languages: List<LanguageOption>,
) {
    fun search(query: String): List<LanguageOption> {
        val trimmed = query.trim()
        if (trimmed.isEmpty()) return languages
        val needle = trimmed.lowercase()
        return languages.filter { lang ->
            lang.nameEn.lowercase().contains(needle) ||
                lang.nameNative.lowercase().contains(needle) ||
                lang.code.lowercase().contains(needle)
        }
    }

    fun findByCode(code: String): LanguageOption? {
        val normalized = code.trim().replace('_', '-')
        return languages.firstOrNull { it.code.equals(normalized, ignoreCase = true) }
            ?: languages.firstOrNull {
                val base = normalized.substringBefore('-')
                it.code.equals(base, ignoreCase = true)
            }
    }

    fun rtlLanguages(): List<LanguageOption> = languages.filter { it.rtl }

    fun applyLanguage(language: LanguageOption) {
        val localeList = LocaleListCompat.forLanguageTags(language.code)
        AppCompatDelegate.setApplicationLocales(localeList)
    }

    fun currentSelectedLanguageCode(): String {
        val locales = AppCompatDelegate.getApplicationLocales()
        if (!locales.isEmpty) {
            val tag = locales[0]?.toLanguageTag()
            if (!tag.isNullOrBlank()) {
                return findByCode(tag)?.code ?: tag
            }
        }
        return "en"
    }

    companion object {
        const val ASSET_PATH = "languages.json"

        fun fromAssets(context: Context): LanguageCatalogRepository {
            return runCatching {
                context.assets.open(ASSET_PATH).use { fromStream(it) }
            }.getOrElse {
                LanguageCatalogRepository(defaultFallbackList())
            }
        }

        fun fromStream(inputStream: InputStream): LanguageCatalogRepository {
            val text = inputStream.bufferedReader(StandardCharsets.UTF_8).readText()
            return fromJson(text)
        }

        fun fromJson(jsonText: String): LanguageCatalogRepository {
            val root = JSONObject(jsonText)
            val arr = root.getJSONArray("languages")
            val parsed = buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val code = obj.getString("code")
                    val rtl = obj.optBoolean("rtl", false)
                    val alertsObj = obj.optJSONObject("alerts")
                    val alerts = alertsObj?.let {
                        LocalizedModalStrings(
                            langCode = code,
                            rtl = rtl,
                            notifAiDetectedTitle = it.optString("notif_ai_detected_title", ""),
                            notifAiDetectedBody = it.optString("notif_ai_detected_body", ""),
                            notifVoiceScamTitle = it.optString("notif_voice_scam_title", ""),
                            notifVoiceScamBody = it.optString("notif_voice_scam_body", ""),
                            modalAiWarningTitle = it.optString("modal_ai_warning_title", ""),
                            modalAiWarningBody = it.optString("modal_ai_warning_body", ""),
                            modalPhishingWarningTitle = it.optString(
                                "modal_phishing_warning_title",
                                "Scam Website Warning",
                            ),
                            modalPhishingWarningBody = it.optString(
                                "modal_phishing_warning_body",
                                "This is a scam website. It might steal your personal information or money.",
                            ),
                            modalTakeMeBack = it.optString("modal_take_me_back", ""),
                            modalAcknowledgeContinue = it.optString("modal_acknowledge_continue", ""),
                        )
                    }
                    val stringsObj = obj.optJSONObject("strings")
                    val stringsMap = buildMap<String, String> {
                        if (stringsObj != null) {
                            val keys = stringsObj.keys()
                            while (keys.hasNext()) {
                                val k = keys.next()
                                put(k, stringsObj.optString(k, ""))
                            }
                        }
                    }
                    add(
                        LanguageOption(
                            code = code,
                            androidQualifier = obj.optString("android_qualifier", "values"),
                            nameEn = obj.getString("name_en"),
                            nameNative = obj.getString("name_native"),
                            rtl = rtl,
                            alerts = alerts,
                            strings = stringsMap,
                        ),
                    )
                }
            }
            return LanguageCatalogRepository(parsed)
        }

        private fun defaultFallbackList(): List<LanguageOption> = listOf(
            LanguageOption("en", "values", "English", "English", false),
            LanguageOption("zh-HK", "values-zh-rHK", "Chinese (Hong Kong)", "繁體中文（香港）", false),
            LanguageOption("zh-TW", "values-zh-rTW", "Chinese (Taiwan)", "繁體中文（台灣）", false),
            LanguageOption("zh-CN", "values-zh-rCN", "Chinese (Simplified)", "简体中文", false),
            LanguageOption("ar", "values-ar", "Arabic", "العربية", true),
        )
    }
}
