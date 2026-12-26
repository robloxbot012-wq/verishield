package com.verishield.app

import com.verishield.app.i18n.LanguageCatalogRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class LanguageCatalogAndInvariantsTest {

    private fun resolveAppModuleDir(): File {
        val direct = File("src/main/assets/languages.json")
        if (direct.exists()) return File(".").canonicalFile
        val nested = File("app/src/main/assets/languages.json")
        if (nested.exists()) return File("app").canonicalFile
        error("Could not locate Android app module directory from ${File(".").absolutePath}")
    }

    @Test
    fun bundledLanguageCatalogContainsAll125LanguagesAnd36CanonicalKeysWithAccurateRtlMetadata() {
        val appDir = resolveAppModuleDir()
        val assetsFile = File(appDir, "src/main/assets/languages.json")
        assertTrue("languages.json must exist in assets", assetsFile.exists())

        val repo = LanguageCatalogRepository.fromJson(assetsFile.readText(Charsets.UTF_8))
        assertEquals(125, repo.languages.size)
        assertEquals(125, repo.languages.map { it.code }.toSet().size)

        // Verify key Hong Kong & global locales exist
        assertNotNull(repo.findByCode("en"))
        assertNotNull(repo.findByCode("zh-HK"))
        assertNotNull(repo.findByCode("zh-TW"))
        assertNotNull(repo.findByCode("zh-CN"))
        assertNotNull(repo.findByCode("yue"))
        assertNotNull(repo.findByCode("ar"))
        assertNotNull(repo.findByCode("he"))

        // Verify all 13 RTL scripts have rtl == true
        val expectedRtl = setOf("ar", "he", "ur", "fa", "ps", "sd", "ug", "ku", "yi", "dv", "ks", "pa-Arab", "prs")
        val actualRtl = repo.rtlLanguages().map { it.code }.toSet()
        assertEquals(expectedRtl, actualRtl)

        // Verify search works offline across native names, English names, and codes
        assertTrue(repo.search("繁體中文").any { it.code == "zh-HK" })
        assertTrue(repo.search("العربية").any { it.code == "ar" })
        assertTrue(repo.search("zh-HK").any { it.code == "zh-HK" })

        val requiredNewKeys = listOf(
            "modal_phishing_warning_title",
            "modal_phishing_warning_body",
            "tab_statistics",
            "stats_phishing_blocked",
            "engine_mode_auto",
            "engine_tier2_manual_warning",
        )

        // Verify every language bundles all 36 canonical keys + both AI & Phishing modal strings
        for (lang in repo.languages) {
            assertTrue("Missing native name for ${lang.code}", lang.nameNative.isNotBlank())
            assertEquals("Expected 36 bundled keys for ${lang.code}", 36, lang.strings.size)
            for (k in requiredNewKeys) {
                assertTrue("Missing key '$k' for ${lang.code}", !lang.strings[k].isNullOrBlank())
            }
            val alerts = lang.alerts
            assertNotNull("Missing bundled alerts for ${lang.code}", alerts)
            assertTrue(alerts!!.modalAiWarningBody.isNotBlank())
            assertTrue(alerts.modalPhishingWarningTitle.isNotBlank())
            assertTrue(alerts.modalPhishingWarningBody.isNotBlank())
            assertTrue(alerts.modalTakeMeBack.isNotBlank())
            assertTrue(alerts.modalAcknowledgeContinue.isNotBlank())
        }

        // Verify all 125 generated values*/strings.xml resource files remain intact
        val resDir = File(appDir, "src/main/res")
        val stringXmlFiles = resDir.listFiles { f -> f.isDirectory && f.name.startsWith("values") }
            ?.map { File(it, "strings.xml") }
            ?.filter { it.exists() }
            .orEmpty()
        assertEquals(125, stringXmlFiles.size)
    }

    @Test
    fun enforceZeroTtsZeroAdSdksZeroCheckTabAndZeroCallTrustedFamilyInvariants() {
        val appDir = resolveAppModuleDir()
        val forbiddenTtsTokens = listOf(
            "android.speech.tts",
            "TextToSpeech",
            "AVSpeechSynthesizer",
        )
        val forbiddenAdTokens = listOf(
            "play-services-ads",
            "com.google.android.gms.ads",
            "com.applovin",
            "com.ironsource",
            "com.unity3d.ads",
            "com.facebook.ads",
        )
        val forbiddenRemovedUiTokens = listOf(
            "QuickCheckSheet",
            "onOpenQuickCheck",
            "onCallTrustedFamily",
            "action_call_family",
            "action_quick_check",
            "TrustedFamilyContact",
        )

        // Verify QuickCheckSheet.kt is deleted
        assertFalse(
            "QuickCheckSheet.kt must be deleted",
            File(appDir, "src/main/java/com/verishield/app/ui/home/QuickCheckSheet.kt").exists(),
        )

        val filesToAudit = buildList {
            add(File(appDir, "build.gradle.kts"))
            File(appDir, "src/main").walkTopDown()
                .filter { it.isFile && (it.extension == "kt" || it.extension == "xml") }
                .forEach { add(it) }
        }
        assertTrue("Expected production source files to audit", filesToAudit.size > 10)

        for (file in filesToAudit) {
            val content = file.readText(Charsets.UTF_8)
            for (token in forbiddenTtsTokens) {
                assertFalse(
                    "Forbidden TTS token '$token' found in ${file.path}",
                    content.contains(token),
                )
            }
            for (token in forbiddenAdTokens) {
                assertFalse(
                    "Forbidden Ad SDK token '$token' found in ${file.path}",
                    content.contains(token, ignoreCase = true),
                )
            }
            if (file.extension == "kt") {
                for (token in forbiddenRemovedUiTokens) {
                    assertFalse(
                        "Removed UI token '$token' found in ${file.path}",
                        content.contains(token),
                    )
                }
            }
        }
    }

    @Test
    fun enforceV110RealDevicePolishInvariants() {
        val appDir = resolveAppModuleDir()

        // 1. Version bumped to 1.1.0 (versionCode = 2)
        val buildGradle = File(appDir, "build.gradle.kts").readText(Charsets.UTF_8)
        assertTrue(buildGradle.contains("versionCode = 2"))
        assertTrue(buildGradle.contains("""versionName = "1.1.0""""))

        // 2. Accessibility config omits restrictive android:packageNames for universal all-app monitoring
        val accessibilityXml = File(appDir, "src/main/res/xml/link_guard_accessibility_config.xml")
            .readText(Charsets.UTF_8)
        assertFalse(
            "link_guard_accessibility_config.xml must omit restrictive android:packageNames",
            accessibilityXml.contains("android:packageNames"),
        )

        // 3. Home screen enforces uniform fixed heights (88.dp guard tiles, 116.dp summary boxes) & new 4 guards
        val homeScreen = File(appDir, "src/main/java/com/verishield/app/ui/home/ShieldHomeScreen.kt")
            .readText(Charsets.UTF_8)
        assertTrue(homeScreen.contains("88.dp"))
        assertTrue(homeScreen.contains("116.dp"))
        assertTrue(homeScreen.contains("Web & Browsers"))
        assertTrue(homeScreen.contains("Chrome, Edge, Bing, Safari"))
        assertTrue(homeScreen.contains("Email & Apps"))
        assertTrue(homeScreen.contains("Gmail, Mail & All Apps"))

        // 4. Statistics screen enforces uniform 136.dp stat boxes, zero Estimated Money Saved (HK$), dynamic sources
        val statsScreen = File(appDir, "src/main/java/com/verishield/app/ui/stats/StatisticsScreen.kt")
            .readText(Charsets.UTF_8)
        assertTrue(statsScreen.contains("136.dp"))
        assertTrue(statsScreen.contains("Protection by Source"))
        assertFalse(statsScreen.contains("Estimated Money Saved"))
        assertFalse(statsScreen.contains("HK$"))
        assertFalse(statsScreen.contains("estimatedHkdSaved"))
        assertFalse(statsScreen.contains("SMS Messages"))

        // 5. Settings screen uses single auto-loaded Llama 3.2 1B integrated model (no Qwen/Whisper/Sideload/HK$)
        val settingsScreen = File(appDir, "src/main/java/com/verishield/app/ui/settings/SettingsScreen.kt")
            .readText(Charsets.UTF_8)
        assertTrue(settingsScreen.contains("Auto-Loaded"))
        assertFalse(settingsScreen.contains("Qwen"))
        assertFalse(settingsScreen.contains("Whisper"))
        assertFalse(settingsScreen.contains("Sideload"))
        assertFalse(settingsScreen.contains("HK$"))
        assertFalse(settingsScreen.contains("Estimated Money Saved"))
    }
}
