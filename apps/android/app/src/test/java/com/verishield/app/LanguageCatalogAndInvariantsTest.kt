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
    fun bundledLanguageCatalogContainsAll125LanguagesWithAccurateRtlMetadata() {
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

        // Verify every language bundles non-empty Stage-1 & Stage-2 modal strings
        for (lang in repo.languages) {
            assertTrue("Missing native name for ${lang.code}", lang.nameNative.isNotBlank())
            val alerts = lang.alerts
            assertNotNull("Missing bundled alerts for ${lang.code}", alerts)
            assertTrue(alerts!!.modalAiWarningBody.isNotBlank())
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
    fun enforceZeroTtsAndZeroAdSdkInvariantsAcrossAndroidProject() {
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
        }
    }
}
