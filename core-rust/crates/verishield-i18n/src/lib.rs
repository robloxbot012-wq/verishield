//! VeriShield 100% Offline 125-Language Localization & RTL Metadata Crate.
//!
//! Zero external `crates.io` dependencies (`std` + `verishield-core` only),
//! `#![forbid(unsafe_code)]`, zero network sockets, zero Text-to-Speech strings.
//!
//! Exposes all 125 bundled BCP-47 world languages from [`LANGUAGES`],
//! graceful BCP-47 fallback resolution ([`resolve_language`]), and deterministic
//! RFC 8259 JSON payloads for native FFI ([`localized_modal_json`],
//! [`list_supported_languages_json`]).

#![forbid(unsafe_code)]

mod generated_catalog;
pub use generated_catalog::*;

use verishield_core::json::JsonObjectBuilder;

/// Canonical Stage-1 and Stage-2 alert/modal localization keys returned by
/// [`localized_modal_json`].
pub const MODAL_AND_ALERT_KEYS: &[&str] = &[
    "notif_ai_detected_title",
    "notif_ai_detected_body",
    "notif_voice_scam_title",
    "notif_voice_scam_body",
    "modal_ai_warning_title",
    "modal_ai_warning_body",
    "modal_phishing_warning_title",
    "modal_phishing_warning_body",
    "modal_take_me_back",
    "modal_acknowledge_continue",
];

/// Resolves any BCP-47 / POSIX locale tag (e.g., `"zh-Hant-HK"`, `"zh_HK.UTF-8"`,
/// `"en-US"`, `"sr-Latn-RS"`, `"ar-SA"`, `"unknown"`) to a bundled offline
/// [`LanguageEntry`], gracefully falling back to English (`"en"`).
pub fn resolve_language(code: &str) -> &'static LanguageEntry {
    let english = &LANGUAGES[0];
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return english;
    }

    // Strip optional POSIX encoding/modifier suffixes (e.g., "zh_HK.UTF-8@euro").
    let without_suffix = trimmed.split(['.', '@']).next().unwrap_or(trimmed).trim();
    if without_suffix.is_empty() {
        return english;
    }
    let normalized = without_suffix.replace('_', "-");

    // 1. Exact case-insensitive BCP-47 match (e.g., "zh-HK", "pt-BR", "pa-Arab", "sr-Latn").
    if let Some(exact) = find_exact(&normalized) {
        return exact;
    }

    let parts: Vec<&str> = normalized.split('-').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return english;
    }

    // Normalize legacy ISO-639 primary language aliases.
    let primary = normalize_primary_alias(parts[0]);

    // 2. Script-aware and region-aware matching for multi-subtag BCP-47 tags.
    if parts.len() >= 2 {
        // 2a. Try `primary-subtag1` (e.g., "sr-Latn-RS" -> "sr-Latn", "pa-Arab-PK" -> "pa-Arab").
        let candidate_first = format!("{primary}-{}", parts[1]);
        if let Some(entry) = find_exact(&candidate_first) {
            return entry;
        }

        // 2b. If subtag 1 is a 4-letter ISO 15924 script and subtag 2 is a region,
        // try `primary-region` (e.g., "zh-Hant-HK" -> "zh-HK", "zh-Hans-CN" -> "zh-CN").
        if parts.len() >= 3 && parts[1].len() == 4 {
            let candidate_region = format!("{primary}-{}", parts[2]);
            if let Some(entry) = find_exact(&candidate_region) {
                return entry;
            }
        }

        // 2c. Progressive subtag truncation (longest prefix first).
        for keep in (2..parts.len()).rev() {
            let mut joined = String::from(primary);
            for sub in &parts[1..keep] {
                joined.push('-');
                joined.push_str(sub);
            }
            if let Some(entry) = find_exact(&joined) {
                return entry;
            }
        }
    }

    // 3. Dedicated Chinese script/region resolution so "zh-Hant", "zh-Hans",
    // "zh-SG", "zh-MO", and bare "zh" map cleanly without falling back to English.
    if primary.eq_ignore_ascii_case("zh") {
        let has_subtag = |target: &str| {
            parts[1..]
                .iter()
                .any(|sub| sub.eq_ignore_ascii_case(target))
        };
        let target = if has_subtag("HK") || has_subtag("MO") {
            "zh-HK"
        } else if has_subtag("TW") {
            "zh-TW"
        } else if has_subtag("CN") || has_subtag("SG") || has_subtag("Hans") {
            "zh-CN"
        } else {
            // Traditional Chinese (Hant) or bare "zh" defaults to Hong Kong Traditional.
            "zh-HK"
        };
        if let Some(entry) = find_exact(target) {
            return entry;
        }
    }

    // 4. Primary language subtag match (e.g., "en-US" -> "en", "fr-FR" -> "fr", "ar-EG" -> "ar").
    if let Some(base) = find_exact(primary) {
        return base;
    }

    // 5. Prefix family fallback (e.g., primary matches "<primary>-*").
    let prefix = format!("{}-", primary.to_ascii_lowercase());
    if let Some(family) = LANGUAGES
        .iter()
        .find(|entry| entry.code.to_ascii_lowercase().starts_with(&prefix))
    {
        return family;
    }

    // 6. Guaranteed English fallback.
    english
}

/// Returns `true` if the resolved language uses a right-to-left (RTL) script.
pub fn is_rtl(lang: &str) -> bool {
    resolve_language(lang).rtl
}

/// Looks up a localized string for `lang` and `key` using full BCP-47 fallback
/// ([`resolve_language`]), falling back to English if the key is missing.
pub fn translate(lang: &str, key: &str) -> Option<&'static str> {
    resolve_language(lang)
        .get(key)
        .or_else(|| LANGUAGES[0].get(key))
}

/// Returns deterministic RFC 8259 JSON containing localized Stage-1 notification
/// and Stage-2 full-screen blocking modal strings plus RTL metadata for `lang`
/// (consumed by `verishield_get_localized_modal` over C-ABI/JNI FFI).
pub fn localized_modal_json(lang: &str) -> String {
    let entry = resolve_language(lang);
    let english = &LANGUAGES[0];

    let mut obj = JsonObjectBuilder::new();
    obj.field_str("code", entry.code)
        .field_str("name_en", entry.name_en)
        .field_str("name_native", entry.name_native)
        .field_bool("rtl", entry.rtl);

    for &key in MODAL_AND_ALERT_KEYS {
        let value = entry
            .get(key)
            .or_else(|| english.get(key))
            .unwrap_or_default();
        obj.field_str(key, value);
    }

    obj.finish()
}

/// Returns deterministic RFC 8259 JSON containing metadata and all 36 canonical
/// localized strings for `lang`.
pub fn localized_strings_json(lang: &str) -> String {
    let entry = resolve_language(lang);
    let english = &LANGUAGES[0];

    let mut strings_obj = JsonObjectBuilder::new();
    for &key in CANONICAL_KEYS {
        let value = entry
            .get(key)
            .or_else(|| english.get(key))
            .unwrap_or_default();
        strings_obj.field_str(key, value);
    }
    let strings_json = strings_obj.finish();

    let mut obj = JsonObjectBuilder::new();
    obj.field_str("code", entry.code)
        .field_str("android_qualifier", entry.android_qualifier)
        .field_str("name_en", entry.name_en)
        .field_str("name_native", entry.name_native)
        .field_bool("rtl", entry.rtl)
        .field_raw("strings", &strings_json);
    obj.finish()
}

/// Returns deterministic RFC 8259 JSON listing all 125 offline-bundled languages
/// with BCP-47 codes, Android qualifiers, English & native names, and RTL flags.
pub fn list_supported_languages_json() -> String {
    let mut items = String::with_capacity(LANGUAGES.len() * 140 + 2);
    items.push('[');
    for (idx, lang) in LANGUAGES.iter().enumerate() {
        if idx > 0 {
            items.push(',');
        }
        let mut entry_obj = JsonObjectBuilder::new();
        entry_obj
            .field_str("code", lang.code)
            .field_str("android_qualifier", lang.android_qualifier)
            .field_str("name_en", lang.name_en)
            .field_str("name_native", lang.name_native)
            .field_bool("rtl", lang.rtl);
        items.push_str(&entry_obj.finish());
    }
    items.push(']');

    let mut root = JsonObjectBuilder::new();
    root.field_u64("count", LANGUAGES.len() as u64)
        .field_raw("languages", &items);
    root.finish()
}

fn find_exact(tag: &str) -> Option<&'static LanguageEntry> {
    LANGUAGES
        .iter()
        .find(|entry| entry.code.eq_ignore_ascii_case(tag))
}

fn normalize_primary_alias(primary: &str) -> &str {
    if primary.eq_ignore_ascii_case("iw") {
        "he"
    } else if primary.eq_ignore_ascii_case("in") {
        "id"
    } else if primary.eq_ignore_ascii_case("ji") {
        "yi"
    } else if primary.eq_ignore_ascii_case("tl") {
        "fil"
    } else if primary.eq_ignore_ascii_case("no") {
        "nb"
    } else {
        primary
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use verishield_core::json::parse_json;

    use super::*;

    #[test]
    fn bundles_all_125_unique_languages_with_all_36_non_empty_keys() {
        assert_eq!(LANGUAGE_COUNT, 125);
        assert_eq!(LANGUAGES.len(), 125);
        assert_eq!(KEY_COUNT, 36);
        assert_eq!(CANONICAL_KEYS.len(), 36);

        let mut seen_codes = BTreeSet::new();
        for entry in LANGUAGES {
            assert!(
                seen_codes.insert(entry.code),
                "duplicate language code: {}",
                entry.code
            );
            assert!(!entry.name_en.trim().is_empty());
            assert!(!entry.name_native.trim().is_empty());
            assert!(!entry.android_qualifier.trim().is_empty());

            for &key in CANONICAL_KEYS {
                let val = entry
                    .get(key)
                    .unwrap_or_else(|| panic!("missing key '{key}' for {}", entry.code));
                assert!(
                    !val.trim().is_empty(),
                    "empty translation for '{key}' in {}",
                    entry.code
                );
            }
        }
    }

    #[test]
    fn detects_all_rtl_languages_accurately() {
        let expected_rtl = ["ar", "he", "ur", "fa", "ps", "sd", "ug", "ku", "yi", "dv"];
        for code in expected_rtl {
            let entry = resolve_language(code);
            assert_eq!(entry.code, code);
            assert!(entry.rtl, "expected RTL=true for {code}");
            assert!(is_rtl(code));
        }

        // Regional/script RTL variants inherit RTL cleanly.
        assert!(is_rtl("ar-EG"));
        assert!(is_rtl("he-IL"));
        assert!(is_rtl("iw-IL"));
        assert!(is_rtl("pa-Arab-PK"));

        // LTR scripts remain RTL=false.
        for ltr in ["en", "zh-HK", "zh-TW", "zh-CN", "ja", "ko", "fr", "es"] {
            assert!(!is_rtl(ltr), "expected RTL=false for {ltr}");
        }
    }

    #[test]
    fn resolves_bcp47_and_posix_fallbacks_gracefully() {
        assert_eq!(resolve_language("zh-Hant-HK").code, "zh-HK");
        assert_eq!(resolve_language("zh_HK").code, "zh-HK");
        assert_eq!(resolve_language("zh_HK.UTF-8").code, "zh-HK");
        assert_eq!(resolve_language("zh-Hant-TW").code, "zh-TW");
        assert_eq!(resolve_language("zh-Hans-CN").code, "zh-CN");
        assert_eq!(resolve_language("zh-SG").code, "zh-CN");
        assert_eq!(resolve_language("zh-Hant").code, "zh-HK");
        assert_eq!(resolve_language("zh-Hans").code, "zh-CN");
        assert_eq!(resolve_language("zh").code, "zh-HK");

        assert_eq!(resolve_language("en-US").code, "en");
        assert_eq!(resolve_language("en-GB").code, "en");
        assert_eq!(resolve_language("pt-BR").code, "pt-BR");
        assert_eq!(resolve_language("pt-PT").code, "pt");
        assert_eq!(resolve_language("es-MX").code, "es-MX");
        assert_eq!(resolve_language("es-ES").code, "es");
        assert_eq!(resolve_language("fr-CA").code, "fr-CA");
        assert_eq!(resolve_language("fr-FR").code, "fr");
        assert_eq!(resolve_language("sr-Latn-RS").code, "sr-Latn");
        assert_eq!(resolve_language("pa-Arab-PK").code, "pa-Arab");

        // Legacy ISO aliases.
        assert_eq!(resolve_language("iw").code, "he");
        assert_eq!(resolve_language("in-ID").code, "id");
        assert_eq!(resolve_language("tl-PH").code, "fil");
        assert_eq!(resolve_language("no-NO").code, "nb");

        // Unknown / empty tags fall back cleanly to English without panicking.
        assert_eq!(resolve_language("xx-ZZ").code, "en");
        assert_eq!(resolve_language("").code, "en");
        assert_eq!(resolve_language("   ").code, "en");
    }

    #[test]
    fn hong_kong_zh_hk_modal_json_and_all_languages_json_are_valid() {
        // Test zh-HK directly and via zh-Hant-HK BCP-47 fallback.
        let zh_hk_json = localized_modal_json("zh-Hant-HK");
        let parsed = parse_json(&zh_hk_json).expect("valid modal JSON");
        assert_eq!(parsed.get_str("code"), Some("zh-HK"));
        assert_eq!(parsed.get_bool("rtl"), Some(false));
        assert_eq!(parsed.get_str("name_native"), Some("繁體中文（香港）"));

        let en_modal_body = translate("en", "modal_ai_warning_body").unwrap();
        let hk_modal_body = parsed.get_str("modal_ai_warning_body").unwrap();
        assert_eq!(en_modal_body, "This is AI-generated. This might be a scam.");
        assert!(!hk_modal_body.is_empty());
        assert_ne!(hk_modal_body, en_modal_body);

        let en_phishing_body = translate("en", "modal_phishing_warning_body").unwrap();
        let hk_phishing_body = parsed.get_str("modal_phishing_warning_body").unwrap();
        assert_eq!(
            en_phishing_body,
            "This is a scam website. It might steal your personal information or money."
        );
        assert!(!hk_phishing_body.is_empty());
        assert_ne!(hk_phishing_body, en_phishing_body);

        for &key in MODAL_AND_ALERT_KEYS {
            let val = parsed
                .get_str(key)
                .unwrap_or_else(|| panic!("missing modal JSON field '{key}'"));
            assert!(!val.trim().is_empty());
        }

        // Validate full 125-language catalog JSON export.
        let list_json = list_supported_languages_json();
        let list_parsed = parse_json(&list_json).expect("valid language list JSON");
        assert_eq!(list_parsed.get_u64("count"), Some(125));
        let arr = list_parsed
            .get("languages")
            .and_then(|v| v.as_array())
            .expect("languages array");
        assert_eq!(arr.len(), 125);
        assert_eq!(arr[0].get_str("code"), Some("en"));
        assert_eq!(arr[1].get_str("code"), Some("zh-HK"));

        // Validate full strings JSON for an RTL language.
        let ar_full = localized_strings_json("ar-SA");
        let ar_parsed = parse_json(&ar_full).expect("valid full strings JSON");
        assert_eq!(ar_parsed.get_str("code"), Some("ar"));
        assert_eq!(ar_parsed.get_bool("rtl"), Some(true));
        let ar_strings = ar_parsed.get("strings").expect("strings object");
        assert_eq!(ar_strings.as_object().unwrap().len(), 36);

        // Verify localized_modal_json produces valid JSON for EVERY bundled language.
        for entry in LANGUAGES {
            let modal = localized_modal_json(entry.code);
            let modal_parsed = parse_json(&modal)
                .unwrap_or_else(|e| panic!("invalid modal JSON for {}: {e}", entry.code));
            assert_eq!(modal_parsed.get_str("code"), Some(entry.code));
            assert_eq!(modal_parsed.get_bool("rtl"), Some(entry.rtl));
        }
    }

    #[test]
    fn enforces_zero_tts_strings_and_zero_external_deps_or_networking() {
        let forbidden_tts = [
            "texttospeech",
            "avspeechsynthesizer",
            "text-to-speech",
            "text_to_speech",
            "speak_aloud",
            "tts_",
        ];

        for entry in LANGUAGES {
            for &(key, val) in entry.strings {
                let k_low = key.to_ascii_lowercase();
                let v_low = val.to_ascii_lowercase();
                for token in forbidden_tts {
                    assert!(
                        !k_low.contains(token) && !v_low.contains(token),
                        "Forbidden TTS reference '{token}' found in {} ({key})",
                        entry.code
                    );
                }
            }
        }

        // Verify zero external deps in Cargo.toml and zero networking imports in crate src.
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let cargo_toml =
            std::fs::read_to_string(format!("{manifest_dir}/Cargo.toml")).expect("read Cargo.toml");
        let deps_section = cargo_toml
            .split("[dependencies]")
            .nth(1)
            .expect("[dependencies] section");
        for line in deps_section.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                break;
            }
            assert!(
                trimmed.starts_with("verishield-core") && trimmed.contains("path ="),
                "Unexpected external dependency in verishield-i18n/Cargo.toml: {trimmed}"
            );
        }

        let forbidden_net = concat!("std::", "net");
        let lib_src =
            std::fs::read_to_string(format!("{manifest_dir}/src/lib.rs")).expect("read lib.rs");
        assert!(!lib_src.contains(forbidden_net));
    }
}
