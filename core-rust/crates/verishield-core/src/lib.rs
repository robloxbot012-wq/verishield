//! `verishield-core` — 100% offline, zero-dependency (`std`-only) core crate for VeriShield.
//!
//! Provides:
//! - Canonical VeriShield enums & verdict structs ([`RiskLevel`], [`InterventionAction`],
//!   [`DeviceTier`], [`DeviceCapabilities`], [`DetectionSignal`], [`MediaVerdict`],
//!   [`LinkInterceptDecision`], [`CallScreenVerdict`], [`VoiceVerdict`], [`SemanticVerdict`]).
//! - Offline hardware/battery Tier-1 vs Tier-2 gating ([`classify_device_tier`]).
//! - NaN-safe weighted signal fusion ([`fuse_signals`]).
//! - Deterministic RFC 8259 JSON escaping, serialization, and safe object extraction ([`json`]).
//! - Pure-Rust FIPS 180-4 SHA-256, SHA-512, and RFC 2104 HMAC-SHA256 ([`sha256`]).
//! - Pure-Rust no-panic RFC 4648 standard & URL-safe Base64 codec ([`base64`]).

#![forbid(unsafe_code)]

pub mod base64;
pub mod json;
pub mod sha256;
mod types;

pub use types::{
    classify_device_tier, fuse_signals, CallScreenVerdict, DetectionSignal, DeviceCapabilities,
    DeviceTier, InterventionAction, LinkInterceptDecision, MediaVerdict, RiskLevel,
    SemanticVerdict, VoiceVerdict, MIN_ENHANCED_BATTERY_PERCENT, MIN_ENHANCED_RAM_MB,
    MODAL_ACKNOWLEDGE_CONTINUE_KEY, MODAL_AI_WARNING_BODY_KEY, MODAL_AI_WARNING_TITLE_KEY,
    MODAL_PHISHING_WARNING_BODY_KEY, MODAL_PHISHING_WARNING_TITLE_KEY, MODAL_TAKE_ME_BACK_KEY,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base64::{
        decode, decode_standard, decode_url, encode, encode_standard, encode_standard_no_pad,
        encode_url, encode_url_padded, Base64Error,
    };
    use crate::json::{
        get_array, get_bool, get_f64, get_i64, get_object, get_str, get_string_array, get_u64,
        json_escape, json_f64, json_str, parse_json, JsonError, JsonObjectBuilder, JsonValue,
        MAX_JSON_DEPTH,
    };
    use crate::sha256::{
        constant_time_eq, hex_decode, hex_encode, hmac_sha256, hmac_sha256_hex, sha256, sha256_hex,
        sha512, sha512_hex, Sha256, Sha512,
    };

    // -------------------------------------------------------------------------
    // 1. Canonical Enums & Structs
    // -------------------------------------------------------------------------

    #[test]
    fn risk_level_wire_strings_and_flagging() {
        let cases = [
            (RiskLevel::Safe, "safe", false),
            (RiskLevel::Caution, "caution", false),
            (RiskLevel::LikelyAi, "likely_ai", true),
            (RiskLevel::VerifiedAi, "verified_ai", true),
            (RiskLevel::HighRiskScam, "high_risk_scam", true),
        ];
        for (level, expected_str, expected_flagged) in cases {
            assert_eq!(level.as_str(), expected_str);
            assert_eq!(level.to_string(), expected_str);
            assert_eq!(level.is_flagged(), expected_flagged);
            assert_eq!(expected_str.parse::<RiskLevel>(), Ok(level));
        }
        assert!("unknown".parse::<RiskLevel>().is_err());
        assert!(RiskLevel::Safe < RiskLevel::Caution);
        assert!(RiskLevel::Caution < RiskLevel::LikelyAi);
        assert!(RiskLevel::LikelyAi < RiskLevel::VerifiedAi);
        assert!(RiskLevel::VerifiedAi < RiskLevel::HighRiskScam);
    }

    #[test]
    fn intervention_action_and_device_tier_wire_strings() {
        assert_eq!(InterventionAction::None.as_str(), "none");
        assert_eq!(
            InterventionAction::NotifyAiDetected.as_str(),
            "notify_ai_detected"
        );
        assert_eq!(
            InterventionAction::BlockLinkWithModal.as_str(),
            "block_link_with_modal"
        );
        assert_eq!(
            "block_link_with_modal".parse::<InterventionAction>(),
            Ok(InterventionAction::BlockLinkWithModal)
        );
        assert_eq!(
            InterventionAction::BlockPhishingWithModal.as_str(),
            "block_phishing_with_modal"
        );
        assert_eq!(
            "block_phishing_with_modal".parse::<InterventionAction>(),
            Ok(InterventionAction::BlockPhishingWithModal)
        );
        assert_eq!(MODAL_PHISHING_WARNING_TITLE_KEY, "modal_phishing_warning_title");
        assert_eq!(MODAL_PHISHING_WARNING_BODY_KEY, "modal_phishing_warning_body");
        assert!("tts_speak".parse::<InterventionAction>().is_err());

        assert_eq!(DeviceTier::Standard.as_str(), "standard");
        assert_eq!(DeviceTier::Enhanced.as_str(), "enhanced");
        assert_eq!("standard".parse::<DeviceTier>(), Ok(DeviceTier::Standard));
        assert_eq!("enhanced".parse::<DeviceTier>(), Ok(DeviceTier::Enhanced));
        assert!("cloud".parse::<DeviceTier>().is_err());
    }

    // -------------------------------------------------------------------------
    // 2. Device Tier Gating
    // -------------------------------------------------------------------------

    #[test]
    fn classify_device_tier_enforces_all_five_conditions() {
        let enhanced_min = DeviceCapabilities {
            ram_mb: 6144,
            cpu_cores: 4,
            has_npu_or_fp16: true,
            battery_percent: 15,
            low_power_mode: false,
            user_opted_in_tier2: true,
        };
        assert_eq!(classify_device_tier(&enhanced_min), DeviceTier::Enhanced);

        // RAM below 6144 MB -> Standard
        let mut c = enhanced_min.clone();
        c.ram_mb = 6143;
        assert_eq!(classify_device_tier(&c), DeviceTier::Standard);

        // No NPU/FP16 -> Standard
        let mut c = enhanced_min.clone();
        c.has_npu_or_fp16 = false;
        assert_eq!(classify_device_tier(&c), DeviceTier::Standard);

        // Battery below 15% -> Standard
        let mut c = enhanced_min.clone();
        c.battery_percent = 14;
        assert_eq!(classify_device_tier(&c), DeviceTier::Standard);

        // Low power mode active -> Standard
        let mut c = enhanced_min.clone();
        c.low_power_mode = true;
        assert_eq!(classify_device_tier(&c), DeviceTier::Standard);

        // User has not opted in to Tier 2 -> Standard
        let mut c = enhanced_min.clone();
        c.user_opted_in_tier2 = false;
        assert_eq!(classify_device_tier(&c), DeviceTier::Standard);

        // Default capabilities are conservative (Standard)
        assert_eq!(
            classify_device_tier(&DeviceCapabilities::default()),
            DeviceTier::Standard
        );

        // High-spec device with 12 GB RAM and full battery -> Enhanced
        let flagship = DeviceCapabilities {
            ram_mb: 12288,
            cpu_cores: 8,
            has_npu_or_fp16: true,
            battery_percent: 100,
            low_power_mode: false,
            user_opted_in_tier2: true,
        };
        assert_eq!(classify_device_tier(&flagship), DeviceTier::Enhanced);
    }

    // -------------------------------------------------------------------------
    // 3. NaN-Safe Signal Fusion
    // -------------------------------------------------------------------------

    fn sig(score: f64, weight: f64) -> DetectionSignal {
        DetectionSignal {
            name: String::from("test_sig"),
            category: String::from("forensics"),
            score,
            weight,
            detail: String::from("detail"),
        }
    }

    #[test]
    fn fuse_signals_weighted_mean_and_edge_cases() {
        assert_eq!(fuse_signals(&[]), 0.0);

        let basic = [sig(0.8, 0.75), sig(0.2, 0.25)];
        let fused = fuse_signals(&basic);
        assert!((fused - 0.65).abs() < 1e-12, "expected 0.65, got {fused}");

        // NaN scores and invalid/non-positive weights are safely skipped.
        let mixed = [
            sig(f64::NAN, 10.0),
            sig(0.9, f64::NAN),
            sig(0.9, -5.0),
            sig(0.9, 0.0),
            sig(0.9, f64::INFINITY),
            sig(0.9, f64::NEG_INFINITY),
            sig(0.4, 2.0),
            sig(0.8, 2.0),
        ];
        let fused_mixed = fuse_signals(&mixed);
        assert!((fused_mixed - 0.6).abs() < 1e-12);

        // All invalid / NaN signals return 0.0 (never NaN).
        let all_bad = [sig(f64::NAN, 1.0), sig(0.5, 0.0), sig(0.5, -1.0)];
        let fused_bad = fuse_signals(&all_bad);
        assert!(!fused_bad.is_nan());
        assert_eq!(fused_bad, 0.0);

        // Scores outside [0.0, 1.0] (including +-inf) are clamped before weighting.
        let out_of_range = [sig(5.0, 1.0), sig(-3.0, 1.0)];
        assert!((fuse_signals(&out_of_range) - 0.5).abs() < 1e-12);

        let inf_scores = [sig(f64::INFINITY, 3.0), sig(f64::NEG_INFINITY, 1.0)];
        assert!((fuse_signals(&inf_scores) - 0.75).abs() < 1e-12);

        // Overflow-safe weight rescaling when weights sum past f64::MAX.
        let huge = [sig(1.0, f64::MAX), sig(0.0, f64::MAX)];
        let fused_huge = fuse_signals(&huge);
        assert!(fused_huge.is_finite());
        assert!((fused_huge - 0.5).abs() < 1e-12);
    }

    #[test]
    fn detection_signal_new_sanitizes_inputs() {
        let s1 = DetectionSignal::new("s1", "cat", f64::NAN, -2.0, "d");
        assert_eq!(s1.score, 0.0);
        assert_eq!(s1.weight, 0.0);

        let s2 = DetectionSignal::new("s2", "cat", 1.8, f64::INFINITY, "d");
        assert_eq!(s2.score, 1.0);
        assert_eq!(s2.weight, 0.0);

        let s3 = DetectionSignal::new("s3", "cat", -0.5, 2.5, "d");
        assert_eq!(s3.score, 0.0);
        assert_eq!(s3.weight, 2.5);
    }

    // -------------------------------------------------------------------------
    // 4. JSON Escaping, Verdict Serialization, & Safe Object Extraction
    // -------------------------------------------------------------------------

    #[test]
    fn json_escape_and_f64_formatting() {
        assert_eq!(
            json_escape("a\"b\\c\x08\x0C\n\r\t\x00\x1f"),
            "a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0000\\u001f"
        );
        assert_eq!(json_str("香港保護 🛡️"), "\"香港保護 🛡️\"");
        assert_eq!(json_f64(0.0), "0.0");
        assert_eq!(json_f64(-0.0), "0.0");
        assert_eq!(json_f64(f64::NAN), "0.0");
        assert_eq!(json_f64(f64::INFINITY), "0.0");
        assert_eq!(json_f64(f64::NEG_INFINITY), "0.0");
        assert_eq!(json_f64(1.0), "1.0");
        assert_eq!(json_f64(0.95), "0.95");
        assert_eq!(json_f64(-3.25), "-3.25");
        assert_eq!(json_f64(1e-9), "1e-9");
        assert_eq!(json_f64(1e20), "1e20");
    }

    #[test]
    fn all_verdict_structs_serialize_to_valid_canonical_json() {
        let signal = DetectionSignal::new(
            "c2pa_manifest",
            "provenance",
            0.99,
            1.0,
            "AI \"generator\" tag\nverified",
        );

        let media = MediaVerdict {
            is_ai_or_scam: true,
            risk_level: RiskLevel::VerifiedAi,
            action: InterventionAction::NotifyAiDetected,
            confidence: 0.99,
            signals: vec![signal.clone()],
            plain_reason: String::from("C2PA AI provenance detected"),
            elapsed_ms: 4.25,
        };
        let media_json = media.to_json();
        assert_eq!(get_bool(&media_json, "is_ai_or_scam"), Some(true));
        assert_eq!(
            get_str(&media_json, "risk_level").as_deref(),
            Some("verified_ai")
        );
        assert_eq!(
            get_str(&media_json, "action").as_deref(),
            Some("notify_ai_detected")
        );
        assert_eq!(get_f64(&media_json, "confidence"), Some(0.99));
        assert_eq!(get_f64(&media_json, "elapsed_ms"), Some(4.25));
        let parsed_signals = get_array(&media_json, "signals").expect("signals array");
        assert_eq!(parsed_signals.len(), 1);
        assert_eq!(
            parsed_signals[0].get_str("detail"),
            Some("AI \"generator\" tag\nverified")
        );

        let link = LinkInterceptDecision {
            should_block: true,
            risk_level: RiskLevel::HighRiskScam,
            action: InterventionAction::BlockLinkWithModal,
            confidence: 0.995,
            signals: vec![signal.clone()],
            modal_title_key: String::from(MODAL_AI_WARNING_TITLE_KEY),
            modal_body_key: String::from(MODAL_AI_WARNING_BODY_KEY),
            plain_reason: String::from("Flagged AI ad link blocked"),
            elapsed_ms: 1.5,
        };
        let link_json = link.to_json();
        assert_eq!(get_bool(&link_json, "should_block"), Some(true));
        assert_eq!(
            get_str(&link_json, "action").as_deref(),
            Some("block_link_with_modal")
        );
        assert_eq!(
            get_str(&link_json, "modal_title_key").as_deref(),
            Some("modal_ai_warning_title")
        );
        assert_eq!(
            get_str(&link_json, "modal_body_key").as_deref(),
            Some("modal_ai_warning_body")
        );

        let call = CallScreenVerdict {
            should_block_or_warn: true,
            risk_level: RiskLevel::HighRiskScam,
            action: InterventionAction::NotifyAiDetected,
            confidence: 0.92,
            reasons: vec![
                String::from("neighbor_spoof"),
                String::from("burst_pattern"),
            ],
            elapsed_ms: 0.25,
        };
        let call_json = call.to_json();
        assert_eq!(get_bool(&call_json, "should_block_or_warn"), Some(true));
        assert_eq!(
            get_string_array(&call_json, "reasons"),
            Some(vec![
                String::from("neighbor_spoof"),
                String::from("burst_pattern")
            ])
        );

        let voice = VoiceVerdict {
            is_synthetic_or_scam: true,
            risk_level: RiskLevel::LikelyAi,
            action: InterventionAction::NotifyAiDetected,
            confidence: 0.96,
            tier_used: DeviceTier::Standard,
            signals: vec![signal],
            plain_reason: String::from("Vocoder harmonic anomaly"),
            elapsed_ms: 18.75,
        };
        let voice_json = voice.to_json();
        assert_eq!(get_bool(&voice_json, "is_synthetic_or_scam"), Some(true));
        assert_eq!(
            get_str(&voice_json, "tier_used").as_deref(),
            Some("standard")
        );

        let semantic = SemanticVerdict {
            is_scam_intent: true,
            risk_level: RiskLevel::HighRiskScam,
            confidence: 0.985,
            matched_tactics: vec![
                String::from("authority_impersonation"),
                String::from("urgent_wire_transfer"),
            ],
            tier_used: DeviceTier::Enhanced,
            fell_back_to_tier1: false,
            elapsed_ms: 42.0,
        };
        let sem_json = semantic.to_json();
        assert_eq!(get_bool(&sem_json, "is_scam_intent"), Some(true));
        assert_eq!(
            get_str(&sem_json, "tier_used").as_deref(),
            Some("enhanced")
        );
        assert_eq!(get_bool(&sem_json, "fell_back_to_tier1"), Some(false));
        assert_eq!(
            get_string_array(&sem_json, "matched_tactics"),
            Some(vec![
                String::from("authority_impersonation"),
                String::from("urgent_wire_transfer")
            ])
        );

        let caps_json = DeviceCapabilities::default().to_json();
        assert_eq!(get_u64(&caps_json, "ram_mb"), Some(4096));
        assert_eq!(get_u64(&caps_json, "cpu_cores"), Some(4));
        assert_eq!(get_bool(&caps_json, "has_npu_or_fp16"), Some(false));
    }

    #[test]
    fn json_parser_and_extractors_handle_edge_cases_safely() {
        // Nested object & string containing decoy key must NOT spoof top-level extraction.
        let doc = r#"{
            "decoy": "{\"issuer\":\"fake_bank\"}",
            "nested": {"issuer": "nested_bank", "exp": 999},
            "issuer": "HK-Gerontech-Partner",
            "exp": 1893456000,
            "offset": -42,
            "active": true,
            "tags": ["senior", "hk", "offline"],
            "emoji": "\uD83D\uDEE1\uFE0F \u9999\u6E2F"
        }"#;
        assert_eq!(
            get_str(doc, "issuer").as_deref(),
            Some("HK-Gerontech-Partner")
        );
        assert_eq!(get_u64(doc, "exp"), Some(1_893_456_000));
        assert_eq!(get_i64(doc, "offset"), Some(-42));
        assert_eq!(get_u64(doc, "offset"), None);
        assert_eq!(get_bool(doc, "active"), Some(true));
        assert_eq!(
            get_string_array(doc, "tags"),
            Some(vec![
                String::from("senior"),
                String::from("hk"),
                String::from("offline")
            ])
        );
        assert_eq!(get_str(doc, "emoji").as_deref(), Some("🛡️ 香港"));
        let nested = get_object(doc, "nested").expect("nested object");
        assert_eq!(nested.get_str("issuer"), Some("nested_bank"));
        assert_eq!(nested.get_u64("exp"), Some(999));

        // JsonObjectBuilder round-trip
        let mut b = JsonObjectBuilder::new();
        b.field_str("k", "v")
            .field_i64("neg", -7)
            .field_u64("pos", 7)
            .field_bool("ok", true)
            .field_string_array("arr", &["a", "b"]);
        let built = b.finish();
        let val = parse_json(&built).expect("valid built json");
        assert_eq!(val.get_str("k"), Some("v"));
        assert_eq!(val.get_i64("neg"), Some(-7));
        assert_eq!(val.get_u64("pos"), Some(7));
        assert_eq!(val.get_bool("ok"), Some(true));
        assert_eq!(
            val.get_string_array("arr"),
            Some(vec![String::from("a"), String::from("b")])
        );

        // Malformed inputs never panic and return Err / None.
        let malformed = [
            "",
            "{",
            "{\"a\":1,}",
            "{\"a\":01}",
            "{\"a\":\"\x01\"}",
            "{\"a\":\"\\uD800\"}",
            "{\"a\":\"\\uDC00\"}",
            "{\"a\":\"\\x20\"}",
            "{} trailing",
            "[1,2,]",
            "tru",
            "nul",
        ];
        for bad in malformed {
            assert!(parse_json(bad).is_err(), "expected error for {bad:?}");
            assert_eq!(get_str(bad, "a"), None);
        }

        // Deep nesting hits MaxDepthExceeded cleanly without stack overflow.
        let deep = "[".repeat(MAX_JSON_DEPTH + 5) + &"]".repeat(MAX_JSON_DEPTH + 5);
        assert!(matches!(
            parse_json(&deep),
            Err(JsonError::MaxDepthExceeded { .. })
        ));

        // Round-trip JsonValue::to_json
        let rt = parse_json(doc).unwrap();
        let rt2 = parse_json(&rt.to_json()).unwrap();
        assert_eq!(rt, rt2);
        assert_eq!(JsonValue::Null.to_json(), "null");
    }

    // -------------------------------------------------------------------------
    // 5. NIST FIPS 180-4 SHA-256, SHA-512, & RFC 4231 HMAC-SHA256 Vectors
    // -------------------------------------------------------------------------

    #[test]
    fn nist_fips_180_4_sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // NIST 1,000,000 repetitions of 'a' (streamed in chunks to verify incremental API too).
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            hex_encode(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        // Verify chunked streaming matches one-shot across padding boundaries (55..=65 bytes).
        for len in 54..=66 {
            let msg: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31)).collect();
            let oneshot = sha256(&msg);
            let mut inc = Sha256::new();
            for b in &msg {
                inc.update(&[*b]);
            }
            assert_eq!(oneshot, inc.finalize(), "mismatch at len={len}");
        }
    }

    #[test]
    fn nist_fips_180_4_sha512_vectors() {
        assert_eq!(
            sha512_hex(b""),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            sha512_hex(b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            sha512_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );

        // NIST 1,000,000 repetitions of 'a'.
        let mut h = Sha512::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            hex_encode(&h.finalize()),
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        );

        // Verify chunked streaming matches one-shot across 128-byte block padding boundaries (111..=130).
        for len in 110..=130 {
            let msg: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(17)).collect();
            let oneshot = sha512(&msg);
            let mut inc = Sha512::new();
            for chunk in msg.chunks(7) {
                inc.update(chunk);
            }
            assert_eq!(oneshot, inc.finalize(), "mismatch at len={len}");
        }
    }

    #[test]
    fn rfc_4231_hmac_sha256_vectors() {
        // Test Case 1
        assert_eq!(
            hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 3
        assert_eq!(
            hmac_sha256_hex(&[0xaa; 20], &[0xdd; 50]),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Test Case 4
        let tc4_key = hex_decode("0102030405060708090a0b0c0d0e0f10111213141516171819").unwrap();
        assert_eq!(
            hmac_sha256_hex(&tc4_key, &[0xcd; 50]),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        // Test Case 6 (key > 64-byte block size)
        assert_eq!(
            hmac_sha256_hex(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Test Case 7 (key > 64 bytes and data > 64 bytes)
        assert_eq!(
            hmac_sha256_hex(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            ),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );

        // Constant-time eq & hex decode edge cases
        let mac = hmac_sha256(b"key", b"msg");
        assert!(constant_time_eq(&mac, &mac));
        let mut flipped = mac;
        flipped[31] ^= 0x01;
        assert!(!constant_time_eq(&mac, &flipped));
        assert!(!constant_time_eq(&mac, &mac[..31]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(hex_decode("DeAdBeEf"), Some(vec![0xde, 0xad, 0xbe, 0xef]));
    }

    // -------------------------------------------------------------------------
    // 6. RFC 4648 Standard & URL-Safe Base64 Codec Tests
    // -------------------------------------------------------------------------

    #[test]
    fn rfc_4648_base64_vectors_and_roundtrips() {
        let vectors = [
            (b"" as &[u8], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, expected) in vectors {
            assert_eq!(encode_standard(raw), expected);
            assert_eq!(encode(raw), expected);
            assert_eq!(decode_standard(expected).as_deref(), Ok(raw));
            assert_eq!(decode(expected).as_deref(), Ok(raw));

            let unpadded = expected.trim_end_matches('=');
            assert_eq!(encode_standard_no_pad(raw), unpadded);
            assert_eq!(decode_standard(unpadded).as_deref(), Ok(raw));
        }

        // Verify '+' / '/' vs '-' / '_' alphabet distinction.
        let special = [0xfb, 0xff, 0xbf];
        assert_eq!(encode_standard(&special), "+/+/" );
        assert_eq!(encode_url(&special), "-_-_");
        assert_eq!(encode_url_padded(&special), "-_-_");
        assert_eq!(decode_standard("+/+/").as_deref(), Ok(&special[..]));
        assert_eq!(decode_url("-_-_").as_deref(), Ok(&special[..]));
        assert!(matches!(
            decode_standard("-_-_"),
            Err(Base64Error::InvalidCharacter { byte: b'-', index: 0 })
        ));
        assert!(matches!(
            decode_url("+/+/"),
            Err(Base64Error::InvalidCharacter { byte: b'+', index: 0 })
        ));

        // Full 0..=255 byte coverage across all remainder mod-3 classes.
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        for len in 0..=67 {
            let slice = &all_bytes[..len];
            assert_eq!(decode_standard(&encode_standard(slice)).as_deref(), Ok(slice));
            assert_eq!(
                decode_standard(&encode_standard_no_pad(slice)).as_deref(),
                Ok(slice)
            );
            assert_eq!(decode_url(&encode_url(slice)).as_deref(), Ok(slice));
            assert_eq!(decode_url(&encode_url_padded(slice)).as_deref(), Ok(slice));
        }
    }

    #[test]
    fn base64_rejects_malformed_inputs_without_panicking() {
        assert_eq!(decode_standard("a"), Err(Base64Error::InvalidLength));
        assert_eq!(decode_standard("abcde"), Err(Base64Error::InvalidLength));
        assert_eq!(decode_standard("="), Err(Base64Error::InvalidPadding));
        assert_eq!(decode_standard("=="), Err(Base64Error::InvalidPadding));
        assert_eq!(decode_standard("==="), Err(Base64Error::InvalidPadding));
        assert_eq!(decode_standard("===="), Err(Base64Error::InvalidPadding));
        assert_eq!(decode_standard("Zg="), Err(Base64Error::InvalidPadding));
        assert_eq!(decode_standard("a=aa"), Err(Base64Error::InvalidPadding));
        assert_eq!(decode_standard("aa=a"), Err(Base64Error::InvalidPadding));
        // Non-canonical trailing bits: 'B' (1) has low 4 bits non-zero for 2-char tail.
        assert_eq!(
            decode_standard("AB=="),
            Err(Base64Error::NonCanonicalTrailingBits)
        );
        // Non-canonical trailing bits: 'B' (1) has low 2 bits non-zero for 3-char tail.
        assert_eq!(
            decode_url("AAB"),
            Err(Base64Error::NonCanonicalTrailingBits)
        );
        // Arbitrary non-ASCII / control / symbol fuzz strings never panic.
        for bad in ["\0\0\0\0", "🛡️🛡️", "Zm9v\n", "Zm 9v", "!!!!", "a===", "ab==="] {
            assert!(decode_standard(bad).is_err(), "expected err for {bad:?}");
            assert!(decode_url(bad).is_err(), "expected err for {bad:?}");
        }
    }

    // -------------------------------------------------------------------------
    // 7. Compile-Time Zero-Dependency & Offline Invariant Checks
    // -------------------------------------------------------------------------

    #[test]
    fn zero_external_dependencies_in_cargo_toml() {
        const MANIFEST: &str = include_str!("../Cargo.toml");
        let mut in_dep_section = false;
        for raw_line in MANIFEST.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let section = &line[1..line.len() - 1].trim();
                in_dep_section = *section == "dependencies"
                    || *section == "dev-dependencies"
                    || *section == "build-dependencies"
                    || section.ends_with(".dependencies")
                    || section.ends_with(".dev-dependencies")
                    || section.ends_with(".build-dependencies");
                continue;
            }
            assert!(
                !in_dep_section,
                "verishield-core must have ZERO external dependencies; found: {line}"
            );
        }
    }

    #[test]
    fn zero_network_socket_usage_in_core_sources() {
        const SOURCES: &[(&str, &str)] = &[
            ("types.rs", include_str!("types.rs")),
            ("json.rs", include_str!("json.rs")),
            ("sha256.rs", include_str!("sha256.rs")),
            ("base64.rs", include_str!("base64.rs")),
        ];
        for (name, src) in SOURCES {
            assert!(
                !src.contains("std::net") && !src.contains("TcpStream") && !src.contains("UdpSocket"),
                "verishield-core/{name} must remain 100% offline with zero network sockets"
            );
        }
    }
}
