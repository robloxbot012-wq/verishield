//! VeriShield Ad-Free B2B2C Enterprise Revenue & Offline Trust Infrastructure.
//!
//! 100% offline-first, zero external `crates.io` dependencies (`std` +
//! `verishield-core` only), `#![forbid(unsafe_code)]`, zero network sockets:
//! - [`ed25519`]: Pure-Rust RFC 8032 Ed25519 signing & verification.
//! - [`partner`]: Offline Ed25519-signed B2B2C Partner Pass QR provisioning.
//! - [`threat_feed`]: Embedded offline HK + global baseline and Ed25519-signed
//!   monotonic `.vsfeed` delta updates with anti-rollback/replay protection.
//! - [`telemetry`]: Compile-time enforced Zero-PII salted-hash opt-in telemetry.
//! - [`impact`]: Offline HK ITF / Gerontech grant aggregate impact metrics.

#![forbid(unsafe_code)]

pub mod ed25519;
pub mod error;
pub mod impact;
pub mod partner;
pub mod telemetry;
pub mod threat_feed;

pub use ed25519::{
    sign, verify, verify_raw, Keypair, PublicKey, Signature, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH,
    SIGNATURE_LENGTH,
};
pub use error::EnterpriseError;
pub use impact::{
    ImpactMetricsStore, DEFAULT_HKD_SAVED_PER_AI_LINK_BLOCKED,
    DEFAULT_HKD_SAVED_PER_SCAM_CALL_BLOCKED,
};
pub use partner::{
    demo_partner_root_keypair, issue_preset_partner_qr, issue_signed_partner_qr,
    verify_partner_qr, verify_partner_qr_to_json, PartnerPass, PartnerPreset,
    DEFAULT_PARTNER_ROOT_PUBKEY, HK_PARTNER_PRESETS, PARTNER_QR_PREFIX,
};
pub use telemetry::{
    derive_daily_salt, AnonymizedThreatSignal, TelemetryQueue, ThreatCategory,
    DEFAULT_TELEMETRY_QUEUE_CAPACITY,
};
pub use threat_feed::{
    canonicalize_domain, hash_phone_indicator, sign_feed_delta, FeedApplyReport, ThreatFeedDelta,
    ThreatFeedStore, EMBEDDED_BASELINE_VERSION, VSFEED_FORMAT_V1,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic PRNG (xorshift64*) for crash-safety fuzzing without external crates.
    struct XorShift64(u64);

    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                let val = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&val[..chunk.len()]);
            }
        }
    }

    #[test]
    fn fuzz_malformed_inputs_never_panic_across_all_enterprise_parsers() {
        let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
        let kp = Keypair::from_seed([0x21; 32]);
        let pubkey = kp.public_key().to_bytes();
        let mut store = ThreatFeedStore::with_embedded_baseline();

        for i in 0..250u32 {
            let len = (rng.next_u64() as usize) % 256;
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);

            // 1. Fuzz Ed25519 raw verification with arbitrary pubkeys, messages, and signatures.
            let mut rand_pk = [0u8; 32];
            let mut rand_sig = [0u8; 64];
            rng.fill_bytes(&mut rand_pk);
            rng.fill_bytes(&mut rand_sig);
            let _ = verify_raw(&rand_pk, &buf, &rand_sig);
            let _ = verify_raw(&pubkey, &buf, &rand_sig);
            let _ = PublicKey::from_bytes(&buf);

            // 2. Fuzz Partner QR verification with arbitrary ASCII/UTF-8 strings.
            let lossy = String::from_utf8_lossy(&buf);
            let _ = verify_partner_qr(&lossy, &pubkey, 1_766_000_000);
            let wrapped_qr = format!("VS-PARTNER-V1.{lossy}.{lossy}");
            let _ = verify_partner_qr(&wrapped_qr, &pubkey, 1_766_000_000);

            // 3. Fuzz threat feed delta verifier & lookup helpers.
            let _ = store.apply_signed_feed_delta(&buf, &rand_sig, &pubkey);
            if i % 5 == 0 {
                // Even if attacker signs garbage with the valid key, parser must reject cleanly without panic.
                let valid_sig = sign_feed_delta(&buf, &kp);
                let _ = store.apply_signed_feed_delta(&buf, &valid_sig, &pubkey);
            }
            let _ = store.is_scam_phone(&lossy);
            let _ = store.is_scam_domain(&lossy);
            let _ = store.is_known_ai_phash(&lossy);

            // 4. Fuzz telemetry sanitizer & impact cohort sanitizers.
            let salt = derive_daily_salt(&buf, rng.next_u64());
            let sig = AnonymizedThreatSignal::from_confidence(
                &lossy,
                &salt,
                ThreatCategory::AiMedia,
                &lossy,
                f64::from_bits(rng.next_u64()),
                rng.next_u64(),
            );
            assert!(sig.confidence_bucket() <= 10);
            assert_eq!(sig.salted_hash_hex().len(), 64);
            assert_eq!(sig.timestamp_hour() % 3600, 0);
            let _ = sig.to_json();

            let impact = ImpactMetricsStore::with_cohort(&lossy, Some(&lossy));
            let _ = impact.export_grant_summary_json();
        }
    }

    #[test]
    fn offline_audit_zero_external_deps_and_zero_network_imports() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let cargo_toml =
            std::fs::read_to_string(format!("{manifest_dir}/Cargo.toml")).expect("read Cargo.toml");

        // Verify only verishield-core path dependency is declared.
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
                "Unexpected external dependency in verishield-enterprise/Cargo.toml: {trimmed}"
            );
        }

        // Verify zero standard-library networking usage across all source files in this crate.
        let src_dir = format!("{manifest_dir}/src");
        for entry in std::fs::read_dir(&src_dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let content = std::fs::read_to_string(&path).expect("read source file");
                let forbidden_net = concat!("std::", "net");
                assert!(
                    !content.contains(forbidden_net),
                    "Forbidden network import found in {}",
                    path.display()
                );
            }
        }
    }
}
