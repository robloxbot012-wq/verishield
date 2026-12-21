//! Embedded Offline Baseline + Ed25519-Signed Delta Threat Feed (`.vsfeed`).
//!
//! VeriShield ships with an embedded offline Hong Kong + global scam baseline
//! (`ThreatFeedStore::with_embedded_baseline()`) so Airplane Mode protection works
//! immediately on first launch. Institutional partners and threat ops teams publish
//! cryptographically signed `.vsfeed` delta bundles verified via RFC 8032 Ed25519
//! with strict monotonic `version` enforcement (blocking rollback and replay
//! attacks) and atomic merge semantics.

use std::collections::BTreeSet;

use verishield_core::json::{parse_json, JsonObjectBuilder};
use verishield_core::sha256::{hex_decode, sha256_hex};

use crate::ed25519::{sign, verify_raw, Keypair, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use crate::error::EnterpriseError;

/// Canonical `.vsfeed` delta JSON schema identifier.
pub const VSFEED_FORMAT_V1: &str = "vsfeed-v1";

/// Embedded offline baseline feed version.
pub const EMBEDDED_BASELINE_VERSION: u64 = 1;

/// Maximum accepted `.vsfeed` delta payload size (4 MiB) to bound memory usage.
pub const MAX_FEED_DELTA_BYTES: usize = 4 * 1024 * 1024;

/// Embedded baseline HK + global synthetic scam phone indicators (hashed on load;
/// zero plaintext personal phone numbers are stored in the runtime IOC table).
const EMBEDDED_BASELINE_PHONE_SEED_INDICATORS: &[&str] = &[
    "+85239990001",
    "+85239990002",
    "+85230089999",
    "+85221119999",
    "+85258089999",
    "+85269990001",
    "+85299990000",
    "+8613800009999",
    "+18005550199",
    "+442079460999",
];

/// Embedded baseline HK + global scam/phishing domains (canonical lowercased hostnames).
const EMBEDDED_BASELINE_SCAM_DOMAINS: &[&str] = &[
    "hsbc-hk-security-verify.xyz",
    "hangseng-ebank-alert.top",
    "bochk-reward-claim.vip",
    "hkma-anti-fraud-verify.xyz",
    "immd-hk-notice.top",
    "hkpost-parcel-redelivery.cc",
    "csl-5g-points-redeem.shop",
    "smartone-bill-refund.click",
    "hkt-club-bonus.vip",
    "octopus-subsidy-hk.top",
    "mpf-early-claim-hk.xyz",
    "ai-quant-profit-vip.top",
    "celebrity-crypto-giveaway.cc",
    "deepfake-wallet-recovery.xyz",
];

/// Embedded baseline AI-scam ad template perceptual hashes (64-bit hex dHash/pHash).
const EMBEDDED_BASELINE_AI_PHASHES: &[&str] = &[
    "8f7e6d5c4b3a2918",
    "a1b2c3d4e5f60718",
    "f0e1d2c3b4a59687",
    "1122334455667788",
    "99aabbccddeeff00",
    "deadbeefcafebabe",
];

/// Summary returned after an Ed25519-signed `.vsfeed` delta is atomically applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedApplyReport {
    pub previous_version: u64,
    pub new_version: u64,
    pub added_phone_hashes: usize,
    pub added_domains: usize,
    pub added_ai_phashes: usize,
    pub removed_entries: usize,
    pub total_phone_hashes: usize,
    pub total_domains: usize,
    pub total_ai_phashes: usize,
}

impl FeedApplyReport {
    /// Serializes this report to deterministic RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_u64("previous_version", self.previous_version)
            .field_u64("new_version", self.new_version)
            .field_u64("added_phone_hashes", self.added_phone_hashes as u64)
            .field_u64("added_domains", self.added_domains as u64)
            .field_u64("added_ai_phashes", self.added_ai_phashes as u64)
            .field_u64("removed_entries", self.removed_entries as u64)
            .field_u64("total_phone_hashes", self.total_phone_hashes as u64)
            .field_u64("total_domains", self.total_domains as u64)
            .field_u64("total_ai_phashes", self.total_ai_phashes as u64);
        obj.finish()
    }
}

/// Structured builder for generating `.vsfeed` delta JSON payloads (for enterprise CLI & tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatFeedDelta {
    pub version: u64,
    pub channel: String,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    pub scam_phone_hashes: Vec<String>,
    pub scam_domains: Vec<String>,
    pub ai_perceptual_hashes: Vec<String>,
    pub remove_scam_phone_hashes: Vec<String>,
    pub remove_scam_domains: Vec<String>,
    pub remove_ai_perceptual_hashes: Vec<String>,
}

impl ThreatFeedDelta {
    /// Serializes this delta into canonical UTF-8 JSON bytes ready for detached Ed25519 signing.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("format", VSFEED_FORMAT_V1)
            .field_u64("version", self.version)
            .field_str("channel", &self.channel)
            .field_u64("issued_at", self.issued_at);
        if let Some(exp) = self.expires_at {
            obj.field_u64("expires_at", exp);
        }
        obj.field_string_array("scam_phone_hashes", &self.scam_phone_hashes)
            .field_string_array("scam_domains", &self.scam_domains)
            .field_string_array("ai_perceptual_hashes", &self.ai_perceptual_hashes);
        if !self.remove_scam_phone_hashes.is_empty() {
            obj.field_string_array("remove_scam_phone_hashes", &self.remove_scam_phone_hashes);
        }
        if !self.remove_scam_domains.is_empty() {
            obj.field_string_array("remove_scam_domains", &self.remove_scam_domains);
        }
        if !self.remove_ai_perceptual_hashes.is_empty() {
            obj.field_string_array(
                "remove_ai_perceptual_hashes",
                &self.remove_ai_perceptual_hashes,
            );
        }
        obj.finish().into_bytes()
    }
}

/// Computes the detached 64-byte RFC 8032 Ed25519 signature for `.vsfeed` JSON bytes.
pub fn sign_feed_delta(feed_json_bytes: &[u8], signing_key: &Keypair) -> [u8; SIGNATURE_LENGTH] {
    sign(signing_key, feed_json_bytes).to_bytes()
}

/// Canonicalizes a caller-ID / phone string and returns its domain-separated
/// lowercase SHA-256 hex digest (64 hex chars). No plaintext number is retained.
pub fn hash_phone_indicator(raw_phone: &str) -> String {
    let mut digits = String::with_capacity(raw_phone.len());
    let trimmed = raw_phone.trim();
    for (idx, ch) in trimmed.chars().enumerate() {
        if ch.is_ascii_digit() || (ch == '+' && idx == 0) {
            digits.push(ch);
        }
    }
    let normalized = if let Some(rest) = digits.strip_prefix("00") {
        format!("+{rest}")
    } else {
        digits
    };
    let domain_input = format!("verishield:phone:v1:{normalized}");
    sha256_hex(domain_input.as_bytes())
}

/// Extracts and canonicalizes a lowercase ASCII hostname from a domain or URL.
pub fn canonicalize_domain(input: &str) -> Option<String> {
    let mut s = input.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(idx) = s.find("://") {
        s = &s[idx + 3..];
    }
    // Strip path, query, and fragment.
    if let Some(idx) = s.find(['/', '?', '#']) {
        s = &s[..idx];
    }
    // Strip optional userinfo@ prefix.
    if let Some(idx) = s.rfind('@') {
        s = &s[idx + 1..];
    }
    // Strip optional :port suffix (not IPv6 bracketed literals).
    if let Some(idx) = s.rfind(':') {
        s = &s[..idx];
    }
    let host = s.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host.starts_with('.') || host.starts_with('-') || host.ends_with('-') || host.contains("..")
    {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(host)
}

/// Offline-first enterprise threat intelligence store backed by an embedded HK + global
/// baseline and cryptographically authenticated `.vsfeed` monotonic deltas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatFeedStore {
    version: u64,
    channel: String,
    scam_phone_hashes: BTreeSet<String>,
    scam_domains: BTreeSet<String>,
    ai_perceptual_hashes: BTreeSet<String>,
}

impl Default for ThreatFeedStore {
    fn default() -> Self {
        Self::with_embedded_baseline()
    }
}

impl ThreatFeedStore {
    /// Creates an empty store at version `0` (primarily for isolated tests).
    pub fn empty() -> Self {
        Self {
            version: 0,
            channel: String::from("uninitialized"),
            scam_phone_hashes: BTreeSet::new(),
            scam_domains: BTreeSet::new(),
            ai_perceptual_hashes: BTreeSet::new(),
        }
    }

    /// Creates a store pre-populated with VeriShield's embedded offline Hong Kong
    /// + global baseline threat bundle (version `1`), requiring zero network access.
    pub fn with_embedded_baseline() -> Self {
        let mut scam_phone_hashes = BTreeSet::new();
        for &seed in EMBEDDED_BASELINE_PHONE_SEED_INDICATORS {
            scam_phone_hashes.insert(hash_phone_indicator(seed));
        }

        let mut scam_domains = BTreeSet::new();
        for &domain in EMBEDDED_BASELINE_SCAM_DOMAINS {
            scam_domains.insert(domain.to_owned());
        }

        let mut ai_perceptual_hashes = BTreeSet::new();
        for &phash in EMBEDDED_BASELINE_AI_PHASHES {
            ai_perceptual_hashes.insert(phash.to_owned());
        }

        Self {
            version: EMBEDDED_BASELINE_VERSION,
            channel: String::from("hk-global-baseline"),
            scam_phone_hashes,
            scam_domains,
            ai_perceptual_hashes,
        }
    }

    /// Returns the current monotonic threat feed version.
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Returns the active threat feed channel name.
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// Number of stored scam phone SHA-256 hashes.
    pub fn phone_hash_count(&self) -> usize {
        self.scam_phone_hashes.len()
    }

    /// Number of stored scam domains.
    pub fn domain_count(&self) -> usize {
        self.scam_domains.len()
    }

    /// Number of stored AI perceptual hashes.
    pub fn ai_phash_count(&self) -> usize {
        self.ai_perceptual_hashes.len()
    }

    /// Checks whether a canonical 64-char SHA-256 hex digest matches a known scam phone hash.
    pub fn is_scam_phone_hash(&self, sha256_hex_digest: &str) -> bool {
        let normalized = sha256_hex_digest.trim().to_ascii_lowercase();
        self.scam_phone_hashes.contains(&normalized)
    }

    /// Hashes a caller-ID string in memory and checks it against the offline scam phone set.
    pub fn is_scam_phone(&self, raw_phone: &str) -> bool {
        let digest = hash_phone_indicator(raw_phone);
        self.scam_phone_hashes.contains(&digest)
    }

    /// Checks whether a domain or URL matches a known scam domain (exact or subdomain suffix).
    pub fn is_scam_domain(&self, domain_or_url: &str) -> bool {
        let Some(host) = canonicalize_domain(domain_or_url) else {
            return false;
        };
        if self.scam_domains.contains(&host) {
            return true;
        }
        // Check parent domain suffixes (e.g., login.hsbc-hk-security-verify.xyz).
        let mut slice = host.as_str();
        while let Some(dot_idx) = slice.find('.') {
            slice = &slice[dot_idx + 1..];
            if !slice.contains('.') {
                break;
            }
            if self.scam_domains.contains(slice) {
                return true;
            }
        }
        false
    }

    /// Checks whether a hex perceptual hash matches a known AI-scam ad template.
    pub fn is_known_ai_phash(&self, phash_hex: &str) -> bool {
        let normalized = phash_hex.trim().to_ascii_lowercase();
        self.ai_perceptual_hashes.contains(&normalized)
    }

    /// Verifies an Ed25519-signed `.vsfeed` delta and enforces strictly monotonic
    /// `version` (`received_version > self.version`) before atomically merging all
    /// new scam phone hashes, scam domains, and AI perceptual hashes.
    ///
    /// If signature verification, JSON validation, or monotonic version checks fail,
    /// `self` is guaranteed to remain completely unmodified.
    pub fn apply_signed_feed_delta(
        &mut self,
        feed_json_bytes: &[u8],
        signature: &[u8; SIGNATURE_LENGTH],
        trusted_pubkey: &[u8; PUBLIC_KEY_LENGTH],
    ) -> Result<FeedApplyReport, EnterpriseError> {
        self.apply_signed_feed_delta_internal(feed_json_bytes, signature, trusted_pubkey, None)
    }

    /// Same as [`ThreatFeedStore::apply_signed_feed_delta`], plus validates optional
    /// `expires_at` against `now_unix`.
    pub fn apply_signed_feed_delta_at(
        &mut self,
        feed_json_bytes: &[u8],
        signature: &[u8; SIGNATURE_LENGTH],
        trusted_pubkey: &[u8; PUBLIC_KEY_LENGTH],
        now_unix: u64,
    ) -> Result<FeedApplyReport, EnterpriseError> {
        self.apply_signed_feed_delta_internal(
            feed_json_bytes,
            signature,
            trusted_pubkey,
            Some(now_unix),
        )
    }

    fn apply_signed_feed_delta_internal(
        &mut self,
        feed_json_bytes: &[u8],
        signature: &[u8; SIGNATURE_LENGTH],
        trusted_pubkey: &[u8; PUBLIC_KEY_LENGTH],
        now_unix: Option<u64>,
    ) -> Result<FeedApplyReport, EnterpriseError> {
        if feed_json_bytes.len() > MAX_FEED_DELTA_BYTES {
            return Err(EnterpriseError::PayloadTooLarge {
                max_bytes: MAX_FEED_DELTA_BYTES,
                actual_bytes: feed_json_bytes.len(),
            });
        }

        // 1. Cryptographically authenticate raw delta bytes BEFORE parsing untrusted JSON.
        verify_raw(trusted_pubkey, feed_json_bytes, signature)?;

        // 2. Parse UTF-8 + RFC 8259 JSON.
        let json_str =
            std::str::from_utf8(feed_json_bytes).map_err(|_| EnterpriseError::InvalidUtf8)?;
        let root =
            parse_json(json_str).map_err(|e| EnterpriseError::JsonParseError(e.to_string()))?;

        // 3. Validate format (if present) and strictly monotonic version (anti-rollback/replay).
        if let Some(fmt_val) = root.get("format") {
            let fmt_str = fmt_val
                .as_str()
                .ok_or(EnterpriseError::InvalidFieldValue("format"))?;
            if fmt_str != VSFEED_FORMAT_V1 {
                return Err(EnterpriseError::InvalidFieldValue("format"));
            }
        }

        let received_version = root
            .get_u64("version")
            .ok_or(EnterpriseError::MissingField("version"))?;
        if received_version <= self.version {
            return Err(EnterpriseError::ThreatFeedRollback {
                current_version: self.version,
                received_version,
            });
        }

        if let (Some(now), Some(exp_val)) = (now_unix, root.get("expires_at")) {
            let expires_at = exp_val
                .as_u64()
                .ok_or(EnterpriseError::InvalidFieldValue("expires_at"))?;
            if now >= expires_at {
                return Err(EnterpriseError::ThreatFeedExpired {
                    expires_at,
                    now_unix: now,
                });
            }
        }

        let next_channel = match root.get("channel") {
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or(EnterpriseError::InvalidFieldValue("channel"))?;
                if s.trim().is_empty() || s.len() > 128 {
                    return Err(EnterpriseError::InvalidFieldValue("channel"));
                }
                Some(s.to_owned())
            }
            None => None,
        };

        // 4. Stage and validate ALL indicator additions & removals before mutating `self`.
        let staged_add_phones = parse_hex_hash_list(&root, "scam_phone_hashes", 64, 64)?;
        let staged_add_domains = parse_domain_list(&root, "scam_domains")?;
        let staged_add_phashes = parse_hex_hash_list(&root, "ai_perceptual_hashes", 16, 64)?;

        let staged_rem_phones = parse_hex_hash_list(&root, "remove_scam_phone_hashes", 64, 64)?;
        let staged_rem_domains = parse_domain_list(&root, "remove_scam_domains")?;
        let staged_rem_phashes = parse_hex_hash_list(&root, "remove_ai_perceptual_hashes", 16, 64)?;

        // 5. Commit atomically (infallible from this point onward).
        let previous_version = self.version;
        self.version = received_version;
        if let Some(ch) = next_channel {
            self.channel = ch;
        }

        let mut removed_entries = 0usize;
        for h in staged_rem_phones {
            if self.scam_phone_hashes.remove(&h) {
                removed_entries += 1;
            }
        }
        for d in staged_rem_domains {
            if self.scam_domains.remove(&d) {
                removed_entries += 1;
            }
        }
        for p in staged_rem_phashes {
            if self.ai_perceptual_hashes.remove(&p) {
                removed_entries += 1;
            }
        }

        let mut added_phone_hashes = 0usize;
        for h in staged_add_phones {
            if self.scam_phone_hashes.insert(h) {
                added_phone_hashes += 1;
            }
        }
        let mut added_domains = 0usize;
        for d in staged_add_domains {
            if self.scam_domains.insert(d) {
                added_domains += 1;
            }
        }
        let mut added_ai_phashes = 0usize;
        for p in staged_add_phashes {
            if self.ai_perceptual_hashes.insert(p) {
                added_ai_phashes += 1;
            }
        }

        Ok(FeedApplyReport {
            previous_version,
            new_version: self.version,
            added_phone_hashes,
            added_domains,
            added_ai_phashes,
            removed_entries,
            total_phone_hashes: self.scam_phone_hashes.len(),
            total_domains: self.scam_domains.len(),
            total_ai_phashes: self.ai_perceptual_hashes.len(),
        })
    }

    /// Exports an anonymized JSON summary of current offline threat feed metadata and counts.
    pub fn to_summary_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("format", VSFEED_FORMAT_V1)
            .field_u64("version", self.version)
            .field_str("channel", &self.channel)
            .field_u64("scam_phone_hashes_count", self.scam_phone_hashes.len() as u64)
            .field_u64("scam_domains_count", self.scam_domains.len() as u64)
            .field_u64(
                "ai_perceptual_hashes_count",
                self.ai_perceptual_hashes.len() as u64,
            );
        obj.finish()
    }
}

fn parse_hex_hash_list(
    root: &verishield_core::json::JsonValue,
    field: &'static str,
    min_hex_len: usize,
    max_hex_len: usize,
) -> Result<Vec<String>, EnterpriseError> {
    let Some(val) = root.get(field) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or(EnterpriseError::InvalidFieldValue(field))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or(EnterpriseError::InvalidFieldValue(field))?
            .trim();
        if s.len() < min_hex_len || s.len() > max_hex_len || hex_decode(s).is_none() {
            return Err(EnterpriseError::InvalidFieldValue(field));
        }
        out.push(s.to_ascii_lowercase());
    }
    Ok(out)
}

fn parse_domain_list(
    root: &verishield_core::json::JsonValue,
    field: &'static str,
) -> Result<Vec<String>, EnterpriseError> {
    let Some(val) = root.get(field) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or(EnterpriseError::InvalidFieldValue(field))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or(EnterpriseError::InvalidFieldValue(field))?;
        let canonical =
            canonicalize_domain(s).ok_or(EnterpriseError::InvalidFieldValue(field))?;
        out.push(canonical);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_feed_keypair() -> Keypair {
        Keypair::from_seed([0x5A; 32])
    }

    #[test]
    fn embedded_baseline_works_completely_offline() {
        let store = ThreatFeedStore::with_embedded_baseline();
        assert_eq!(store.version(), 1);
        assert_eq!(store.channel(), "hk-global-baseline");
        assert!(store.phone_hash_count() >= 10);
        assert!(store.domain_count() >= 10);
        assert!(store.ai_phash_count() >= 6);

        // Phone normalization + hash lookup.
        assert!(store.is_scam_phone("+852 3999-0001"));
        assert!(store.is_scam_phone("00852 3999 0001"));
        assert!(!store.is_scam_phone("+852 2233 3000"));

        // Domain exact + subdomain matching.
        assert!(store.is_scam_domain("https://hsbc-hk-security-verify.xyz/login?id=1"));
        assert!(store.is_scam_domain("promo.hangseng-ebank-alert.top"));
        assert!(!store.is_scam_domain("https://www.hsbc.com.hk"));

        // Perceptual hash lookup (case-insensitive).
        assert!(store.is_known_ai_phash("8F7E6D5C4B3A2918"));
        assert!(!store.is_known_ai_phash("0000000000000000"));
    }

    #[test]
    fn applies_valid_signed_delta_atomically_and_blocks_rollback_and_replay() {
        let kp = test_feed_keypair();
        let pubkey = kp.public_key().to_bytes();
        let mut store = ThreatFeedStore::with_embedded_baseline();

        let new_phone_hash = hash_phone_indicator("+852 6777 8888");
        let delta_v2 = ThreatFeedDelta {
            version: 2,
            channel: String::from("hk-banking-v1"),
            issued_at: 1_766_000_000,
            expires_at: Some(1_800_000_000),
            scam_phone_hashes: vec![new_phone_hash.clone()],
            scam_domains: vec![String::from("fake-fps-hk-claim.vip")],
            ai_perceptual_hashes: vec![String::from("0123456789abcdef")],
            remove_scam_phone_hashes: vec![],
            remove_scam_domains: vec![],
            remove_ai_perceptual_hashes: vec![],
        };
        let bytes_v2 = delta_v2.to_json_bytes();
        let sig_v2 = sign_feed_delta(&bytes_v2, &kp);

        let report = store
            .apply_signed_feed_delta(&bytes_v2, &sig_v2, &pubkey)
            .expect("v2 delta applies cleanly");
        assert_eq!(report.previous_version, 1);
        assert_eq!(report.new_version, 2);
        assert_eq!(report.added_phone_hashes, 1);
        assert_eq!(report.added_domains, 1);
        assert_eq!(report.added_ai_phashes, 1);
        assert!(store.is_scam_phone("+852-6777-8888"));
        assert!(store.is_scam_domain("https://sub.fake-fps-hk-claim.vip/otp"));
        assert!(store.is_known_ai_phash("0123456789abcdef"));

        // Replay of v2 must be rejected.
        assert_eq!(
            store.apply_signed_feed_delta(&bytes_v2, &sig_v2, &pubkey),
            Err(EnterpriseError::ThreatFeedRollback {
                current_version: 2,
                received_version: 2,
            })
        );

        // Rollback to v1 must be rejected.
        let delta_v1 = ThreatFeedDelta {
            version: 1,
            ..delta_v2.clone()
        };
        let bytes_v1 = delta_v1.to_json_bytes();
        let sig_v1 = sign_feed_delta(&bytes_v1, &kp);
        assert_eq!(
            store.apply_signed_feed_delta(&bytes_v1, &sig_v1, &pubkey),
            Err(EnterpriseError::ThreatFeedRollback {
                current_version: 2,
                received_version: 1,
            })
        );
    }

    #[test]
    fn rejects_tampered_delta_and_preserves_atomicity_on_invalid_entry() {
        let kp = test_feed_keypair();
        let pubkey = kp.public_key().to_bytes();
        let mut store = ThreatFeedStore::with_embedded_baseline();
        let snapshot = store.clone();

        // 1. Tampered bytes after signing.
        let delta = ThreatFeedDelta {
            version: 2,
            channel: String::from("hk-banking-v1"),
            issued_at: 1_766_000_000,
            expires_at: None,
            scam_phone_hashes: vec![],
            scam_domains: vec![String::from("evil-hk-test.xyz")],
            ai_perceptual_hashes: vec![],
            remove_scam_phone_hashes: vec![],
            remove_scam_domains: vec![],
            remove_ai_perceptual_hashes: vec![],
        };
        let mut bytes = delta.to_json_bytes();
        let sig = sign_feed_delta(&bytes, &kp);
        bytes[0] ^= 0x20;
        assert_eq!(
            store.apply_signed_feed_delta(&bytes, &sig, &pubkey),
            Err(EnterpriseError::SignatureVerificationFailed)
        );
        assert_eq!(store, snapshot);

        // 2. Signed delta with one valid domain AND one invalid phone hash -> atomic rollback!
        let bad_entry_delta = ThreatFeedDelta {
            version: 3,
            channel: String::from("hk-banking-v1"),
            issued_at: 1_766_000_000,
            expires_at: None,
            scam_phone_hashes: vec![String::from("not-a-valid-sha256-hex")],
            scam_domains: vec![String::from("must-not-be-committed.xyz")],
            ai_perceptual_hashes: vec![],
            remove_scam_phone_hashes: vec![],
            remove_scam_domains: vec![],
            remove_ai_perceptual_hashes: vec![],
        };
        let bad_bytes = bad_entry_delta.to_json_bytes();
        let bad_sig = sign_feed_delta(&bad_bytes, &kp);
        assert_eq!(
            store.apply_signed_feed_delta(&bad_bytes, &bad_sig, &pubkey),
            Err(EnterpriseError::InvalidFieldValue("scam_phone_hashes"))
        );
        assert_eq!(store, snapshot);
        assert!(!store.is_scam_domain("must-not-be-committed.xyz"));
    }

    #[test]
    fn enforces_expiry_when_using_timestamped_apply() {
        let kp = test_feed_keypair();
        let pubkey = kp.public_key().to_bytes();
        let mut store = ThreatFeedStore::with_embedded_baseline();

        let delta = ThreatFeedDelta {
            version: 2,
            channel: String::from("hk-banking-v1"),
            issued_at: 1_700_000_000,
            expires_at: Some(1_710_000_000),
            scam_phone_hashes: vec![],
            scam_domains: vec![String::from("expired-feed-domain.xyz")],
            ai_perceptual_hashes: vec![],
            remove_scam_phone_hashes: vec![],
            remove_scam_domains: vec![],
            remove_ai_perceptual_hashes: vec![],
        };
        let bytes = delta.to_json_bytes();
        let sig = sign_feed_delta(&bytes, &kp);

        assert_eq!(
            store.apply_signed_feed_delta_at(&bytes, &sig, &pubkey, 1_720_000_000),
            Err(EnterpriseError::ThreatFeedExpired {
                expires_at: 1_710_000_000,
                now_unix: 1_720_000_000,
            })
        );
        assert_eq!(store.version(), 1);
    }

    #[test]
    fn supports_signed_revocation_removals_and_summary_json() {
        let kp = test_feed_keypair();
        let pubkey = kp.public_key().to_bytes();
        let mut store = ThreatFeedStore::with_embedded_baseline();
        assert!(store.is_scam_domain("hsbc-hk-security-verify.xyz"));

        let delta = ThreatFeedDelta {
            version: 2,
            channel: String::from("hk-banking-v1"),
            issued_at: 1_766_000_000,
            expires_at: None,
            scam_phone_hashes: vec![],
            scam_domains: vec![String::from("new-scam-campaign.cc")],
            ai_perceptual_hashes: vec![],
            remove_scam_phone_hashes: vec![hash_phone_indicator("+85239990001")],
            remove_scam_domains: vec![String::from("hsbc-hk-security-verify.xyz")],
            remove_ai_perceptual_hashes: vec![String::from("8f7e6d5c4b3a2918")],
        };
        let bytes = delta.to_json_bytes();
        let sig = sign_feed_delta(&bytes, &kp);
        let report = store
            .apply_signed_feed_delta(&bytes, &sig, &pubkey)
            .expect("revocation delta succeeds");

        assert_eq!(report.removed_entries, 3);
        assert_eq!(report.added_domains, 1);
        assert!(!store.is_scam_phone("+85239990001"));
        assert!(!store.is_scam_domain("hsbc-hk-security-verify.xyz"));
        assert!(!store.is_known_ai_phash("8f7e6d5c4b3a2918"));
        assert!(store.is_scam_domain("new-scam-campaign.cc"));

        let report_parsed = parse_json(&report.to_json()).expect("valid report json");
        assert_eq!(report_parsed.get_u64("removed_entries"), Some(3));

        let summary_parsed = parse_json(&store.to_summary_json()).expect("valid summary json");
        assert_eq!(summary_parsed.get_u64("version"), Some(2));
        assert_eq!(summary_parsed.get_str("channel"), Some("hk-banking-v1"));
    }

    #[test]
    fn domain_canonicalization_handles_urls_ports_and_invalid_hosts() {
        assert_eq!(
            canonicalize_domain("HTTPS://user@Sub.Example.HK:8443/path?a=1#frag"),
            Some(String::from("sub.example.hk"))
        );
        assert_eq!(
            canonicalize_domain("EXAMPLE.COM."),
            Some(String::from("example.com"))
        );
        assert_eq!(canonicalize_domain("localhost"), None);
        assert_eq!(canonicalize_domain("bad..domain.com"), None);
        assert_eq!(canonicalize_domain("-bad.com"), None);
        assert_eq!(canonicalize_domain(""), None);
    }
}
