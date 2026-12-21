//! Compile-time enforced Zero-PII salted-hash telemetry boundary.
//!
//! Telemetry is **strictly opt-in (`opt_in_enabled: false` by default)** and
//! locally queued store-and-forward when offline. Even when a user explicitly
//! opts in, [`AnonymizedThreatSignal`] enforces a hard type-system boundary:
//! raw phone numbers, full URLs, audio frames, screen pixels, names, emails,
//! and device identifiers **cannot exist** in the telemetry type.

use std::collections::VecDeque;

use verishield_core::json::JsonObjectBuilder;
use verishield_core::sha256::{hmac_sha256, hmac_sha256_hex};

/// Default bounded offline store-and-forward queue capacity.
pub const DEFAULT_TELEMETRY_QUEUE_CAPACITY: usize = 1024;

/// Coarse, non-identifying threat category for anonymized scam campaign telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatCategory {
    AiMedia,
    AiScamAdLink,
    ScamCall,
    SyntheticVoice,
    SemanticScam,
}

impl ThreatCategory {
    /// Returns the canonical wire representation of this category.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ThreatCategory::AiMedia => "ai_media",
            ThreatCategory::AiScamAdLink => "ai_scam_ad_link",
            ThreatCategory::ScamCall => "scam_call",
            ThreatCategory::SyntheticVoice => "synthetic_voice",
            ThreatCategory::SemanticScam => "semantic_scam",
        }
    }
}

/// Derives a daily UTC rotating 32-byte salt (`day = unix_timestamp / 86_400`)
/// from an epoch seed so threat hashes cannot be linked across days.
pub fn derive_daily_salt(epoch_seed: &[u8], unix_timestamp: u64) -> [u8; 32] {
    let utc_day = unix_timestamp / 86_400;
    let mut msg = Vec::with_capacity(32);
    msg.extend_from_slice(b"verishield:daily-salt:v1:");
    msg.extend_from_slice(&utc_day.to_be_bytes());
    hmac_sha256(epoch_seed, &msg)
}

/// Hard type-system boundary for anonymized threat telemetry.
///
/// Contains **ONLY**:
/// - `salted_hash_hex`: one-way keyed SHA-256 hex digest of a daily rotating salt + indicator
/// - `category`: coarse [`ThreatCategory`]
/// - `region_code`: sanitized uppercase coarse region code (e.g., `"HK"`, `"SG"`, `"UNK"`)
/// - `confidence_bucket`: quantized confidence in `0..=10`
/// - `timestamp_hour`: UTC timestamp rounded down to the hour (`ts - (ts % 3600)`)
///
/// Raw phone numbers, URLs, audio, pixels, names, emails, and device IDs cannot
/// be represented in this struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymizedThreatSignal {
    salted_hash_hex: String,
    category: ThreatCategory,
    region_code: String,
    confidence_bucket: u8,
    timestamp_hour: u64,
}

impl AnonymizedThreatSignal {
    /// Constructs an [`AnonymizedThreatSignal`] by immediately applying a one-way
    /// salted SHA-256 hash (`HMAC-SHA256(daily_salt, canonical_indicator)`),
    /// coarsening `timestamp_unix` to the UTC hour, clamping `confidence_bucket`
    /// to `0..=10`, and strictly sanitizing `region_code`.
    ///
    /// The `raw_indicator` is never stored or retained.
    pub fn from_indicator(
        raw_indicator: &str,
        daily_salt: &[u8; 32],
        category: ThreatCategory,
        region_code: &str,
        confidence_bucket: u8,
        timestamp_unix: u64,
    ) -> Self {
        let canonical = raw_indicator.trim().to_ascii_lowercase();
        let salted_hash_hex = hmac_sha256_hex(daily_salt, canonical.as_bytes());
        let region_code = sanitize_region_code(region_code);
        let confidence_bucket = confidence_bucket.min(10);
        let timestamp_hour = (timestamp_unix / 3600) * 3600;

        Self {
            salted_hash_hex,
            category,
            region_code,
            confidence_bucket,
            timestamp_hour,
        }
    }

    /// Convenience constructor accepting a continuous `[0.0, 1.0]` confidence score,
    /// quantized deterministically into `0..=10` (`NaN` maps to `0`).
    pub fn from_confidence(
        raw_indicator: &str,
        daily_salt: &[u8; 32],
        category: ThreatCategory,
        region_code: &str,
        confidence: f64,
        timestamp_unix: u64,
    ) -> Self {
        let bucket = if confidence.is_finite() {
            (confidence.clamp(0.0, 1.0) * 10.0).round() as u8
        } else {
            0
        };
        Self::from_indicator(
            raw_indicator,
            daily_salt,
            category,
            region_code,
            bucket,
            timestamp_unix,
        )
    }

    /// Returns the 64-character lowercase hex salted SHA-256 digest.
    pub fn salted_hash_hex(&self) -> &str {
        &self.salted_hash_hex
    }

    /// Returns the coarse [`ThreatCategory`].
    pub const fn category(&self) -> ThreatCategory {
        self.category
    }

    /// Returns the sanitized coarse region code (e.g. `"HK"`).
    pub fn region_code(&self) -> &str {
        &self.region_code
    }

    /// Returns the quantized confidence bucket in `0..=10`.
    pub const fn confidence_bucket(&self) -> u8 {
        self.confidence_bucket
    }

    /// Returns the hour-coarsened UTC Unix timestamp (`timestamp_hour % 3600 == 0`).
    pub const fn timestamp_hour(&self) -> u64 {
        self.timestamp_hour
    }

    /// Serializes this signal into deterministic RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("salted_hash_hex", &self.salted_hash_hex)
            .field_str("category", self.category.as_str())
            .field_str("region_code", &self.region_code)
            .field_u64("confidence_bucket", u64::from(self.confidence_bucket))
            .field_u64("timestamp_hour", self.timestamp_hour);
        obj.finish()
    }
}

/// Strictly opt-in (`opt_in_enabled: false` by default) offline store-and-forward
/// queue for [`AnonymizedThreatSignal`] batches.
#[derive(Debug, Clone)]
pub struct TelemetryQueue {
    opt_in_enabled: bool,
    max_queue_len: usize,
    pending: VecDeque<AnonymizedThreatSignal>,
}

impl Default for TelemetryQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryQueue {
    /// Creates a new telemetry queue with **opt-in disabled (`false`) by default**.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_TELEMETRY_QUEUE_CAPACITY)
    }

    /// Creates a bounded telemetry queue with **opt-in disabled (`false`) by default**.
    pub fn with_capacity(max_queue_len: usize) -> Self {
        Self {
            opt_in_enabled: false,
            max_queue_len: max_queue_len.max(1),
            pending: VecDeque::new(),
        }
    }

    /// Returns `true` only if the user explicitly opted into anonymous threat sharing.
    pub const fn is_opted_in(&self) -> bool {
        self.opt_in_enabled
    }

    /// Toggles user opt-in state. Disabling opt-in immediately wipes all locally
    /// queued signals.
    pub fn set_opt_in(&mut self, enabled: bool) {
        self.opt_in_enabled = enabled;
        if !enabled {
            self.pending.clear();
        }
    }

    /// Returns the number of queued anonymized signals waiting for store-and-forward.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Returns `true` if no signals are queued.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Clears all locally queued signals (supports one-tap local privacy wipe).
    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// Enqueues `signal` ONLY if `opt_in_enabled == true`.
    ///
    /// When `opt_in_enabled == false`, `signal` is silently discarded and this
    /// returns `false`. When the queue is full, the oldest entry is evicted so
    /// offline memory remains strictly bounded.
    pub fn enqueue_if_opted_in(&mut self, signal: AnonymizedThreatSignal) -> bool {
        if !self.opt_in_enabled {
            return false;
        }
        if self.pending.len() >= self.max_queue_len {
            self.pending.pop_front();
        }
        self.pending.push_back(signal);
        true
    }

    /// Drains up to `max_items` queued signals (returns empty vector if not opted in).
    pub fn drain_batch(&mut self, max_items: usize) -> Vec<AnonymizedThreatSignal> {
        if !self.opt_in_enabled || max_items == 0 {
            return Vec::new();
        }
        let take = max_items.min(self.pending.len());
        let mut batch = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(sig) = self.pending.pop_front() {
                batch.push(sig);
            }
        }
        batch
    }

    /// Drains up to `max_items` queued signals and serializes a deterministic
    /// zero-PII JSON batch for optional opportunistic upload when online.
    pub fn drain_batch_json(&mut self, max_items: usize) -> String {
        let batch = self.drain_batch(max_items);
        let mut signals_array = String::with_capacity(batch.len() * 160 + 2);
        signals_array.push('[');
        for (idx, sig) in batch.iter().enumerate() {
            if idx > 0 {
                signals_array.push(',');
            }
            signals_array.push_str(&sig.to_json());
        }
        signals_array.push(']');

        let mut obj = JsonObjectBuilder::new();
        obj.field_str("schema", "verishield-telemetry-v1")
            .field_bool("opt_in_enabled", self.opt_in_enabled)
            .field_bool("pii_free", true)
            .field_u64("count", batch.len() as u64)
            .field_raw("signals", &signals_array);
        obj.finish()
    }
}

/// Strictly sanitizes a region code into a coarse uppercase 2..=6 ASCII identifier
/// (e.g., `"HK"`, `"ZH-HK"`, `"US"`). Any suspicious or overly long value (such as
/// an accidentally supplied phone number, email, or device ID) collapses to `"UNK"`.
fn sanitize_region_code(raw: &str) -> String {
    let trimmed = raw.trim();
    if !(2..=6).contains(&trimmed.len()) {
        return String::from("UNK");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || b == b'-')
    {
        return String::from("UNK");
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') {
        return String::from("UNK");
    }
    trimmed.to_ascii_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use verishield_core::json::parse_json;

    #[test]
    fn telemetry_is_strictly_opt_out_by_default() {
        let mut queue = TelemetryQueue::new();
        assert!(!queue.is_opted_in());

        let salt = derive_daily_salt(b"epoch-seed-2026", 1_766_000_123);
        let sig = AnonymizedThreatSignal::from_confidence(
            "fake-bank-hk.xyz",
            &salt,
            ThreatCategory::AiScamAdLink,
            "hk",
            0.96,
            1_766_000_123,
        );

        assert!(!queue.enqueue_if_opted_in(sig));
        assert!(queue.is_empty());

        let json = queue.drain_batch_json(10);
        let parsed = parse_json(&json).expect("valid batch json");
        assert_eq!(parsed.get_u64("count"), Some(0));
        assert_eq!(parsed.get_bool("opt_in_enabled"), Some(false));
    }

    #[test]
    fn deterministic_zero_pii_audit_on_serialized_batch() {
        let mut queue = TelemetryQueue::new();
        queue.set_opt_in(true);

        let secret_phone = "+85291234567";
        let secret_url = "https://hsbc-hk-verify.xyz/login?user=chan.tai.man@example.com&token=secret999";
        let secret_name = "Chan Tai Man";
        let secret_email = "chan.tai.man@example.com";
        let secret_device = "IMEI-359881090123456";

        let day1_ts = 1_766_000_789u64;
        let salt_day1 = derive_daily_salt(b"verishield-salt-seed", day1_ts);
        let salt_day2 = derive_daily_salt(b"verishield-salt-seed", day1_ts + 86_400);

        // Daily salt rotation produces unlinkable hashes for the same indicator across days.
        let s1 = AnonymizedThreatSignal::from_indicator(
            secret_phone,
            &salt_day1,
            ThreatCategory::ScamCall,
            "hk",
            9,
            day1_ts,
        );
        let s1_next_day = AnonymizedThreatSignal::from_indicator(
            secret_phone,
            &salt_day2,
            ThreatCategory::ScamCall,
            "hk",
            9,
            day1_ts + 86_400,
        );
        assert_ne!(s1.salted_hash_hex(), s1_next_day.salted_hash_hex());
        assert_eq!(s1.salted_hash_hex().len(), 64);
        assert_eq!(s1.timestamp_hour() % 3600, 0);
        assert_eq!(s1.region_code(), "HK");

        // Even if a buggy caller passes PII into region_code, sanitization strips it to "UNK".
        let s2 = AnonymizedThreatSignal::from_confidence(
            secret_url,
            &salt_day1,
            ThreatCategory::AiScamAdLink,
            secret_email,
            1.42, // clamped to 10
            day1_ts + 125,
        );
        assert_eq!(s2.region_code(), "UNK");
        assert_eq!(s2.confidence_bucket(), 10);

        let s3 = AnonymizedThreatSignal::from_confidence(
            secret_name,
            &salt_day1,
            ThreatCategory::SemanticScam,
            secret_device,
            f64::NAN, // maps safely to 0
            day1_ts + 200,
        );
        assert_eq!(s3.region_code(), "UNK");
        assert_eq!(s3.confidence_bucket(), 0);

        assert!(queue.enqueue_if_opted_in(s1));
        assert!(queue.enqueue_if_opted_in(s2));
        assert!(queue.enqueue_if_opted_in(s3));
        assert_eq!(queue.len(), 3);

        let batch_json = queue.drain_batch_json(10);
        assert!(queue.is_empty());

        // Zero-PII audit: none of the raw identifiers may appear anywhere in serialized output.
        for forbidden in [
            secret_phone,
            "91234567",
            secret_url,
            "hsbc-hk-verify",
            "secret999",
            secret_name,
            "Chan",
            secret_email,
            "example.com",
            secret_device,
            "IMEI",
        ] {
            assert!(
                !batch_json.contains(forbidden),
                "PII leak detected for '{forbidden}' in {batch_json}"
            );
        }

        // Verify strict schema keys on every emitted signal object.
        let parsed = parse_json(&batch_json).expect("valid JSON");
        assert_eq!(parsed.get_u64("count"), Some(3));
        let signals = parsed.get("signals").unwrap().as_array().unwrap();
        let allowed_keys = [
            "salted_hash_hex",
            "category",
            "region_code",
            "confidence_bucket",
            "timestamp_hour",
        ];
        for item in signals {
            let entries = item.as_object().unwrap();
            assert_eq!(entries.len(), allowed_keys.len());
            for (k, _) in entries {
                assert!(allowed_keys.contains(&k.as_str()), "unexpected key: {k}");
            }
        }
    }

    #[test]
    fn disabling_opt_in_immediately_wipes_pending_queue() {
        let mut queue = TelemetryQueue::with_capacity(2);
        queue.set_opt_in(true);
        let salt = derive_daily_salt(b"seed", 1_766_000_000);
        for i in 0..5u8 {
            let sig = AnonymizedThreatSignal::from_indicator(
                &format!("scam-{i}.xyz"),
                &salt,
                ThreatCategory::AiMedia,
                "HK",
                8,
                1_766_000_000,
            );
            assert!(queue.enqueue_if_opted_in(sig));
        }
        // Bounded capacity enforced.
        assert_eq!(queue.len(), 2);

        // Turning off opt-in wipes locally queued items immediately.
        queue.set_opt_in(false);
        assert!(queue.is_empty());
    }

    #[test]
    fn partial_batch_draining_preserves_fifo_order_offline() {
        let mut queue = TelemetryQueue::new();
        queue.set_opt_in(true);
        let salt = derive_daily_salt(b"fifo-seed", 1_766_000_000);

        let categories = [
            ThreatCategory::AiMedia,
            ThreatCategory::AiScamAdLink,
            ThreatCategory::ScamCall,
            ThreatCategory::SyntheticVoice,
            ThreatCategory::SemanticScam,
        ];
        for (idx, &cat) in categories.iter().enumerate() {
            let sig = AnonymizedThreatSignal::from_indicator(
                &format!("ind-{idx}"),
                &salt,
                cat,
                "HK",
                (idx as u8) + 5,
                1_766_000_000,
            );
            assert!(queue.enqueue_if_opted_in(sig));
        }

        let first_two = queue.drain_batch(2);
        assert_eq!(first_two.len(), 2);
        assert_eq!(first_two[0].category(), ThreatCategory::AiMedia);
        assert_eq!(first_two[1].category(), ThreatCategory::AiScamAdLink);
        assert_eq!(queue.len(), 3);

        let rest_json = queue.drain_batch_json(10);
        let parsed = parse_json(&rest_json).expect("valid json");
        assert_eq!(parsed.get_u64("count"), Some(3));
        assert!(queue.is_empty());
    }
}
