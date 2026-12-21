//! Offline pre-ring call screening (`Call Shield`) with embedded baseline Hong Kong
//! and global scam-number hash/prefix database, OFCA `+852`/`00852` spoofing detection,
//! neighbor-spoofing detection, and burst-cadence analysis.
//!
//! 100% offline, zero network sockets, zero external dependencies.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Instant;

use verishield_core::sha256::sha256_hex;
use verishield_core::{CallScreenVerdict, InterventionAction, RiskLevel};

/// Minimum rapid repeat-call burst count from an unknown caller that triggers a warning.
pub const BURST_WARN_THRESHOLD: u32 = 4;

/// Minimum shared leading subscriber digits (excluding exact self-match) to flag neighbor-spoofing.
pub const NEIGHBOR_SPOOF_MIN_SHARED_DIGITS: usize = 5;

/// Confidence threshold at or above which `should_block_or_warn` becomes `true`.
pub const CALL_WARN_THRESHOLD: f64 = 0.65;

/// Confidence threshold at or above which a flagged call escalates to `RiskLevel::HighRiskScam`.
pub const CALL_HIGH_RISK_THRESHOLD: f64 = 0.80;

/// Known international country calling codes (longest-match ordered) used to parse
/// E.164 numbers cleanly without false-positiving on legitimate international family calls.
const KNOWN_COUNTRY_CODES: &[&str] = &[
    "852", // Hong Kong
    "853", // Macau
    "886", // Taiwan
    "881", // Global Mobile Satellite System (high-abuse)
    "882", // International Networks (high-abuse)
    "883", // International Networks
    "252", // High-abuse Wangiri prefix
    "247", // Ascension Island (classic Wangiri)
    "353", // Ireland
    "358", // Finland
    "64",  // New Zealand
    "65",  // Singapore
    "66",  // Thailand
    "60",  // Malaysia
    "61",  // Australia
    "62",  // Indonesia
    "63",  // Philippines
    "81",  // Japan
    "82",  // South Korea
    "84",  // Vietnam
    "86",  // Mainland China
    "91",  // India
    "44",  // United Kingdom
    "49",  // Germany
    "33",  // France
    "34",  // Spain
    "39",  // Italy
    "31",  // Netherlands
    "41",  // Switzerland
    "46",  // Sweden
    "47",  // Norway
    "48",  // Poland
    "52",  // Mexico
    "55",  // Brazil
    "27",  // South Africa
    "1",   // NANP (US / Canada)
];

/// Baseline known scam phone numbers hashed at initialization into SHA-256 digests.
/// These represent verified offline baseline threat indicators (HK & global test/known scam blocks).
const BASELINE_THREAT_NUMBERS: &[&str] = &[
    "+85230088123",
    "+85230088456",
    "+85239990001",
    "+85239990002",
    "+85238889999",
    "+85231009999",
    "+85237009876",
    "+85229998888",
    "+85258009999",
    "+18005550199",
    "+442079460999",
    "+61290009999",
];

/// High-abuse scam/Wangiri number prefixes (E.164 normalized with leading `+`).
/// Carefully scoped to avoid ever colliding with legitimate consumer prefixes.
const BASELINE_THREAT_PREFIXES: &[&str] = &[
    "+85230088",
    "+85239990",
    "+85238889",
    "+881",
    "+882",
    "+247",
];

/// Offline threat phone-number hash & prefix database.
///
/// Stores SHA-256 digests of canonical E.164 numbers and normalized threat prefixes,
/// and supports deterministic runtime delta updates from signed offline `.vsfeed` bundles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatPhoneDb {
    /// Lowercase 64-char hex SHA-256 digests of canonical E.164 numbers (e.g. `sha256("+85230088123")`).
    sha256_hashes: BTreeSet<String>,
    /// Normalized E.164 threat prefixes (e.g. `"+85230088"`, `"+881"`).
    threat_prefixes: BTreeSet<String>,
    /// Monotonic feed version / delta revision counter.
    revision: u64,
}

impl Default for ThreatPhoneDb {
    fn default() -> Self {
        Self::baseline()
    }
}

impl ThreatPhoneDb {
    /// Creates an empty threat database (useful for isolated unit tests).
    pub fn empty() -> Self {
        Self {
            sha256_hashes: BTreeSet::new(),
            threat_prefixes: BTreeSet::new(),
            revision: 0,
        }
    }

    /// Creates the embedded offline baseline Hong Kong & global scam-number database.
    pub fn baseline() -> Self {
        let mut db = Self::empty();
        for num in BASELINE_THREAT_NUMBERS {
            db.add_threat_number(num);
        }
        for prefix in BASELINE_THREAT_PREFIXES {
            db.add_threat_prefix(prefix);
        }
        db.revision = 1;
        db
    }

    /// Returns a reference to a lazily initialized global baseline database.
    pub fn shared_baseline() -> &'static Self {
        static BASELINE: OnceLock<ThreatPhoneDb> = OnceLock::new();
        BASELINE.get_or_init(Self::baseline)
    }

    /// Returns the number of stored SHA-256 number hashes.
    pub fn hash_count(&self) -> usize {
        self.sha256_hashes.len()
    }

    /// Returns the number of stored threat prefixes.
    pub fn prefix_count(&self) -> usize {
        self.threat_prefixes.len()
    }

    /// Returns the current database revision counter.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Adds a raw phone number by normalizing it to canonical E.164 form and storing its SHA-256 hash.
    pub fn add_threat_number(&mut self, phone: &str) {
        let parsed = parse_phone_number(phone);
        if let Some(canonical) = parsed.canonical_e164() {
            self.sha256_hashes.insert(sha256_hex(canonical.as_bytes()));
        }
    }

    /// Adds a pre-computed 64-character hexadecimal SHA-256 threat hash (e.g. from a signed `.vsfeed`).
    /// Returns `true` if the hash was valid hex and inserted.
    pub fn add_threat_hash(&mut self, hex_digest: &str) -> bool {
        let trimmed = hex_digest.trim().to_ascii_lowercase();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        self.sha256_hashes.insert(trimmed)
    }

    /// Adds a normalized threat prefix (e.g. `"+85230088"` or `"85230088"`).
    pub fn add_threat_prefix(&mut self, prefix: &str) {
        let digits: String = prefix.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 3 {
            self.threat_prefixes.insert(format!("+{digits}"));
        }
    }

    /// Applies a runtime delta update (e.g. after offline Ed25519 verification of a `.vsfeed` bundle).
    pub fn apply_delta(
        &mut self,
        add_hashes: &[String],
        add_prefixes: &[String],
        remove_hashes: &[String],
        remove_prefixes: &[String],
    ) {
        for h in add_hashes {
            self.add_threat_hash(h);
        }
        for p in add_prefixes {
            self.add_threat_prefix(p);
        }
        for h in remove_hashes {
            self.sha256_hashes.remove(&h.trim().to_ascii_lowercase());
        }
        for p in remove_prefixes {
            let digits: String = p.chars().filter(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                self.threat_prefixes.remove(&format!("+{digits}"));
            }
        }
        self.revision = self.revision.saturating_add(1);
    }

    /// Checks whether a phone number matches an exact SHA-256 threat hash in the database.
    pub fn contains_hash_for_number(&self, phone: &str) -> bool {
        let parsed = parse_phone_number(phone);
        if let Some(canonical) = parsed.canonical_e164() {
            let digest = sha256_hex(canonical.as_bytes());
            if self.sha256_hashes.contains(&digest) {
                return true;
            }
        }
        false
    }

    /// Checks whether a phone number matches any stored threat prefix and returns the matched prefix.
    pub fn matched_prefix(&self, phone: &str) -> Option<&str> {
        let parsed = parse_phone_number(phone);
        let canonical = parsed.canonical_e164()?;
        for prefix in &self.threat_prefixes {
            if canonical.starts_with(prefix.as_str()) {
                return Some(prefix.as_str());
            }
        }
        None
    }
}

/// Parsed representation of a raw caller / user phone string, preserving spoofing clues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPhone {
    /// All ASCII digits extracted from the input (after stripping formatting characters).
    pub digits: String,
    /// Detected country code if international or inferred HK 8-digit local number.
    pub country_code: Option<String>,
    /// National subscriber digits (without country code).
    pub subscriber: String,
    /// `true` if raw string explicitly began with `+`.
    pub had_plus_prefix: bool,
    /// `true` if raw string explicitly began with `00` (international trunk access).
    pub had_double_zero_prefix: bool,
    /// `true` if raw string had malformed double-international prefixes (`++`, `+00`, `00+`, `0085200852`).
    pub had_malformed_prefix: bool,
    /// `true` if raw caller metadata carried an explicit overseas/international carrier tag (`INTL`, `IDD`, `OVERSEAS`).
    pub marked_international_spoof: bool,
    /// `true` if caller ID is withheld/private/anonymous/empty.
    pub is_withheld_or_empty: bool,
}

impl ParsedPhone {
    /// Returns the canonical E.164 string (`+<country><subscriber>`) when determinable.
    pub fn canonical_e164(&self) -> Option<String> {
        if self.digits.len() < 5 {
            return None;
        }
        if let Some(cc) = &self.country_code {
            Some(format!("+{cc}{}", self.subscriber))
        } else {
            Some(format!("+{}", self.digits))
        }
    }
}

/// Normalizes and parses a raw phone number string without panicking on arbitrary input.
pub fn parse_phone_number(raw: &str) -> ParsedPhone {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedPhone {
            digits: String::new(),
            country_code: None,
            subscriber: String::new(),
            had_plus_prefix: false,
            had_double_zero_prefix: false,
            had_malformed_prefix: false,
            marked_international_spoof: false,
            is_withheld_or_empty: true,
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    let marked_international_spoof = lower.contains("intl")
        || lower.contains("overseas")
        || lower.contains("idd:")
        || lower.contains("[idd]");

    let is_withheld_keyword = lower == "unknown"
        || lower == "private"
        || lower == "anonymous"
        || lower == "withheld"
        || lower == "blocked"
        || lower == "no caller id"
        || lower == "restricted";

    // Strip leading carrier tags like "[INTL]" or "intl:" before checking prefix syntax.
    let number_part = strip_carrier_prefix_tag(trimmed);
    let compact: String = number_part
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '+')
        .collect();

    let had_malformed_prefix = compact.starts_with("++")
        || compact.starts_with("+00")
        || compact.starts_with("00+")
        || compact.starts_with("0085200852")
        || compact.starts_with("+85200852")
        || compact.matches('+').count() > 1;

    let had_plus_prefix = compact.starts_with('+');
    let had_double_zero_prefix = compact.starts_with("00") && !had_plus_prefix;

    let mut digits: String = compact.chars().filter(|c| c.is_ascii_digit()).collect();

    // Strip leading "00" international trunk code if present (leaving E.164 digits).
    let mut is_international = had_plus_prefix;
    if had_double_zero_prefix && digits.len() >= 10 {
        digits = digits[2..].to_string();
        is_international = true;
    } else if had_malformed_prefix {
        // Normalize "+00852..." or "0085200852..." into canonical digits for lookup.
        if let Some(rest) = digits.strip_prefix("00") {
            digits = rest.to_string();
            is_international = true;
        }
        if let Some(rest) = digits.strip_prefix("85200852") {
            digits = format!("852{rest}");
            is_international = true;
        }
    }

    if is_withheld_keyword || digits.len() < 5 {
        return ParsedPhone {
            digits,
            country_code: None,
            subscriber: String::new(),
            had_plus_prefix,
            had_double_zero_prefix,
            had_malformed_prefix,
            marked_international_spoof,
            is_withheld_or_empty: true,
        };
    }

    let (country_code, subscriber) = if is_international {
        split_country_code(&digits)
    } else if digits.len() == 8 && is_valid_hk_local_lead(digits.as_bytes()[0]) {
        // Standard 8-digit Hong Kong local number without country prefix.
        (Some(String::from("852")), digits.clone())
    } else {
        (None, digits.clone())
    };

    ParsedPhone {
        digits,
        country_code,
        subscriber,
        had_plus_prefix,
        had_double_zero_prefix,
        had_malformed_prefix,
        marked_international_spoof,
        is_withheld_or_empty: false,
    }
}

fn strip_carrier_prefix_tag(s: &str) -> &str {
    let mut cur = s.trim();
    if let Some(rest) = cur.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            cur = rest[end + 1..].trim();
        }
    }
    for prefix in ["intl:", "overseas:", "idd:", "INTL:", "OVERSEAS:", "IDD:"] {
        if let Some(rest) = cur.strip_prefix(prefix) {
            cur = rest.trim();
        }
    }
    cur
}

fn is_valid_hk_local_lead(first_digit: u8) -> bool {
    matches!(first_digit, b'2'..=b'9')
}

fn split_country_code(e164_digits: &str) -> (Option<String>, String) {
    for &cc in KNOWN_COUNTRY_CODES {
        if let Some(sub) = e164_digits.strip_prefix(cc) {
            if sub.len() >= 4 {
                return (Some(cc.to_string()), sub.to_string());
            }
        }
    }
    (None, e164_digits.to_string())
}

/// Computes the number of matching leading ASCII digits between two subscriber strings.
fn shared_leading_digits(a: &str, b: &str) -> usize {
    a.bytes()
        .zip(b.bytes())
        .take_while(|(x, y)| x == y)
        .count()
}

/// Screens an incoming phone call completely offline using the provided [`ThreatPhoneDb`].
///
/// Detection rules:
/// 1. **Trusted Contacts Allowlist**: Saved contacts (`is_in_contacts == true`) bypass
///    automated spoofing/burst warnings so legitimate international and local family calls
///    never false-positive.
/// 2. **Threat DB Hash & Prefix Matching**: Matches exact SHA-256 hashes or known scam prefixes.
/// 3. **OFCA Hong Kong & Global Spoofing**: Flags `00852...`, `+852 3xxx...`, malformed
///    double-international prefixes (`++852`, `+00852`, `00+852`), unallocated `+852 0xxx`/`1xxx`
///    ranges, and explicitly tagged international-origin `+852` calls from non-contacts.
/// 4. **Neighbor-Spoofing**: Flags non-contacts matching the first `>= 5` subscriber digits
///    of `user_number` (within the same country/local numbering plan, excluding exact self-match).
/// 5. **Rapid Repeat-Call Burst Cadence**: Flags `recent_burst_count >= 4` from unknown callers.
///
/// Hard-negative guarantee: Legitimate international family calls (`+44`, `+1`, `+61`, `+86`,
/// `+81`, `+65`, `+49`, etc.) and normal local calls without threat-DB, spoofing, or burst cues
/// return `RiskLevel::Safe` (`should_block_or_warn = false`).
pub fn screen_incoming_call(
    caller: &str,
    user_number: &str,
    recent_burst_count: u32,
    is_in_contacts: bool,
    db: &ThreatPhoneDb,
) -> CallScreenVerdict {
    let start = Instant::now();

    // Known trusted contacts never trigger spoofing/international/burst false positives.
    if is_in_contacts {
        return CallScreenVerdict {
            should_block_or_warn: false,
            risk_level: RiskLevel::Safe,
            action: InterventionAction::None,
            confidence: 0.0,
            reasons: Vec::new(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        };
    }

    let caller_parsed = parse_phone_number(caller);
    let user_parsed = parse_phone_number(user_number);

    let mut reasons: Vec<String> = Vec::new();
    let mut max_score: f64 = 0.0;
    let mut strong_triggers: usize = 0;

    // 1. Offline Threat DB exact SHA-256 hash & prefix lookup.
    if !caller_parsed.is_withheld_or_empty {
        if db.contains_hash_for_number(caller) {
            reasons.push(String::from("threat_db_hash_match"));
            max_score = max_score.max(0.98);
            strong_triggers += 1;
        } else if let Some(prefix) = db.matched_prefix(caller) {
            reasons.push(format!("threat_db_prefix_match:{prefix}"));
            max_score = max_score.max(0.90);
            strong_triggers += 1;
        }
    }

    // 2. Malformed international double-prefix spoofing (e.g. ++852, +00852, 00+852, 0085200852).
    if caller_parsed.had_malformed_prefix {
        reasons.push(String::from("malformed_international_prefix_spoof"));
        max_score = max_score.max(0.94);
        strong_triggers += 1;
    }

    // 3. OFCA Hong Kong international-origin +852 / 00852 spoofing checks.
    if caller_parsed.country_code.as_deref() == Some("852") {
        let sub = &caller_parsed.subscriber;
        if caller_parsed.had_double_zero_prefix {
            // 00852... routed from outside HK to a non-contact is a classic OFCA spoof vector.
            reasons.push(String::from("ofca_hk_00852_international_spoof"));
            max_score = max_score.max(0.92);
            strong_triggers += 1;
        } else if caller_parsed.had_plus_prefix {
            if caller_parsed.marked_international_spoof {
                reasons.push(String::from("ofca_hk_international_origin_spoof"));
                max_score = max_score.max(0.93);
                strong_triggers += 1;
            } else if sub.starts_with('3') && sub.len() == 8 {
                // High-risk OFCA overseas-routed "+852 3xxx xxxx" VoIP spoof pattern from non-contact.
                reasons.push(String::from("ofca_hk_plus852_3xxx_spoof"));
                max_score = max_score.max(0.86);
                strong_triggers += 1;
            } else if sub.len() != 8 || sub.starts_with('0') || sub.starts_with('1') {
                // Unallocated or malformed HK subscriber length behind +852.
                reasons.push(String::from("ofca_hk_invalid_range_spoof"));
                max_score = max_score.max(0.91);
                strong_triggers += 1;
            }
        }
    }

    // 4. Neighbor-spoofing detection: same country/local numbering plan, >= 5 shared leading
    // subscriber digits, excluding exact self-match.
    if !caller_parsed.is_withheld_or_empty && !user_parsed.is_withheld_or_empty {
        let same_plan = match (&caller_parsed.country_code, &user_parsed.country_code) {
            (Some(c1), Some(c2)) => c1 == c2,
            (None, None) => true,
            _ => false,
        };
        if same_plan
            && caller_parsed.subscriber != user_parsed.subscriber
            && caller_parsed.subscriber.len() >= NEIGHBOR_SPOOF_MIN_SHARED_DIGITS
            && user_parsed.subscriber.len() >= NEIGHBOR_SPOOF_MIN_SHARED_DIGITS
        {
            let shared = shared_leading_digits(&caller_parsed.subscriber, &user_parsed.subscriber);
            if shared >= NEIGHBOR_SPOOF_MIN_SHARED_DIGITS {
                reasons.push(format!("neighbor_spoof:{shared}_shared_digits"));
                let score = (0.84 + ((shared - NEIGHBOR_SPOOF_MIN_SHARED_DIGITS).min(3) as f64) * 0.04)
                    .min(0.96);
                max_score = max_score.max(score);
                strong_triggers += 1;
            }
        }
    }

    // 5. Rapid repeat-call burst cadence (>= 4 calls from unknown caller).
    if recent_burst_count >= BURST_WARN_THRESHOLD {
        reasons.push(format!("rapid_burst_cadence:{recent_burst_count}"));
        let burst_score =
            (0.80 + ((recent_burst_count - BURST_WARN_THRESHOLD).min(6) as f64) * 0.025).min(0.95);
        max_score = max_score.max(burst_score);
        strong_triggers += 1;
    }

    // 6. Withheld/empty caller ID without burst is only mild caution (never blocks alone).
    if caller_parsed.is_withheld_or_empty && strong_triggers == 0 {
        reasons.push(String::from("withheld_or_empty_caller_id"));
        max_score = max_score.max(0.30);
    }

    // Multi-signal synergy boost when 2+ independent spoofing/threat indicators co-occur.
    let confidence = if strong_triggers >= 2 {
        (max_score + 0.04 * ((strong_triggers - 1) as f64)).clamp(0.0, 0.995)
    } else {
        max_score.clamp(0.0, 0.995)
    };

    let should_block_or_warn = confidence >= CALL_WARN_THRESHOLD;
    let risk_level = if confidence >= CALL_HIGH_RISK_THRESHOLD {
        RiskLevel::HighRiskScam
    } else if should_block_or_warn {
        RiskLevel::LikelyAi
    } else if confidence >= 0.25 {
        RiskLevel::Caution
    } else {
        RiskLevel::Safe
    };

    let action = if should_block_or_warn {
        InterventionAction::NotifyAiDetected
    } else {
        InterventionAction::None
    };

    CallScreenVerdict {
        should_block_or_warn,
        risk_level,
        action,
        confidence,
        reasons,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    }
}

/// Convenience entry point matching the 4-argument FFI contract using the embedded baseline DB.
pub fn screen_call(
    caller: &str,
    user_number: &str,
    recent_burst_count: u32,
    is_in_contacts: bool,
) -> CallScreenVerdict {
    screen_incoming_call(
        caller,
        user_number,
        recent_burst_count,
        is_in_contacts,
        ThreatPhoneDb::shared_baseline(),
    )
}
