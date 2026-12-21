//! Offline Gerontech Grant & Institutional Impact Metrics (`ImpactMetricsStore`).
//!
//! Maintains strictly local, append-only aggregate counters for Hong Kong
//! Innovation and Technology Fund (HK ITF / Gerontech), SIE Fund, and B2B2C
//! partner impact reporting — with zero per-user or per-device identifiers.

use verishield_core::json::JsonObjectBuilder;

/// Conservative default HKD loss-avoidance estimate per blocked AI scam ad link.
pub const DEFAULT_HKD_SAVED_PER_AI_LINK_BLOCKED: u64 = 3_500;

/// Conservative default HKD loss-avoidance estimate per blocked scam phone call.
pub const DEFAULT_HKD_SAVED_PER_SCAM_CALL_BLOCKED: u64 = 12_000;

/// Local append-only aggregate impact counter store for HK ITF / Gerontech grants
/// and institutional partner evaluations.
///
/// All counters use saturating monotonic addition so totals never overflow or
/// silently wrap. No personal data, phone numbers, URLs, or device IDs are stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpactMetricsStore {
    cohort_region: String,
    partner_id: Option<String>,
    ai_items_flagged: u64,
    ai_links_blocked: u64,
    calls_screened: u64,
    scam_calls_blocked: u64,
    estimated_hkd_saved: u64,
    window_start_hour: Option<u64>,
    window_end_hour: Option<u64>,
}

impl Default for ImpactMetricsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ImpactMetricsStore {
    /// Initializes an empty offline impact metrics store for the default `"HK"` region.
    pub fn new() -> Self {
        Self::with_cohort("HK", None)
    }

    /// Initializes an empty offline impact metrics store tagged with a coarse
    /// cohort region (e.g., `"HK"`) and optional institutional `partner_id`
    /// (e.g., `Some("hkcss-elderly-centers")`).
    pub fn with_cohort(region: &str, partner_id: Option<&str>) -> Self {
        let sanitized_region = sanitize_cohort_region(region);
        let sanitized_partner = partner_id.and_then(sanitize_partner_id);
        Self {
            cohort_region: sanitized_region,
            partner_id: sanitized_partner,
            ai_items_flagged: 0,
            ai_links_blocked: 0,
            calls_screened: 0,
            scam_calls_blocked: 0,
            estimated_hkd_saved: 0,
            window_start_hour: None,
            window_end_hour: None,
        }
    }

    /// Records a Stage-1 AI-generated content detection notification (`NotifyAiDetected`).
    pub fn record_ai_item_flagged(&mut self) {
        self.ai_items_flagged = self.ai_items_flagged.saturating_add(1);
    }

    /// Records a Stage-2 blocked AI scam link intervention (`BlockLinkWithModal`),
    /// adding [`DEFAULT_HKD_SAVED_PER_AI_LINK_BLOCKED`] to `estimated_hkd_saved`.
    pub fn record_ai_link_blocked(&mut self) {
        self.record_ai_link_blocked_with_hkd(DEFAULT_HKD_SAVED_PER_AI_LINK_BLOCKED);
    }

    /// Records a Stage-2 blocked AI scam link with an explicit conservative HKD estimate.
    pub fn record_ai_link_blocked_with_hkd(&mut self, hkd_saved: u64) {
        self.ai_links_blocked = self.ai_links_blocked.saturating_add(1);
        self.estimated_hkd_saved = self.estimated_hkd_saved.saturating_add(hkd_saved);
    }

    /// Records an incoming call screened offline by Call Shield.
    pub fn record_call_screened(&mut self) {
        self.calls_screened = self.calls_screened.saturating_add(1);
    }

    /// Records a scam call blocked/warned by Call Shield / Voice Guard,
    /// adding [`DEFAULT_HKD_SAVED_PER_SCAM_CALL_BLOCKED`] to `estimated_hkd_saved`.
    pub fn record_scam_call_blocked(&mut self) {
        self.record_scam_call_blocked_with_hkd(DEFAULT_HKD_SAVED_PER_SCAM_CALL_BLOCKED);
    }

    /// Records a blocked scam call with an explicit conservative HKD estimate.
    pub fn record_scam_call_blocked_with_hkd(&mut self, hkd_saved: u64) {
        self.scam_calls_blocked = self.scam_calls_blocked.saturating_add(1);
        self.estimated_hkd_saved = self.estimated_hkd_saved.saturating_add(hkd_saved);
    }

    /// Atomically records a screened call and, if `was_scam_blocked`, also records
    /// a blocked scam call with default conservative HKD savings.
    pub fn record_screened_call_outcome(&mut self, was_scam_blocked: bool) {
        self.record_call_screened();
        if was_scam_blocked {
            self.record_scam_call_blocked();
        }
    }

    /// Appends an explicitly estimated HKD fraud-loss avoidance amount.
    pub fn record_estimated_hkd_saved(&mut self, hkd_amount: u64) {
        self.estimated_hkd_saved = self.estimated_hkd_saved.saturating_add(hkd_amount);
    }

    /// Updates the coarse hour-rounded reporting window `[window_start_hour, window_end_hour]`.
    pub fn record_event_timestamp(&mut self, unix_timestamp: u64) {
        let hour = (unix_timestamp / 3600) * 3600;
        self.window_start_hour = Some(match self.window_start_hour {
            Some(existing) => existing.min(hour),
            None => hour,
        });
        self.window_end_hour = Some(match self.window_end_hour {
            Some(existing) => existing.max(hour),
            None => hour,
        });
    }

    /// Merges another anonymized store's aggregate counts into this store
    /// (for community-center or partner cohort rollups with zero PII).
    pub fn merge_aggregate(&mut self, other: &ImpactMetricsStore) {
        self.ai_items_flagged = self.ai_items_flagged.saturating_add(other.ai_items_flagged);
        self.ai_links_blocked = self.ai_links_blocked.saturating_add(other.ai_links_blocked);
        self.calls_screened = self.calls_screened.saturating_add(other.calls_screened);
        self.scam_calls_blocked = self
            .scam_calls_blocked
            .saturating_add(other.scam_calls_blocked);
        self.estimated_hkd_saved = self
            .estimated_hkd_saved
            .saturating_add(other.estimated_hkd_saved);

        if let Some(other_start) = other.window_start_hour {
            self.window_start_hour = Some(match self.window_start_hour {
                Some(s) => s.min(other_start),
                None => other_start,
            });
        }
        if let Some(other_end) = other.window_end_hour {
            self.window_end_hour = Some(match self.window_end_hour {
                Some(e) => e.max(other_end),
                None => other_end,
            });
        }
    }

    /// Explicit one-tap local privacy wipe (resets all counters to zero).
    pub fn reset_local_wipe(&mut self) {
        self.ai_items_flagged = 0;
        self.ai_links_blocked = 0;
        self.calls_screened = 0;
        self.scam_calls_blocked = 0;
        self.estimated_hkd_saved = 0;
        self.window_start_hour = None;
        self.window_end_hour = None;
    }

    /// Total AI items flagged via Stage-1 visual/haptic notification.
    pub const fn ai_items_flagged(&self) -> u64 {
        self.ai_items_flagged
    }

    /// Total AI scam ad/phishing links blocked via Stage-2 full-screen modal.
    pub const fn ai_links_blocked(&self) -> u64 {
        self.ai_links_blocked
    }

    /// Total calls screened offline by Call Shield.
    pub const fn calls_screened(&self) -> u64 {
        self.calls_screened
    }

    /// Total scam calls blocked/warned by Call Shield / Voice Guard.
    pub const fn scam_calls_blocked(&self) -> u64 {
        self.scam_calls_blocked
    }

    /// Conservative estimated Hong Kong Dollars (HKD) saved from prevented fraud.
    pub const fn estimated_hkd_saved(&self) -> u64 {
        self.estimated_hkd_saved
    }

    /// Sum of active protective interventions (`ai_items_flagged + ai_links_blocked + scam_calls_blocked`).
    pub const fn total_interventions(&self) -> u64 {
        self.ai_items_flagged
            .saturating_add(self.ai_links_blocked)
            .saturating_add(self.scam_calls_blocked)
    }

    /// Coarse reporting cohort region (e.g., `"HK"`).
    pub fn cohort_region(&self) -> &str {
        &self.cohort_region
    }

    /// Optional sponsoring institution ID.
    pub fn partner_id(&self) -> Option<&str> {
        self.partner_id.as_deref()
    }

    /// Exports an anonymized aggregate JSON report for HK ITF / Gerontech grant
    /// and institutional partner reporting.
    pub fn export_grant_summary_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("schema", "verishield-gerontech-impact-v1")
            .field_str("grant_framework", "HK-ITF-Gerontech")
            .field_str("privacy_mode", "aggregate_zero_pii")
            .field_str("cohort_region", &self.cohort_region);
        match &self.partner_id {
            Some(pid) => {
                obj.field_str("partner_id", pid);
            }
            None => {
                obj.field_raw("partner_id", "null");
            }
        }
        obj.field_u64("ai_items_flagged", self.ai_items_flagged)
            .field_u64("ai_links_blocked", self.ai_links_blocked)
            .field_u64("calls_screened", self.calls_screened)
            .field_u64("scam_calls_blocked", self.scam_calls_blocked)
            .field_u64("total_interventions", self.total_interventions())
            .field_u64("estimated_hkd_saved", self.estimated_hkd_saved);
        if let Some(start) = self.window_start_hour {
            obj.field_u64("window_start_hour", start);
        }
        if let Some(end) = self.window_end_hour {
            obj.field_u64("window_end_hour", end);
        }
        obj.finish()
    }
}

fn sanitize_cohort_region(raw: &str) -> String {
    let trimmed = raw.trim();
    if (2..=6).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'-')
        && !trimmed.starts_with('-')
        && !trimmed.ends_with('-')
    {
        trimmed.to_ascii_uppercase()
    } else {
        String::from("HK")
    }
}

fn sanitize_partner_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use verishield_core::json::parse_json;

    #[test]
    fn aggregates_impact_counters_and_exports_valid_grant_json() {
        let mut store = ImpactMetricsStore::with_cohort("hk", Some("hkcss-elderly-centers"));
        store.record_event_timestamp(1_766_000_111);
        store.record_ai_item_flagged();
        store.record_ai_item_flagged();
        store.record_ai_link_blocked();
        store.record_screened_call_outcome(false);
        store.record_screened_call_outcome(true);
        store.record_event_timestamp(1_766_010_999);

        assert_eq!(store.ai_items_flagged(), 2);
        assert_eq!(store.ai_links_blocked(), 1);
        assert_eq!(store.calls_screened(), 2);
        assert_eq!(store.scam_calls_blocked(), 1);
        assert_eq!(store.total_interventions(), 4);
        assert_eq!(
            store.estimated_hkd_saved(),
            DEFAULT_HKD_SAVED_PER_AI_LINK_BLOCKED + DEFAULT_HKD_SAVED_PER_SCAM_CALL_BLOCKED
        );

        let json = store.export_grant_summary_json();
        let parsed = parse_json(&json).expect("valid JSON");
        assert_eq!(parsed.get_str("schema"), Some("verishield-gerontech-impact-v1"));
        assert_eq!(parsed.get_str("grant_framework"), Some("HK-ITF-Gerontech"));
        assert_eq!(parsed.get_str("privacy_mode"), Some("aggregate_zero_pii"));
        assert_eq!(parsed.get_str("cohort_region"), Some("HK"));
        assert_eq!(parsed.get_str("partner_id"), Some("hkcss-elderly-centers"));
        assert_eq!(parsed.get_u64("ai_items_flagged"), Some(2));
        assert_eq!(parsed.get_u64("ai_links_blocked"), Some(1));
        assert_eq!(parsed.get_u64("calls_screened"), Some(2));
        assert_eq!(parsed.get_u64("scam_calls_blocked"), Some(1));
        assert_eq!(parsed.get_u64("total_interventions"), Some(4));
        assert_eq!(parsed.get_u64("estimated_hkd_saved"), Some(15_500));
        assert_eq!(parsed.get_u64("window_start_hour").unwrap() % 3600, 0);
        assert_eq!(parsed.get_u64("window_end_hour").unwrap() % 3600, 0);
    }

    #[test]
    fn cohort_merge_and_saturating_counters_never_overflow() {
        let mut center_a = ImpactMetricsStore::with_cohort("HK", Some("hkcss-sha-tin"));
        center_a.record_ai_link_blocked_with_hkd(u64::MAX - 10);

        let mut center_b = ImpactMetricsStore::with_cohort("HK", Some("hkcss-kwun-tong"));
        center_b.record_scam_call_blocked_with_hkd(500);
        center_b.record_ai_item_flagged();

        center_a.merge_aggregate(&center_b);
        assert_eq!(center_a.estimated_hkd_saved(), u64::MAX);
        assert_eq!(center_a.ai_items_flagged(), 1);
        assert_eq!(center_a.ai_links_blocked(), 1);
        assert_eq!(center_a.scam_calls_blocked(), 1);

        center_a.reset_local_wipe();
        assert_eq!(center_a.total_interventions(), 0);
        assert_eq!(center_a.estimated_hkd_saved(), 0);
    }

    #[test]
    fn default_store_exports_null_partner_id_and_sanitizes_invalid_cohort() {
        let mut store = ImpactMetricsStore::default();
        store.record_call_screened();
        store.record_estimated_hkd_saved(5_000);

        let json = store.export_grant_summary_json();
        let parsed = parse_json(&json).expect("valid JSON");
        assert_eq!(parsed.get_str("cohort_region"), Some("HK"));
        assert_eq!(parsed.get("partner_id"), Some(&verishield_core::json::JsonValue::Null));
        assert_eq!(parsed.get_u64("calls_screened"), Some(1));
        assert_eq!(parsed.get_u64("estimated_hkd_saved"), Some(5_000));

        // Attempt to inject PII as cohort/partner_id -> sanitized safely.
        let sanitized =
            ImpactMetricsStore::with_cohort("+85291234567", Some("alice@example.com"));
        assert_eq!(sanitized.cohort_region(), "HK");
        assert_eq!(sanitized.partner_id(), None);
    }
}
