//! Canonical VeriShield enums, structs, device-tier classification, and signal fusion.

use std::fmt;
use std::str::FromStr;

use crate::json::{
    json_bool, json_f64, json_signals_array, json_str, json_string_array, JsonObjectBuilder,
};

/// Canonical Stage-2 modal i18n key for the AI warning title.
pub const MODAL_AI_WARNING_TITLE_KEY: &str = "modal_ai_warning_title";
/// Canonical Stage-2 modal i18n key for the AI warning body.
pub const MODAL_AI_WARNING_BODY_KEY: &str = "modal_ai_warning_body";
/// Canonical Stage-2 modal i18n key for the phishing / scam website warning title.
pub const MODAL_PHISHING_WARNING_TITLE_KEY: &str = "modal_phishing_warning_title";
/// Canonical Stage-2 modal i18n key for the phishing / scam website warning body.
pub const MODAL_PHISHING_WARNING_BODY_KEY: &str = "modal_phishing_warning_body";
/// Canonical Stage-2 modal i18n key for the safe default action ("Take Me Back").
pub const MODAL_TAKE_ME_BACK_KEY: &str = "modal_take_me_back";
/// Canonical Stage-2 modal i18n key for the explicit secondary action ("Acknowledge & Continue").
pub const MODAL_ACKNOWLEDGE_CONTINUE_KEY: &str = "modal_acknowledge_continue";

/// Minimum RAM (in MiB) required to enable Tier-2 Enhanced on-device AI protection.
pub const MIN_ENHANCED_RAM_MB: u32 = 6144;
/// Minimum battery percentage required to run Tier-2 Enhanced on-device AI protection.
pub const MIN_ENHANCED_BATTERY_PERCENT: u8 = 15;

/// Canonical risk classification shared across all VeriShield detection engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RiskLevel {
    Safe,
    Caution,
    LikelyAi,
    VerifiedAi,
    HighRiskScam,
}

impl RiskLevel {
    /// Canonical lowercase snake_case wire representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "safe",
            RiskLevel::Caution => "caution",
            RiskLevel::LikelyAi => "likely_ai",
            RiskLevel::VerifiedAi => "verified_ai",
            RiskLevel::HighRiskScam => "high_risk_scam",
        }
    }

    /// Returns `true` when content is flagged as likely/verified AI or a high-risk scam.
    pub const fn is_flagged(&self) -> bool {
        matches!(
            self,
            RiskLevel::LikelyAi | RiskLevel::VerifiedAi | RiskLevel::HighRiskScam
        )
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RiskLevel {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "safe" => Ok(RiskLevel::Safe),
            "caution" => Ok(RiskLevel::Caution),
            "likely_ai" => Ok(RiskLevel::LikelyAi),
            "verified_ai" => Ok(RiskLevel::VerifiedAi),
            "high_risk_scam" => Ok(RiskLevel::HighRiskScam),
            _ => Err(()),
        }
    }
}

/// Two-stage automatic background intervention action (visual + haptic only; zero TTS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterventionAction {
    None,
    NotifyAiDetected,
    BlockLinkWithModal,
    BlockPhishingWithModal,
}

impl InterventionAction {
    /// Canonical lowercase snake_case wire representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            InterventionAction::None => "none",
            InterventionAction::NotifyAiDetected => "notify_ai_detected",
            InterventionAction::BlockLinkWithModal => "block_link_with_modal",
            InterventionAction::BlockPhishingWithModal => "block_phishing_with_modal",
        }
    }
}

impl fmt::Display for InterventionAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InterventionAction {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(InterventionAction::None),
            "notify_ai_detected" => Ok(InterventionAction::NotifyAiDetected),
            "block_link_with_modal" => Ok(InterventionAction::BlockLinkWithModal),
            "block_phishing_with_modal" => Ok(InterventionAction::BlockPhishingWithModal),
            _ => Err(()),
        }
    }
}

/// On-device inference tier determined strictly from hardware, battery, and user opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceTier {
    /// `< 6144 MB` RAM, or no NPU/FP16, or battery `< 15%`, or low power mode, or not opted in.
    Standard,
    /// `>= 6144 MB` RAM && `has_npu_or_fp16` && `battery >= 15` && `!low_power_mode` && `user_opted_in_tier2`.
    Enhanced,
}

impl DeviceTier {
    /// Canonical lowercase wire representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            DeviceTier::Standard => "standard",
            DeviceTier::Enhanced => "enhanced",
        }
    }
}

impl fmt::Display for DeviceTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeviceTier {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "standard" => Ok(DeviceTier::Standard),
            "enhanced" => Ok(DeviceTier::Enhanced),
            _ => Err(()),
        }
    }
}

/// Hardware and runtime capabilities used for offline Tier-1 vs Tier-2 gating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub ram_mb: u32,
    pub cpu_cores: u8,
    pub has_npu_or_fp16: bool,
    pub battery_percent: u8,
    pub low_power_mode: bool,
    pub user_opted_in_tier2: bool,
}

impl Default for DeviceCapabilities {
    fn default() -> Self {
        Self {
            ram_mb: 4096,
            cpu_cores: 4,
            has_npu_or_fp16: false,
            battery_percent: 100,
            low_power_mode: false,
            user_opted_in_tier2: false,
        }
    }
}

impl DeviceCapabilities {
    /// Deterministic RFC 8259 JSON representation.
    pub fn to_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_u64("ram_mb", u64::from(self.ram_mb));
        obj.field_u64("cpu_cores", u64::from(self.cpu_cores));
        obj.field_bool("has_npu_or_fp16", self.has_npu_or_fp16);
        obj.field_u64("battery_percent", u64::from(self.battery_percent));
        obj.field_bool("low_power_mode", self.low_power_mode);
        obj.field_bool("user_opted_in_tier2", self.user_opted_in_tier2);
        obj.finish()
    }
}

/// Individual forensic or heuristic signal contributing to a fused verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct DetectionSignal {
    pub name: String,
    pub category: String,
    /// Signal score clamped to `[0.0, 1.0]`.
    pub score: f64,
    /// Non-negative fusion weight (`>= 0.0`).
    pub weight: f64,
    pub detail: String,
}

impl DetectionSignal {
    /// Creates a new `DetectionSignal`, safely clamping `score` to `[0.0, 1.0]`
    /// and sanitizing `weight` to finite non-negative values.
    pub fn new(
        name: impl Into<String>,
        category: impl Into<String>,
        score: f64,
        weight: f64,
        detail: impl Into<String>,
    ) -> Self {
        let clean_score = if score.is_nan() {
            0.0
        } else {
            score.clamp(0.0, 1.0)
        };
        let clean_weight = if !weight.is_finite() || weight < 0.0 {
            0.0
        } else {
            weight
        };
        Self {
            name: name.into(),
            category: category.into(),
            score: clean_score,
            weight: clean_weight,
            detail: detail.into(),
        }
    }

    /// Deterministic RFC 8259 JSON representation.
    pub fn to_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("name", &self.name);
        obj.field_str("category", &self.category);
        obj.field_f64("score", self.score);
        obj.field_f64("weight", self.weight);
        obj.field_str("detail", &self.detail);
        obj.finish()
    }
}

/// Verdict produced by image/frame AI-media forensics (`verishield-media`).
#[derive(Debug, Clone, PartialEq)]
pub struct MediaVerdict {
    pub is_ai_or_scam: bool,
    pub risk_level: RiskLevel,
    pub action: InterventionAction,
    pub confidence: f64,
    pub signals: Vec<DetectionSignal>,
    pub plain_reason: String,
    pub elapsed_ms: f64,
}

impl MediaVerdict {
    /// Deterministic RFC 8259 JSON representation.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"is_ai_or_scam\":");
        out.push_str(json_bool(self.is_ai_or_scam));
        out.push_str(",\"risk_level\":");
        out.push_str(&json_str(self.risk_level.as_str()));
        out.push_str(",\"action\":");
        out.push_str(&json_str(self.action.as_str()));
        out.push_str(",\"confidence\":");
        out.push_str(&json_f64(self.confidence));
        out.push_str(",\"signals\":");
        out.push_str(&json_signals_array(&self.signals));
        out.push_str(",\"plain_reason\":");
        out.push_str(&json_str(&self.plain_reason));
        out.push_str(",\"elapsed_ms\":");
        out.push_str(&json_f64(self.elapsed_ms));
        out.push('}');
        out
    }
}

/// Stage-2 ad/link tap interception verdict (`verishield-media`).
#[derive(Debug, Clone, PartialEq)]
pub struct LinkInterceptDecision {
    pub should_block: bool,
    pub risk_level: RiskLevel,
    pub action: InterventionAction,
    pub confidence: f64,
    pub signals: Vec<DetectionSignal>,
    pub modal_title_key: String,
    pub modal_body_key: String,
    pub plain_reason: String,
    pub elapsed_ms: f64,
}

impl LinkInterceptDecision {
    /// Deterministic RFC 8259 JSON representation.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(320);
        out.push_str("{\"should_block\":");
        out.push_str(json_bool(self.should_block));
        out.push_str(",\"risk_level\":");
        out.push_str(&json_str(self.risk_level.as_str()));
        out.push_str(",\"action\":");
        out.push_str(&json_str(self.action.as_str()));
        out.push_str(",\"confidence\":");
        out.push_str(&json_f64(self.confidence));
        out.push_str(",\"signals\":");
        out.push_str(&json_signals_array(&self.signals));
        out.push_str(",\"modal_title_key\":");
        out.push_str(&json_str(&self.modal_title_key));
        out.push_str(",\"modal_body_key\":");
        out.push_str(&json_str(&self.modal_body_key));
        out.push_str(",\"plain_reason\":");
        out.push_str(&json_str(&self.plain_reason));
        out.push_str(",\"elapsed_ms\":");
        out.push_str(&json_f64(self.elapsed_ms));
        out.push('}');
        out
    }
}

/// Offline incoming call-screening verdict (`verishield-voice`).
#[derive(Debug, Clone, PartialEq)]
pub struct CallScreenVerdict {
    pub should_block_or_warn: bool,
    pub risk_level: RiskLevel,
    pub action: InterventionAction,
    pub confidence: f64,
    pub reasons: Vec<String>,
    pub elapsed_ms: f64,
}

impl CallScreenVerdict {
    /// Deterministic RFC 8259 JSON representation.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(224);
        out.push_str("{\"should_block_or_warn\":");
        out.push_str(json_bool(self.should_block_or_warn));
        out.push_str(",\"risk_level\":");
        out.push_str(&json_str(self.risk_level.as_str()));
        out.push_str(",\"action\":");
        out.push_str(&json_str(self.action.as_str()));
        out.push_str(",\"confidence\":");
        out.push_str(&json_f64(self.confidence));
        out.push_str(",\"reasons\":");
        out.push_str(&json_string_array(&self.reasons));
        out.push_str(",\"elapsed_ms\":");
        out.push_str(&json_f64(self.elapsed_ms));
        out.push('}');
        out
    }
}

/// Offline voice synthetic-speech / clone detection verdict (`verishield-voice`).
#[derive(Debug, Clone, PartialEq)]
pub struct VoiceVerdict {
    pub is_synthetic_or_scam: bool,
    pub risk_level: RiskLevel,
    pub action: InterventionAction,
    pub confidence: f64,
    pub tier_used: DeviceTier,
    pub signals: Vec<DetectionSignal>,
    pub plain_reason: String,
    pub elapsed_ms: f64,
}

impl VoiceVerdict {
    /// Deterministic RFC 8259 JSON representation.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(288);
        out.push_str("{\"is_synthetic_or_scam\":");
        out.push_str(json_bool(self.is_synthetic_or_scam));
        out.push_str(",\"risk_level\":");
        out.push_str(&json_str(self.risk_level.as_str()));
        out.push_str(",\"action\":");
        out.push_str(&json_str(self.action.as_str()));
        out.push_str(",\"confidence\":");
        out.push_str(&json_f64(self.confidence));
        out.push_str(",\"tier_used\":");
        out.push_str(&json_str(self.tier_used.as_str()));
        out.push_str(",\"signals\":");
        out.push_str(&json_signals_array(&self.signals));
        out.push_str(",\"plain_reason\":");
        out.push_str(&json_str(&self.plain_reason));
        out.push_str(",\"elapsed_ms\":");
        out.push_str(&json_f64(self.elapsed_ms));
        out.push('}');
        out
    }
}

/// Offline semantic scam-intent verdict (`verishield-llm`).
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticVerdict {
    pub is_scam_intent: bool,
    pub risk_level: RiskLevel,
    pub confidence: f64,
    pub matched_tactics: Vec<String>,
    pub tier_used: DeviceTier,
    pub fell_back_to_tier1: bool,
    pub elapsed_ms: f64,
}

impl SemanticVerdict {
    /// Deterministic RFC 8259 JSON representation.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"is_scam_intent\":");
        out.push_str(json_bool(self.is_scam_intent));
        out.push_str(",\"risk_level\":");
        out.push_str(&json_str(self.risk_level.as_str()));
        out.push_str(",\"confidence\":");
        out.push_str(&json_f64(self.confidence));
        out.push_str(",\"matched_tactics\":");
        out.push_str(&json_string_array(&self.matched_tactics));
        out.push_str(",\"tier_used\":");
        out.push_str(&json_str(self.tier_used.as_str()));
        out.push_str(",\"fell_back_to_tier1\":");
        out.push_str(json_bool(self.fell_back_to_tier1));
        out.push_str(",\"elapsed_ms\":");
        out.push_str(&json_f64(self.elapsed_ms));
        out.push('}');
        out
    }
}

/// Classifies a device into [`DeviceTier::Enhanced`] or [`DeviceTier::Standard`].
///
/// Returns [`DeviceTier::Enhanced`] if and only if:
/// `caps.ram_mb >= 6144 && caps.has_npu_or_fp16 && caps.battery_percent >= 15 && !caps.low_power_mode && caps.user_opted_in_tier2`.
pub const fn classify_device_tier(caps: &DeviceCapabilities) -> DeviceTier {
    if caps.ram_mb >= MIN_ENHANCED_RAM_MB
        && caps.has_npu_or_fp16
        && caps.battery_percent >= MIN_ENHANCED_BATTERY_PERCENT
        && !caps.low_power_mode
        && caps.user_opted_in_tier2
    {
        DeviceTier::Enhanced
    } else {
        DeviceTier::Standard
    }
}

/// Computes a NaN-safe weighted mean of [`DetectionSignal`] scores, clamped to `[0.0, 1.0]`.
///
/// - Signals with `NaN` score or non-finite / non-positive (`<= 0.0`) weight are ignored.
/// - Each valid signal's score is clamped to `[0.0, 1.0]` before weighting (`+inf -> 1.0`, `-inf -> 0.0`).
/// - Returns `0.0` if no valid signals with positive weight are present.
/// - Automatically rescales weights if direct summation overflows `f64::MAX`.
pub fn fuse_signals(signals: &[DetectionSignal]) -> f64 {
    let mut weighted_sum = 0.0_f64;
    let mut total_weight = 0.0_f64;

    for sig in signals {
        if sig.score.is_nan() || !sig.weight.is_finite() || sig.weight <= 0.0 {
            continue;
        }
        let score = sig.score.clamp(0.0, 1.0);
        weighted_sum += score * sig.weight;
        total_weight += sig.weight;
    }

    if total_weight <= 0.0 {
        return 0.0;
    }

    if !total_weight.is_finite() || !weighted_sum.is_finite() {
        let max_weight = signals
            .iter()
            .filter(|s| !s.score.is_nan() && s.weight.is_finite() && s.weight > 0.0)
            .map(|s| s.weight)
            .fold(0.0_f64, f64::max);

        if max_weight <= 0.0 || !max_weight.is_finite() {
            return 0.0;
        }

        let mut scaled_num = 0.0_f64;
        let mut scaled_den = 0.0_f64;
        for sig in signals {
            if sig.score.is_nan() || !sig.weight.is_finite() || sig.weight <= 0.0 {
                continue;
            }
            let w = sig.weight / max_weight;
            scaled_num += sig.score.clamp(0.0, 1.0) * w;
            scaled_den += w;
        }

        if scaled_den <= 0.0 || !scaled_den.is_finite() {
            return 0.0;
        }

        let res = scaled_num / scaled_den;
        return if res.is_nan() {
            0.0
        } else {
            res.clamp(0.0, 1.0)
        };
    }

    let result = weighted_sum / total_weight;
    if result.is_nan() {
        0.0
    } else {
        result.clamp(0.0, 1.0)
    }
}
