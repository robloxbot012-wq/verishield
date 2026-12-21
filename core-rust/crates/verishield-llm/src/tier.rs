//! Tier-1 vs Tier-2 adaptive hardware evaluator, thermal/battery throttling guard,
//! and [`TierOrchestrator`] for `verishield-llm`.
//!
//! Enforces strict offline device-capability gating around
//! [`verishield_core::classify_device_tier`]: Tier 2 (`DeviceTier::Enhanced`) activates
//! ONLY on eligible flagship devices (`>= 6144 MB` RAM + NPU/FP16 + battery `>= 15%` +
//! `!low_power_mode` + `user_opted_in_tier2`) with healthy thermal/memory headroom AND a
//! verified local model ready on disk, and falls back instantaneously to Tier 1 otherwise.

use verishield_core::{
    classify_device_tier, DeviceCapabilities, DeviceTier, MIN_ENHANCED_BATTERY_PERCENT,
};

/// Minimum free RAM headroom (MiB) required before invoking local Tier-2 GGUF inference.
pub const DEFAULT_MIN_FREE_RAM_MB: u32 = 1536;

/// Device thermal pressure level reported by Android `PowerManager` / iOS `ProcessInfo.ThermalState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThermalState {
    /// Normal operating temperature.
    Nominal,
    /// Slightly elevated temperature; local NPU inference still safe.
    Fair,
    /// High thermal pressure; throttle Tier-2 local LLM and fall back to Tier 1.
    Serious,
    /// Critical thermal state; strictly restrict to lightweight Tier 1.
    Critical,
}

impl ThermalState {
    /// Canonical lowercase wire representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ThermalState::Nominal => "nominal",
            ThermalState::Fair => "fair",
            ThermalState::Serious => "serious",
            ThermalState::Critical => "critical",
        }
    }

    /// Returns `true` when thermal pressure requires throttling Tier-2 LLM inference.
    pub const fn should_throttle_tier2(&self) -> bool {
        matches!(self, ThermalState::Serious | ThermalState::Critical)
    }
}

/// Real-time runtime health snapshot sampled before scheduling local LLM inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeHealth {
    /// Current thermal state of the handset.
    pub thermal_state: ThermalState,
    /// Currently available free RAM (MiB) reported by the OS.
    pub available_ram_mb: u32,
    /// Current battery charge percentage (`0..=100`).
    pub battery_percent: u8,
    /// Whether OS Low Power / Battery Saver mode is currently active.
    pub low_power_mode: bool,
}

impl RuntimeHealth {
    /// Constructs a healthy default snapshot derived from [`DeviceCapabilities`].
    pub const fn from_capabilities(caps: &DeviceCapabilities) -> Self {
        let est_free = caps.ram_mb / 3;
        Self {
            thermal_state: ThermalState::Nominal,
            available_ram_mb: est_free,
            battery_percent: caps.battery_percent,
            low_power_mode: caps.low_power_mode,
        }
    }
}

/// Decision emitted by [`TierOrchestrator`] detailing selected tier and fallback reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierDecision {
    /// Effective inference tier that will execute.
    pub selected_tier: DeviceTier,
    /// Static hardware classification returned by `verishield_core::classify_device_tier`.
    pub hardware_tier: DeviceTier,
    /// `true` whenever Tier-2 local LLM did not activate and execution runs on Tier 1.
    pub fell_back_to_tier1: bool,
    /// Human-readable audit reason for tier selection or fallback.
    pub reason: String,
}

/// Deterministic adaptive orchestrator choosing between Tier-2 flagship local LLM
/// and zero-latency Tier-1 universal fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierOrchestrator {
    /// Minimum available RAM (MiB) required to safely run local GGUF inference.
    pub min_free_ram_mb: u32,
    /// Minimum battery percentage required before throttling back to Tier 1.
    pub min_battery_percent: u8,
}

impl Default for TierOrchestrator {
    fn default() -> Self {
        Self::new()
    }
}

impl TierOrchestrator {
    /// Creates an orchestrator with canonical VeriShield flagship thresholds.
    pub const fn new() -> Self {
        Self {
            min_free_ram_mb: DEFAULT_MIN_FREE_RAM_MB,
            min_battery_percent: MIN_ENHANCED_BATTERY_PERCENT,
        }
    }

    /// Evaluates static hardware capabilities and local model readiness.
    pub fn evaluate(&self, caps: &DeviceCapabilities, model_ready: bool) -> TierDecision {
        let health = RuntimeHealth::from_capabilities(caps);
        self.evaluate_with_health(caps, &health, model_ready)
    }

    /// Evaluates static capabilities, live thermal/battery/memory health, and model readiness.
    pub fn evaluate_with_health(
        &self,
        caps: &DeviceCapabilities,
        health: &RuntimeHealth,
        model_ready: bool,
    ) -> TierDecision {
        let hardware_tier = classify_device_tier(caps);

        if hardware_tier != DeviceTier::Enhanced {
            let reason = if caps.ram_mb < verishield_core::MIN_ENHANCED_RAM_MB {
                format!(
                    "RAM {} MB < {} MB required for Tier 2; running Tier 1",
                    caps.ram_mb,
                    verishield_core::MIN_ENHANCED_RAM_MB
                )
            } else if !caps.has_npu_or_fp16 {
                String::from("No NPU/FP16 acceleration available; running Tier 1")
            } else if caps.battery_percent < MIN_ENHANCED_BATTERY_PERCENT {
                format!(
                    "Battery {}% < {}% threshold; running Tier 1",
                    caps.battery_percent, MIN_ENHANCED_BATTERY_PERCENT
                )
            } else if caps.low_power_mode {
                String::from("Low Power Mode enabled; running Tier 1")
            } else {
                String::from("User has not opted in to Tier 2; running Tier 1")
            };
            return TierDecision {
                selected_tier: DeviceTier::Standard,
                hardware_tier,
                fell_back_to_tier1: true,
                reason,
            };
        }

        if health.thermal_state.should_throttle_tier2() {
            return TierDecision {
                selected_tier: DeviceTier::Standard,
                hardware_tier,
                fell_back_to_tier1: true,
                reason: format!(
                    "Thermal throttling active ({}); fell back to Tier 1",
                    health.thermal_state.as_str()
                ),
            };
        }

        if health.low_power_mode || health.battery_percent < self.min_battery_percent {
            return TierDecision {
                selected_tier: DeviceTier::Standard,
                hardware_tier,
                fell_back_to_tier1: true,
                reason: format!(
                    "Battery guard active ({}%, low_power={}); fell back to Tier 1",
                    health.battery_percent, health.low_power_mode
                ),
            };
        }

        if health.available_ram_mb < self.min_free_ram_mb {
            return TierDecision {
                selected_tier: DeviceTier::Standard,
                hardware_tier,
                fell_back_to_tier1: true,
                reason: format!(
                    "Available RAM {} MB < {} MB headroom; fell back to Tier 1",
                    health.available_ram_mb, self.min_free_ram_mb
                ),
            };
        }

        if !model_ready {
            return TierDecision {
                selected_tier: DeviceTier::Standard,
                hardware_tier,
                fell_back_to_tier1: true,
                reason: String::from("Local Tier-2 GGUF model not ready; fell back to Tier 1"),
            };
        }

        TierDecision {
            selected_tier: DeviceTier::Enhanced,
            hardware_tier,
            fell_back_to_tier1: false,
            reason: String::from(
                "Flagship hardware, thermal/battery headroom, and local model verified; Tier 2 active",
            ),
        }
    }
}
