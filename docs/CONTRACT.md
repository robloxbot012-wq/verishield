# VeriShield Cross-Component Contract (Canonical Specification)

All Rust crates, the pure-Python educational mirror (`reference-python/`), the 125-language pipeline (`i18n/`), the native Android app (`apps/android/`), and the native iOS app (`apps/ios/`) adhere strictly to this contract.

## 1. Non-Negotiable Product & Architectural Invariants
1. **100% Offline-First Core**: ZERO external crates.io dependencies in `core-rust/` (`std` only) and ZERO third-party runtime dependencies in `reference-python/`. ZERO network sockets in any detection, call-screening, partner-QR verification, or impact-metrics path.
2. **Ad-Free & 100% Free for Consumers**: ZERO ad SDKs, ZERO billing/paywall screens. Funded solely via B2B2C Partner Passes (offline Ed25519 QR certificates), Ed25519-signed Enterprise Threat Feeds (`.vsfeed`), opt-in anonymized salted-hash telemetry, and HK Gerontech Grant impact metrics.
3. **Zero TTS**: NEVER use `TextToSpeech`, `AVSpeechSynthesizer`, or spoken TTS alerts anywhere in Android, iOS, Rust, or Python. Visual + haptic notifications & full-screen blocking modals only.
4. **Two-Stage Automatic Background Intervention**:
   - **Stage 1**: Whenever AI-generated content is detected on screen, emit a non-intrusive visual + haptic notification (`InterventionAction::NotifyAiDetected`).
   - **Stage 2**: Whenever the user taps a flagged AI ad or suspicious link, physically block navigation with a full-screen high-contrast Apple HIG modal (`InterventionAction::BlockLinkWithModal`):
     - Title: `"AI-Generated Content Warning"` (`modal_ai_warning_title`)
     - Body: `"This is AI-generated. This might be a scam."` (`modal_ai_warning_body`)
     - Primary Safe Action (oversized, default): `"Take Me Back"` (`modal_take_me_back`)
     - Secondary Explicit Action: `"Acknowledge & Continue"` (`modal_acknowledge_continue`)
5. **Global 125 Languages (≥120)**: Bundled 100% offline across Rust (`verishield-i18n`), Android (`values-*/strings.xml`), and iOS (`Localizable.xcstrings`), with full RTL metadata (`ar`, `he`, `ur`, `fa`, `ps`, `sd`, `ug`, `ku`, `yi`, `dv`, etc.).
6. **Authentication**: Native **Google Account Sign-In** implemented now on Android (Credential Manager + Keystore encrypted offline session cache) and iOS (OAuth 2.0 PKCE / `ASWebAuthenticationSession` + Keychain offline session cache), behind a modular `SocialAuthProvider` interface pre-wired for Phase-2 **Apple ID**, **Facebook**, and **X** (feature-flagged off in UI right now). Protection works 100% offline whether signed in or in guest mode.
7. **Rigorous Verification Gate**: Every AI detection system (`media`, `ad_link`, `voice_tier1`, `semantic_tier2`) must independently pass **Accuracy ≥ 99.0%**, **Precision ≥ 99.0%**, **Recall ≥ 99.0%**, and **worst-case `max` latency < 5,000 ms** on a **1,200+ adversarial hard-positive & hard-negative corpus** (300+ per detector), plus fuzz crash-safety and Rust↔Python parity (`abs(rust - py) <= 1e-3`).

---

## 2. Canonical `verishield-core` Types & Public API

Crate: `verishield_core` (zero external dependencies — `std` only).

### Enums
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Safe,          // "safe"
    Caution,       // "caution"
    LikelyAi,      // "likely_ai"
    VerifiedAi,    // "verified_ai"
    HighRiskScam,  // "high_risk_scam"
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str;
    pub fn is_flagged(&self) -> bool; // true for LikelyAi | VerifiedAi | HighRiskScam
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterventionAction {
    None,               // "none"
    NotifyAiDetected,   // "notify_ai_detected"
    BlockLinkWithModal, // "block_link_with_modal"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTier {
    Standard, // "standard"  (<6 GB RAM or no NPU/FP16 or low power or not opted-in)
    Enhanced, // "enhanced"  (>=6144 MB RAM && has_npu_or_fp16 && battery>=15 && !low_power_mode && user_opted_in_tier2)
}
```

### Structs
```rust
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceCapabilities {
    pub ram_mb: u32,
    pub cpu_cores: u8,
    pub has_npu_or_fp16: bool,
    pub battery_percent: u8,
    pub low_power_mode: bool,
    pub user_opted_in_tier2: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DetectionSignal {
    pub name: String,
    pub category: String,
    pub score: f64,   // clamped [0.0, 1.0]
    pub weight: f64,  // >= 0.0
    pub detail: String,
}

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

#[derive(Debug, Clone, PartialEq)]
pub struct CallScreenVerdict {
    pub should_block_or_warn: bool,
    pub risk_level: RiskLevel,
    pub action: InterventionAction,
    pub confidence: f64,
    pub reasons: Vec<String>,
    pub elapsed_ms: f64,
}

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
```

### Shared Helper Utilities in `verishield_core`
- `pub fn classify_device_tier(caps: &DeviceCapabilities) -> DeviceTier`
- `pub fn fuse_signals(signals: &[DetectionSignal]) -> f64` (weighted mean clamped to `[0.0, 1.0]`)
- `pub mod json` — lightweight pure-Rust JSON escaping & serialization helpers (`json_escape`, `MediaVerdict::to_json`, etc.)
- `pub mod sha256` — pure-Rust FIPS 180-4 SHA-256 & HMAC-SHA256 (`sha256(data: &[u8]) -> [u8; 32]`, `sha256_hex(data: &[u8]) -> String`, `hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32]`).

---

## 3. Canonical `i18n` Key Set (125 Global Languages)

Every single one of the 125 languages in `i18n/catalog.json` MUST define ALL 24 keys below (non-empty strings, valid XML/JSON, accurate native translations — zero TTS strings):

| Key | English (`en`) Reference |
|---|---|
| `app_name` | `VeriShield` |
| `shield_active_title` | `Automatic Protection Active` |
| `shield_offline_badge` | `Works 100% Offline` |
| `guard_screen_shield` | `Screen Shield` |
| `guard_link_guard` | `Link Guard` |
| `guard_call_shield` | `Call Shield` |
| `guard_voice_guard` | `Voice Guard` |
| `summary_today_title` | `Today's Protection` |
| `summary_ai_flagged` | `AI Flagged` |
| `summary_links_blocked` | `Links Blocked` |
| `summary_calls_screened` | `Calls Screened` |
| `recent_activity_title` | `Recent Activity` |
| `action_call_family` | `Call Trusted Family` |
| `action_quick_check` | `Quick Offline Check` |
| `partner_badge_prefix` | `Protected with Partner` |
| `notif_ai_detected_title` | `AI-Generated Content Detected` |
| `notif_ai_detected_body` | `Be careful — content on your screen appears to be AI-generated.` |
| `notif_voice_scam_title` | `Suspicious AI Voice Alert` |
| `notif_voice_scam_body` | `This call shows signs of an AI-generated voice or scam pattern.` |
| `modal_ai_warning_title` | `AI-Generated Content Warning` |
| `modal_ai_warning_body` | `This is AI-generated. This might be a scam.` |
| `modal_take_me_back` | `Take Me Back` |
| `modal_acknowledge_continue` | `Acknowledge & Continue` |
| `settings_title` | `Settings` |
| `settings_google_signin` | `Continue with Google` |
| `settings_language` | `Language` |
| `settings_partner_code` | `Partner Protection Code` |
| `settings_device_tier` | `AI Protection Engine` |
| `settings_telemetry` | `Anonymous Scam Protection Sharing` |
| `settings_impact` | `Protection Impact Summary` |

---

## 4. Native FFI Contract (`verishield-ffi`)
- **C-ABI exports** (consumed directly by Swift via modulemap / bridging header + `VeriShieldCore.xcframework`):
  - `verishield_analyze_image_bytes(ptr, len) -> *mut c_char` (JSON `MediaVerdict`)
  - `verishield_analyze_rgba_frame(ptr, len, width, height) -> *mut c_char` (JSON `MediaVerdict`)
  - `verishield_evaluate_ad_link(url_ptr, text_ptr, is_ad_container, image_flagged) -> *mut c_char` (JSON `LinkInterceptDecision`)
  - `verishield_screen_call(caller_ptr, user_number_ptr, recent_burst_count, is_in_contacts) -> *mut c_char` (JSON `CallScreenVerdict`)
  - `verishield_analyze_voice_pcm(samples_ptr, len, sample_rate) -> *mut c_char` (JSON `VoiceVerdict`)
  - `verishield_analyze_semantic_text(text_ptr, ram_mb, has_npu) -> *mut c_char` (JSON `SemanticVerdict`)
  - `verishield_verify_partner_qr(qr_ptr) -> *mut c_char` (JSON Partner verification result)
  - `verishield_get_localized_modal(lang_ptr) -> *mut c_char` (JSON localized Stage-1 & Stage-2 alert strings)
  - `verishield_string_free(ptr: *mut c_char)`
- **JNI exports** (`Java_com_verishield_app_bridge_VeriShieldNativeBridge_*`) exposing the same JSON-returning entry points cleanly to Kotlin!
