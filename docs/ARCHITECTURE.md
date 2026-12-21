# VeriShield System Architecture

This document describes the end-to-end engineering architecture of **VeriShield**, a 100% offline-first, ad-free AI scam shield designed for older adults (50+) and families—launching first in Hong Kong (`zh-HK`, Cantonese & HK `+852` threat defenses) and shipping globally across **125 offline languages**.

For canonical enum definitions, struct fields, 30 i18n keys, and C-ABI/JNI signatures, see [`docs/CONTRACT.md`](CONTRACT.md).

---

## 1. Architectural Invariants

Every layer of VeriShield enforces seven non-negotiable invariants:

1. **Zero-Dependency, Zero-Network Core**: `core-rust/` depends strictly on the Rust standard library (`std` only, zero `crates.io` packages). `reference-python/` uses only the Python 3 standard library. Detection, call screening, partner-QR verification, and impact aggregation open **zero network sockets**.
2. **Ad-Free & Consumer-Free**: Zero ad SDKs, zero billing libraries, zero paywalls. Monetization happens purely out-of-band via B2B2C Partner Passes, Ed25519-signed Enterprise Threat Feeds (`.vsfeed`), and HK Gerontech Grants ([`docs/B2B2C_REVENUE.md`](B2B2C_REVENUE.md)).
3. **Zero Text-to-Speech (TTS)**: No `TextToSpeech` (Android), no `AVSpeechSynthesizer` (iOS), and no spoken alert strings anywhere. All interventions are calm, high-contrast visual + haptic cues.
4. **Two-Stage Automatic Background Intervention**:
   - **Stage 1 (`NotifyAiDetected`)**: Non-intrusive visual banner + gentle haptic pulse when AI-generated content is detected on screen or in voice audio.
   - **Stage 2 (`BlockLinkWithModal`)**: Full-screen high-contrast Apple HIG blocking modal when tapping a flagged AI ad or scam link (`"Take Me Back"` default safe button vs explicit `"Acknowledge & Continue"`).
5. **125 Global Offline Languages + RTL**: Single-source `i18n/catalog.json` compiled into Rust static tables, Android `values-*/strings.xml`, and Apple `Localizable.xcstrings`.
6. **Guest-First Auth with Modular Providers**: Protection works 100% offline with no login. Native **Google Account Sign-In** (Android Credential Manager + Keystore; iOS OAuth 2.0 PKCE + Keychain) is available behind a modular `SocialAuthProvider` interface pre-wired for Phase-2 **Apple ID**, **Facebook**, and **X**.
7. **Deterministic Quality & Parity Gate**: Every detector (`media`, `ad_link`, `voice_tier1`, `semantic_tier2`) independently passes **≥99.0% Accuracy, Precision, and Recall**, **<5,000 ms worst-case latency** on a **1,200+ adversarial corpus**, fuzz crash-safety, and Rust↔Python numerical parity (`|rust - py| ≤ 1e-3`).

---

## 2. High-Level System Topology

```mermaid
flowchart TD
    subgraph Mobile["Native Mobile Shells (100% Offline Protection)"]
        AND["Android App (Kotlin / Jetpack Compose)"]
        IOS["iOS App (SwiftUI / App Extensions)"]
    end

    subgraph FFI["Native FFI Boundary (verishield-ffi)"]
        JNI["JNI Bridge (VeriShieldNativeBridge)"]
        CABI["C-ABI / XCFramework (verishield_*)"]
    end

    subgraph RustCore["Zero-Dependency Rust Core (core-rust, std-only)"]
        CORE["verishield-core (Types, Tier Gate, Fusion, SHA-256/512, JSON)"]
        MEDIA["verishield-media (C2PA, Haar DWT, DCT, 2D-FFT, SRM, Ad-Link)"]
        VOICE["verishield-voice (Call Shield, LFCC, F0 Jitter/Shimmer, HNR, Splice)"]
        LLM["verishield-llm (Tier-1 Rules + Opt-in Tier-2 Light LLM)"]
        ENT["verishield-enterprise (Ed25519 QR Pass, .vsfeed, Impact Metrics)"]
        I18N_RS["verishield-i18n (125 Languages Static Catalog)"]
        CLI["verishield-cli (Inspection CLI & 1,200+ Rigorous Benchmark)"]
    end

    subgraph Audit["Educational Mirror & Build-Time i18n"]
        PY["reference-python (Pure Python stdlib Mirror + Socket-Blocked Tests)"]
        I18N_SRC["i18n/catalog.json (125 Languages x 30 Keys)"]
    end

    AND --> JNI
    IOS --> CABI
    JNI --> MEDIA
    JNI --> VOICE
    JNI --> LLM
    JNI --> ENT
    JNI --> I18N_RS
    CABI --> MEDIA
    CABI --> VOICE
    CABI --> LLM
    CABI --> ENT
    CABI --> I18N_RS

    MEDIA --> CORE
    VOICE --> CORE
    LLM --> CORE
    ENT --> CORE
    CLI --> MEDIA
    CLI --> VOICE
    CLI --> LLM
    CLI --> ENT
    CLI --> I18N_RS

    I18N_SRC -->|"generate_i18n.py"| I18N_RS
    I18N_SRC -->|"values-*/strings.xml"| AND
    I18N_SRC -->|"Localizable.xcstrings"| IOS
    CLI <-->|"Parity <= 1e-3"| PY
```

---

## 3. Zero-Dependency Rust Workspace (`core-rust/`)

`core-rust/` is structured as an 8-crate Cargo workspace (`resolver = "2"`, Rust edition 2021) with **zero external `crates.io` dependencies**. Every cryptographic hash (SHA-256, SHA-512, HMAC-SHA256), curve operation (Ed25519), signal-processing transform (2D Haar DWT, 8×8 DCT, radix-2 Cooley-Tukey 1D/2D FFT, LFCC), JSON serializer, and Base64 codec is implemented cleanly in pure Rust `std`.

### Workspace Dependency Graph

```mermaid
flowchart LR
    core["verishield-core"]
    media["verishield-media"]
    voice["verishield-voice"]
    llm["verishield-llm"]
    ent["verishield-enterprise"]
    i18n["verishield-i18n"]
    ffi["verishield-ffi"]
    cli["verishield-cli"]

    media --> core
    voice --> core
    llm --> core
    ent --> core
    ffi --> core
    ffi --> media
    ffi --> voice
    ffi --> llm
    ffi --> ent
    ffi --> i18n
    cli --> core
    cli --> media
    cli --> voice
    cli --> llm
    cli --> ent
    cli --> i18n
```

### Crate Responsibilities

| Crate | Primary Types / Exports | Architectural Role |
|---|---|---|
| `verishield-core` | `RiskLevel`, `InterventionAction`, `DeviceTier`, `DeviceCapabilities`, `DetectionSignal`, `*Verdict`, `classify_device_tier`, `fuse_signals`, `json`, `sha256`, `base64` | Canonical contract types, deterministic signal fusion, FIPS 180-4 SHA-256/SHA-512/HMAC-SHA256, Base64, and panic-safe JSON encoding. |
| `verishield-media` | Image byte / RGBA analyzers, C2PA/JUMBF parser, 2D Haar DWT, 8×8 DCT, 2D-FFT PSD, SRM 3×3 residual analyzer, Ad-Link Guard | Produces `MediaVerdict` (Stage 1) and `LinkInterceptDecision` (Stage 2) for images, video frames, social feeds, and ad links. |
| `verishield-voice` | Call screening rules, LFCC, YIN/autocorrelation F0 Jitter/Shimmer, HNR, Splice detector | Produces `CallScreenVerdict` for caller metadata and `VoiceVerdict` for 16 kHz PCM audio segments. |
| `verishield-llm` | Tier-1 deterministic semantic scam taxonomy + Tier-2 quantized local Light LLM evaluator | Produces `SemanticVerdict` across multilingual scam narratives with hard `<5,000 ms` latency budget and automatic fallback to Tier-1. |
| `verishield-enterprise` | RFC 8032 Ed25519 verifier, Partner Pass QR parser, `.vsfeed` bundle validator, salted-hash telemetry builder, local grant impact counters | Enables 100% offline institutional trust (banks, telcos, senior centers) and privacy-preserving grant reporting. |
| `verishield-i18n` | `LANGUAGES: &[LanguageEntry]`, BCP-47 fallback lookup, localized modal JSON helper | Bundles all 125 global languages × 30 canonical strings directly in static `.rodata` memory. |
| `verishield-ffi` | `#[no_mangle] pub extern "C" fn verishield_*`, `Java_com_verishield_app_bridge_VeriShieldNativeBridge_*` | Thin, panic-caught (`catch_unwind`) native bridge compiled to `staticlib` (iOS) and `cdylib` (Android `.so`). |
| `verishield-cli` | `benchmark --rigorous`, inspection subcommands | Drives CI verification gates (1,200+ adversarial corpus) and acts as the ground-truth oracle for Python parity tests. |

### Why Zero External Dependencies?

- **Supply-Chain Proof**: Eliminates transitive network/telemetry crates and makes independent security audits by banks, telcos, and Hong Kong public-sector Gerontech bodies straightforward.
- **Deterministic Cross-Compilation**: Compiles cleanly offline to `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`, and `aarch64-apple-darwin` without OpenSSL/C-toolchain friction.
- **Compact Mobile Footprint**: Release builds (`opt-level = 3`, `lto = "thin"`, `strip = "symbols"`) stay lightweight so older budget Android handsets install and run VeriShield instantaneously.

---

## 4. Two-Stage Automatic Background Intervention Flow

```mermaid
sequenceDiagram
    participant User as Older Adult (50+)
    participant Shell as Native Shell (Android / iOS)
    participant Media as verishield-media (Rust Core)
    participant I18n as verishield-i18n (125 Languages)

    Note over Shell,Media: Stage 1 — Background AI Detection
    Shell->>Media: Ephemeral RAM RGBA frame / image bytes
    Media->>Media: C2PA/JUMBF + Haar DWT + 8x8 DCT + 2D-FFT + SRM 3x3
    Media-->>Shell: MediaVerdict (risk=LikelyAi/VerifiedAi, action=NotifyAiDetected)
    Shell->>I18n: Lookup notif_ai_detected_title/body (user locale)
    Shell->>User: Visual banner + gentle haptic pulse (ZERO TTS)

    Note over Shell,Media: Stage 2 — Flagged Ad / Link Tap Interception
    User->>Shell: Taps flagged AI ad or suspicious link
    Shell->>Media: evaluate_ad_link(url, anchor_text, is_ad_container, image_flagged)
    Media-->>Shell: LinkInterceptDecision (should_block=true, action=BlockLinkWithModal)
    Shell->>I18n: Lookup modal_ai_warning_title/body + buttons
    Shell->>User: Full-Screen High-Contrast Blocking Modal
    alt Default Safe Action (Primary Oversized Button)
        User->>Shell: Taps "Take Me Back"
        Shell->>Shell: Abort navigation & increment links_blocked counter
    else Explicit Override (Secondary Button)
        User->>Shell: Taps "Acknowledge & Continue"
        Shell->>Shell: Allow single navigation with audit event
    end
```

---

## 5. Adaptive Two-Tier Compute Architecture

Older adults use a wide spectrum of devices—from 2–4 GB RAM entry-level Android phones to flagship iPhones and Android devices with dedicated NPUs. VeriShield adapts automatically using `classify_device_tier(&DeviceCapabilities)` in `verishield-core`:

```rust
// Enhanced tier requires ALL five conditions simultaneously:
caps.ram_mb >= 6144
    && caps.has_npu_or_fp16
    && caps.battery_percent >= 15
    && !caps.low_power_mode
    && caps.user_opted_in_tier2
```

| Tier | Enum Variant | Hardware / State Criteria | Active Engines | Typical Latency |
|---|---|---|---|---|
| **Tier 1 (Default)** | `DeviceTier::Standard` | Runs on **100% of devices** (including `<6 GB` RAM, no NPU, low battery `<15%`, Low Power Mode, or Tier-2 not opted in) | Full deterministic forensics: C2PA/JUMBF, 2D Haar DWT, 8×8 DCT, 2D-FFT PSD, SRM 3×3, Ad-Link Guard, Call Shield, Voice Guard (LFCC/F0/HNR/Splice), and fast multilingual Tier-1 semantic scam engine | `1–40 ms` |
| **Tier 2 (Opt-In)** | `DeviceTier::Enhanced` | `ram_mb >= 6144`, `has_npu_or_fp16 == true`, `battery_percent >= 15`, `!low_power_mode`, `user_opted_in_tier2 == true` | All Tier-1 engines **plus** on-device quantized Light LLM (`verishield-llm`) for deeper multi-turn social-engineering & Cantonese/multilingual semantic intent scoring | `50–400 ms` (hard timeout fallback `<5,000 ms`) |

### Guaranteed Fallback Safety

Whenever Tier-2 is active, `verishield-llm` monitors execution time, memory headroom, and battery state. If inference cannot finish well within the strict `<5,000 ms` worst-case latency gate, the engine immediately emits the Tier-1 verdict with `SemanticVerdict.fell_back_to_tier1 = true`. Protection never stalls or degrades below the ≥99.0% Tier-1 baseline.

---

## 6. Native FFI Boundary (`verishield-ffi`)

All cross-language calls pass simple primitive types or UTF-8 pointers into Rust and receive a deterministic UTF-8 JSON string payload back. This keeps the ABI minimal, version-resilient, and trivial to audit.

### C-ABI Exports (Consumed by iOS Swift via Modulemap / Bridging Header)

| Symbol | Inputs | Return JSON Schema |
|---|---|---|
| `verishield_analyze_image_bytes` | `(ptr: *const u8, len: usize)` | `MediaVerdict` |
| `verishield_analyze_rgba_frame` | `(ptr: *const u8, len: usize, width: u32, height: u32)` | `MediaVerdict` |
| `verishield_evaluate_ad_link` | `(url_ptr, text_ptr, is_ad_container: bool, image_flagged: bool)` | `LinkInterceptDecision` |
| `verishield_screen_call` | `(caller_ptr, user_number_ptr, recent_burst_count: u32, is_in_contacts: bool)` | `CallScreenVerdict` |
| `verishield_analyze_voice_pcm` | `(samples_ptr: *const f32, len: usize, sample_rate: u32)` | `VoiceVerdict` |
| `verishield_analyze_semantic_text` | `(text_ptr, ram_mb: u32, has_npu: bool)` | `SemanticVerdict` |
| `verishield_verify_partner_qr` | `(qr_ptr: *const c_char)` | Partner verification JSON |
| `verishield_get_localized_modal` | `(lang_ptr: *const c_char)` | Localized Stage-1 & Stage-2 strings JSON |
| `verishield_string_free` | `(ptr: *mut c_char)` | Frees a Rust-allocated `CString` safely |

### Memory Safety & Panic Isolation Rules

1. **Zero Unwinding Across FFI**: Every `extern "C"` and JNI entry point wraps execution in `std::panic::catch_unwind`. Null pointers, invalid UTF-8, or zero-length slices return a safe, structured JSON fallback verdict rather than crashing the host app.
2. **Symmetric Ownership**: Swift copies the returned `*mut c_char` into a Swift `String` and immediately calls `verishield_string_free(ptr)` inside a `defer` block.
3. **Android JNI Mirror**: `Java_com_verishield_app_bridge_VeriShieldNativeBridge_*` exposes the exact same 8 analysis/lookup entry points directly as `jstring` values, invoked from Kotlin coroutines on `Dispatchers.Default` so the Compose UI thread stays at 60/120 fps.

---

## 7. Native Mobile Platform Shells

### Android (`apps/android/`)

- **UI Stack**: Kotlin + Jetpack Compose Material 3 with senior-first accessibility defaults—high contrast (WCAG AAA targets), large scalable typography, oversized ≥56 dp primary action buttons, full RTL mirroring, and zero TTS.
- **Protection Modules**:
  - **Screen Shield**: Opt-in `AccessibilityService` / `MediaProjection` ephemeral frame sampler feeding `verishield_analyze_rgba_frame` in volatile memory.
  - **Link Guard**: Intercepts taps on flagged ad containers and suspicious intents, launching a full-screen high-contrast Compose blocking modal (`BlockLinkWithModal`).
  - **Call Shield**: Native Android `CallScreeningService` (API 29+) passing caller metadata to `verishield_screen_call` completely offline.
  - **Voice Guard**: Explicit opt-in 16 kHz PCM ring-buffer monitor (`AudioRecord`) feeding `verishield_analyze_voice_pcm` in RAM only (zero disk writes).
- **Auth & Local Storage**: Native AndroidX Credential Manager (`GoogleAuthProvider`) backed by Android Keystore encrypted offline session cache, plus `SocialAuthProvider` stubs for Phase-2 Apple ID, Facebook, and X.
- **Build**: JDK 21 + Gradle (`testDebugUnitTest assembleDebug`), consuming all 125 generated `res/values*/strings.xml` folders cleanly under AAPT2.

### iOS (`apps/ios/`)

- **UI Stack**: SwiftUI adhering strictly to Apple Human Interface Guidelines (Dynamic Type, high-contrast surfaces, generous hit targets, RTL layout support, haptic `UINotificationFeedbackGenerator`, zero `AVSpeechSynthesizer`).
- **Protection Modules**:
  - **Screen Shield & Quick Offline Check**: User-invoked Share Extension, Photo Picker, and optional ReplayKit Broadcast Extension calling `verishield_analyze_image_bytes` / `verishield_analyze_rgba_frame`.
  - **Link Guard**: Safari Web Extension / in-app link interceptor presenting a full-screen `.fullScreenCover` SwiftUI blocking modal (`"Take Me Back"` prominent default vs `"Acknowledge & Continue"`).
  - **Call Shield**: Sandboxed `CXCallDirectoryProvider` (`CallDirectoryExtension`) operating 100% offline with signed `.vsfeed` caller lists.
  - **Voice Guard**: Respects Apple's strict cellular audio sandbox—analyzes user-initiated speakerphone, voicemail, or shared voice-note audio via `AVAudioEngine` in volatile memory only (`verishield_analyze_voice_pcm`).
- **Auth & Local Storage**: Native zero-SDK OAuth 2.0 PKCE via `ASWebAuthenticationSession` cached offline in iOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), behind the modular `SocialAuthProvider` protocol.
- **Build**: `XcodeGen` (`apps/ios/project.yml` → `VeriShield.xcodeproj`), linking `libverishield_ffi.a` (`aarch64-apple-ios-sim` / `aarch64-apple-ios`) plus SwiftPM unit tests (`swift test`).

---

## 8. 125-Language Build-Time i18n Pipeline (`i18n/`)

VeriShield avoids runtime translation APIs completely by compiling all **125 BCP-47 languages** (starting with `en`, `zh-HK`, `zh-TW`, `zh-CN` and including full RTL scripts such as `ar`, `he`, `ur`, `fa`, `ps`, `sd`, `ug`, `ku`, `yi`, `dv`) from a single deterministic source:

1. **Canonical Source**: `i18n/catalog.json` defines every language's BCP-47 code, AAPT2-valid `android_qualifier` (`values`, `values-zh-rHK`, `values-b+fil`, `values-b+zh+Hant`, etc.), native & English display names, `rtl` boolean, and all **30 canonical keys** from `docs/CONTRACT.md`.
2. **Deterministic Codegen (`i18n/generate_i18n.py`)**: Pure Python 3 stdlib script generating:
   - `apps/android/app/src/main/res/values*/strings.xml` (125 XML files with strict AAPT2 escaping for `&amp;`, `&lt;`, `\'`, `\"`)
   - `apps/ios/VeriShield/Resources/Localizable.xcstrings` (Apple Xcode 15/16 String Catalog v1.0 JSON)
   - `core-rust/crates/verishield-i18n/src/generated_catalog.rs` (zero-dependency static Rust lookup table)
3. **Automated Validator (`i18n/validate_i18n.py`)**: Enforces `≥120` distinct languages (target `125`), non-empty strings across all 30 keys, accurate RTL metadata, valid XML/JSON/Rust syntax, unique AAPT2 qualifiers, and **zero TTS references**.

---

## 9. Continuous Verification & CI Architecture

Every push and pull request to `main` triggers four parallel GitHub Actions jobs (`.github/workflows/ci.yml`):

1. **`rust-core` (`ubuntu-latest`)**: Verifies zero external `crates.io` dependencies via `cargo metadata`, executes `cargo test --workspace --all-targets`, enforces `cargo clippy --workspace --all-targets -- -D warnings`, and gates merges on `verishield-cli benchmark --rigorous --min-accuracy 0.99 --min-precision 0.99 --min-recall 0.99 --max-latency-ms 5000`.
2. **`python-and-i18n` (`ubuntu-latest`)**: Runs `python3 i18n/validate_i18n.py`, compiles `verishield-cli --release`, and runs `pytest -v reference-python/tests/`—verifying Rust↔Python parity (`≤1e-3`), socket-blocked 100% offline execution, and adversarial accuracy/latency.
3. **`android-build` (`ubuntu-latest`)**: JDK 21 + Android SDK + Gradle running `testDebugUnitTest assembleDebug` (including AAPT2 compilation of all 125 `strings.xml` locales).
4. **`ios-build` (`macos-15`)**: Cross-compiles `verishield-ffi` for `aarch64-apple-ios-sim`, validates `apps/ios/project.yml`, generates `VeriShield.xcodeproj` via `xcodegen`, builds the unsigned iOS Simulator target via `xcodebuild`, and runs SwiftPM unit tests.
