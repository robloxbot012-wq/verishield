# VeriShield

**100% Free, Ad-Free, Offline-First AI Scam Protection for Older Adults (50+) and Families.**

VeriShield protects older adults and their loved ones from synthetic media, AI-generated scam advertisements, spoofed phone calls, and cloned-voice scams—automatically in the background, without ever requiring a cloud connection, subscription, or technical setup. Built first for **Hong Kong** (Traditional Chinese `zh-HK`, Cantonese scam defense, HK `+852` spoofing protection, and HK Gerontech deployment) and shipping **globally in 125 offline languages** with full Right-to-Left (RTL) layout support.

---

## Core Guarantees

| Guarantee | What It Means in Practice |
|---|---|
| **100% Offline-First Core** | **Zero** external `crates.io` dependencies in `core-rust/` (`std` only) and **zero** third-party runtime packages in `reference-python/`. Zero network sockets in any detection, call-screening, partner-QR verification, or impact-metrics path. Works identically in **Airplane Mode**. |
| **100% Free & Ad-Free Forever** | Zero ad SDKs, zero paywalls, zero consumer subscriptions, zero dark-pattern upsells. Sustained exclusively via **B2B2C Partner Passes** (banks, telcos, insurers, senior centers), **Ed25519-signed Enterprise Threat Feeds (`.vsfeed`)**, and **HK Gerontech Grants**. See [`docs/B2B2C_REVENUE.md`](docs/B2B2C_REVENUE.md). |
| **Zero Text-to-Speech (TTS)** | VeriShield **never** uses `TextToSpeech`, `AVSpeechSynthesizer`, or spoken alerts anywhere. Alerts are calm, high-contrast visual + gentle haptic interventions only—protecting dignity and privacy in public spaces. |
| **Global 125 Languages (Offline)** | All **125 BCP-47 languages** (× 30 canonical keys, including RTL scripts such as `ar`, `he`, `ur`, `fa`, `ps`, `sd`, `ug`, `ku`, `yi`, `dv`) are compiled and bundled directly into Rust, Android (`values-*/strings.xml`), and iOS (`Localizable.xcstrings`). |
| **Rigorous Verification Gate** | Every AI detector (`media`, `ad_link`, `voice_tier1`, `semantic_tier2`) must independently pass **≥99.0% Accuracy**, **≥99.0% Precision**, **≥99.0% Recall**, and **<5,000 ms worst-case latency** across a **1,200+ adversarial corpus** (300+ per detector), plus fuzz crash-safety and Rust↔Python parity (`|rust - py| ≤ 1e-3`). |

---

## Two-Stage Automatic Background Intervention UX

VeriShield intervenes progressively so older adults stay informed without alert fatigue, while physically stopping high-risk scam taps:

1. **Stage 1 — Non-Intrusive AI Detection Notice (`InterventionAction::NotifyAiDetected`)**
   - Whenever Screen Shield detects AI-generated media on screen (via C2PA/JUMBF provenance, 2D Haar DWT, 8×8 DCT, 2D-FFT Radial PSD, or SRM 3×3 noise residuals) or Voice Guard detects synthetic voice characteristics (LFCC, F0 Jitter/Shimmer, HNR, Splice Detection), VeriShield displays a calm visual notification banner paired with subtle haptic feedback.
2. **Stage 2 — Full-Screen Active Link Block (`InterventionAction::BlockLinkWithModal`)**
   - If the user taps a flagged AI-generated ad or suspicious scam link, Link Guard physically intercepts navigation and presents a high-contrast, Apple HIG-compliant full-screen blocking modal:
     - **Title** (`modal_ai_warning_title`): *"AI-Generated Content Warning"*
     - **Body** (`modal_ai_warning_body`): *"This is AI-generated. This might be a scam."*
     - **Primary Safe Action (oversized, default)** (`modal_take_me_back`): **"Take Me Back"**
     - **Secondary Explicit Action** (`modal_acknowledge_continue`): *"Acknowledge & Continue"*

---

## Side-by-Side Architecture: Rust Production Core ↔ Python Educational Reference

VeriShield maintains a strict **dual-implementation mirror** verified on every commit (`|rust - py| ≤ 1e-3`):

- **`core-rust/`** is the zero-dependency (`std`-only) production engine compiled to Android JNI, iOS C-ABI (`libverishield_ffi.a` / `VeriShieldCore.xcframework`), and the benchmark CLI.
- **`reference-python/`** is the pure-Python (`stdlib`-only) educational and audit mirror so researchers, regulators, bank security teams, and Gerontech reviewers can inspect every mathematical formula line by line and verify behavioral parity under a strict socket-blocked sandbox.

| Domain | Rust Production Crate (`core-rust/crates/`) | Pure-Python Educational Mirror (`reference-python/`) | Responsibility |
|---|---|---|---|
| **Core & Crypto** | `verishield-core` | `verishield_py/core.py` | Canonical enums/verdicts (`RiskLevel`, `InterventionAction`, `DeviceTier`), `classify_device_tier`, NaN-safe `fuse_signals`, pure FIPS 180-4 SHA-256/SHA-512 & HMAC-SHA256, Base64, deterministic JSON |
| **Media & Ad-Link** | `verishield-media` | `verishield_py/media.py` | C2PA/JUMBF & EXIF provenance, 2D Haar DWT, 8×8 DCT-II, 2D-FFT Radial PSD, SRM 3×3 Patch Variance, Ad-Link Guard Stage-2 interception |
| **Call & Voice Guard** | `verishield-voice` | `verishield_py/voice.py` | Offline Call Shield (HK `+852` / neighbor-spoofing / burst detection) & Tier-1 Voice Guard (LFCC, F0 Jitter/Shimmer, HNR, Splice Detection) |
| **Adaptive Semantic LLM** | `verishield-llm` | `verishield_py/llm.py` | Tier-1 multilingual scam-tactic rules + opt-in Tier-2 Local Light LLM (`DeviceTier::Enhanced`) with guaranteed `<5,000 ms` deadline & deterministic Tier-1 fallback |
| **B2B2C & Integrity** | `verishield-enterprise` | `verishield_py/enterprise.py` | Pure RFC 8032 Ed25519 Partner Pass QR verification, signed `.vsfeed` Enterprise Threat-Feed verification, salted-hash opt-in telemetry & grant impact metrics |
| **125-Language i18n** | `verishield-i18n` | `i18n/` (`catalog.json`, `generate_i18n.py`, `validate_i18n.py`) | 125 BCP-47 languages × 30 canonical UI/alert keys with RTL metadata compiled across Rust, Android XML, and Apple `.xcstrings` |
| **Native Mobile FFI** | `verishield-ffi` | *(Native Rust C-ABI & JNI boundary)* | Panic-safe C-ABI (`verishield_*` + `verishield_string_free`) for iOS Swift and `Java_com_verishield_app_bridge_VeriShieldNativeBridge_*` for Android Kotlin |
| **CLI & Rigorous Suite** | `verishield-cli` | `reference-python/tests/` (`pytest`) | Single-sample inspection CLI, 1,200+ adversarial benchmark gate, fuzz crash-safety, offline socket-blocker, and Rust↔Python parity harness |

---

## Repository Layout

```text
verishield/
├── core-rust/                  # 8-crate zero-dependency (std-only) Rust workspace
│   ├── Cargo.toml
│   └── crates/
│       ├── verishield-core/        # Types, device-tier gating, signal fusion, SHA-256/512, JSON
│       ├── verishield-media/       # C2PA/JUMBF, Haar DWT, 8x8 DCT, 2D-FFT PSD, SRM, Ad-Link Guard
│       ├── verishield-voice/       # Call Shield & Voice Guard (LFCC, F0 Jitter/Shimmer, HNR, Splice)
│       ├── verishield-llm/         # Tier-1 semantic tactics + opt-in Tier-2 Local Light LLM
│       ├── verishield-enterprise/  # Ed25519 Partner QR passes, .vsfeed threat feeds, impact metrics
│       ├── verishield-i18n/        # Generated static 125-language Rust lookup catalog
│       ├── verishield-ffi/         # C-ABI (iOS Swift) + JNI (Android Kotlin) bridge
│       └── verishield-cli/         # Inspection CLI & rigorous 1,200+ adversarial benchmark suite
├── reference-python/           # Pure-Python (stdlib-only) educational mirror + parity/offline pytest suite
├── i18n/                       # 125-language single source of truth (catalog.json, generator, validator)
├── apps/
│   ├── android/                # Native Kotlin / Jetpack Compose app (JDK 21, Gradle, Credential Manager)
│   └── ios/                    # Native SwiftUI app + extensions (XcodeGen project.yml, SwiftPM, PKCE)
├── docs/                       # Canonical contract, architecture, math specs, revenue, auth & privacy
└── .github/workflows/ci.yml    # 4-job parallel CI (Rust, Python/i18n, Android, iOS)
```

---

## Quick Start

### 1. Rust Core: Tests, Clippy & Rigorous Adversarial Benchmark

```bash
cd core-rust

# Run all unit, integration, crypto vector, and FFI tests
cargo test --workspace --all-targets

# Enforce zero Clippy warnings across all 8 crates
cargo clippy --workspace --all-targets -- -D warnings

# Run the 1,200+ adversarial benchmark gate (Accuracy/Precision/Recall >= 99.0%, max latency < 5,000 ms)
cargo run --release -p verishield-cli -- benchmark \
  --rigorous \
  --min-accuracy 0.99 \
  --min-precision 0.99 \
  --min-recall 0.99 \
  --max-latency-ms 5000
```

### 2. 125-Language Offline i18n Pipeline

```bash
# Regenerate Rust, Android (125 values-*/strings.xml), and iOS (Localizable.xcstrings) catalogs
python3 i18n/generate_i18n.py

# Strictly validate language count (>=120, target 125), 30 keys, RTL flags, AAPT2 qualifiers & zero TTS
python3 i18n/validate_i18n.py
```

### 3. Pure-Python Educational Mirror, Parity & Socket-Blocked Offline Tests

```bash
# Ensure release CLI binary is built for Rust <-> Python parity cross-checks
cargo build --manifest-path core-rust/Cargo.toml --release -p verishield-cli

# Run pytest (Rust <-> Python parity <= 1e-3, network socket blocker, adversarial accuracy/latency)
pytest -v reference-python/tests/
```

### 4. Native Android Build & Unit Tests (JDK 21 + Android SDK)

```bash
cd apps/android

# Uses ./gradlew if present, or system Gradle 8.8+
./gradlew testDebugUnitTest assembleDebug   # or: gradle testDebugUnitTest assembleDebug
```

### 5. Native iOS Build, Rust FFI & SwiftPM Tests (macOS + Xcode + XcodeGen)

```bash
# Build Rust static library for Apple Silicon iOS Simulator + macOS host
rustup target add aarch64-apple-ios-sim
cargo build --manifest-path core-rust/Cargo.toml --release -p verishield-ffi --target aarch64-apple-ios-sim
cargo build --manifest-path core-rust/Cargo.toml --release -p verishield-ffi

# Generate VeriShield.xcodeproj from project.yml and build unsigned Simulator target
cd apps/ios
brew install xcodegen
xcodegen generate --spec project.yml
xcodebuild build \
  -project VeriShield.xcodeproj \
  -scheme VeriShield \
  -sdk iphonesimulator \
  -destination "generic/platform=iOS Simulator" \
  CODE_SIGNING_ALLOWED=NO

# Run SwiftPM unit tests
swift test
```

---

## Google Account Sign-In & Phase-2 Social Auth

VeriShield works **100% offline in Guest Mode with zero account required**. Optional **Google Account Sign-In** is built in today to support optional family-contact backup and cross-device preferences:

- **Android**: Native AndroidX **Credential Manager** (`google-services.json` kept untracked via `.gitignore`) with hardware-backed **Android Keystore** encrypted offline session caching.
- **iOS**: Native zero-SDK **OAuth 2.0 PKCE** via `ASWebAuthenticationSession` (`GoogleService-Info.plist` kept untracked via `.gitignore`) with **iOS Keychain** (`ThisDeviceOnly`) offline session caching.
- **Phase-2 Providers (Pre-Wired, Feature-Flagged Off)**: A shared modular `SocialAuthProvider` abstraction is already wired for **Apple ID**, **Facebook**, and **X** so future releases can toggle them on cleanly without refactoring auth state.

See [`docs/AUTH_SETUP.md`](docs/AUTH_SETUP.md) for complete setup templates, SHA-1 / reversed-client-ID configuration, and Phase-2 enablement steps.

---

## Documentation Index

| Document | Audience & Scope |
|---|---|
| [`docs/CONTRACT.md`](docs/CONTRACT.md) | Canonical cross-component types, 30 i18n keys, native FFI C-ABI/JNI signatures, and product invariants |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System topology, 8-crate DAG, Two-Stage Intervention state machine, Adaptive Tier-1/Tier-2 compute gating, and Android/iOS shells |
| [`docs/ALGORITHMS.md`](docs/ALGORITHMS.md) | Mathematical specification for C2PA/JUMBF, 2D Haar DWT, 8×8 DCT, 2D-FFT Radial PSD, SRM 3×3, LFCC, F0 Jitter/Shimmer, HNR, Splice Detection, and Tier-2 Light LLM |
| [`docs/B2B2C_REVENUE.md`](docs/B2B2C_REVENUE.md) | Consumer-free B2B2C funding model: Offline Ed25519 Partner Passes, `.vsfeed` Enterprise Threat Feeds, and HK Gerontech Grants |
| [`docs/AUTH_SETUP.md`](docs/AUTH_SETUP.md) | Android Credential Manager (`google-services.json`), iOS OAuth 2.0 PKCE (`GoogleService-Info.plist`), Keystore/Keychain offline caching, and Phase-2 Apple/Facebook/X setup |
| [`docs/OFFLINE_AND_PRIVACY.md`](docs/OFFLINE_AND_PRIVACY.md) | Airplane-mode capability matrix, compile-time/runtime zero-network proofs, OS call-audio privacy boundaries, and opt-in salted-hash telemetry boundary |

---

## License

Licensed under the **Apache License 2.0** (see [`core-rust/Cargo.toml`](core-rust/Cargo.toml)).
