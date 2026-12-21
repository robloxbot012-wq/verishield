# VeriShield Offline-First Guarantees & Privacy Architecture

Older adults are uniquely vulnerable to both **AI-powered scams** and **invasive surveillance apps**. VeriShield resolves that tension structurally: **every forensic detector runs 100% on-device with zero cloud dependency, zero raw data exfiltration, and auditable compile-time & runtime offline proofs.**

---

## 1. Airplane-Mode Guarantee (100% Feature Parity Offline)

Turn on **Airplane Mode** (Wi-Fi OFF, Cellular OFF, Bluetooth OFF) and every protective capability in VeriShield continues working identically:

| Capability | Runs in Airplane Mode? | Network Sockets Opened | Local Execution Engine |
|---|---|---|---|
| **Screen Shield** (C2PA, Haar DWT, 8×8 DCT, 2D-FFT PSD, SRM 3×3) | **Yes (100%)** | **0** | `verishield-media` (Rust FFI) |
| **Link Guard & Stage-2 Full-Screen Blocking Modal** | **Yes (100%)** | **0** | `verishield-media` + `verishield-i18n` |
| **Call Shield** (HK `+852` / neighbor-spoofing / burst / `.vsfeed` match) | **Yes (100%)** | **0** | `verishield-voice` + `verishield-enterprise` |
| **Voice Guard Tier-1** (LFCC, F0 Jitter/Shimmer, HNR, Splice Detection) | **Yes (100%)** | **0** | `verishield-voice` (Rust FFI) |
| **Semantic Scam Shield** (Tier-1 rules + opt-in Tier-2 Local Light LLM) | **Yes (100%)** | **0** | `verishield-llm` (Rust FFI) |
| **Partner Pass QR Verification** (Bank / Telco / Senior Center) | **Yes (100%)** | **0** | `verishield-enterprise` (Ed25519) |
| **125 Global Languages & RTL Layouts** | **Yes (100%)** | **0** | `verishield-i18n` + bundled native resources |
| **Protection Impact Summary Counters** | **Yes (100%)** | **0** | Local app sandbox storage |
| **Cached Google Sign-In Session / Guest Mode** | **Yes (100%)** | **0** | Android Keystore / iOS Keychain |

The **only** optional online actions in the entire product are:
1. Initial user-initiated OAuth sign-in (`Continue with Google`), if the user chooses not to stay in Guest Mode.
2. Opportunistic download of newly signed `.vsfeed` Enterprise Threat Feed snapshots when connected.
3. Explicitly opted-in (`settings_telemetry`, **OFF by default**) submission of anonymized, epoch-salted SHA-256 scam-indicator digests.

---

## 2. Compile-Time & Runtime Zero-Network Proofs

VeriShield does not ask users or regulators to trust privacy claims on faith—offline guarantees are enforced mechanically in CI on every commit (`.github/workflows/ci.yml`).

### 2.1 Compile-Time Proof in `core-rust/`

1. **Zero External Dependencies (`std`-Only Workspace)**:
   - Every crate in `core-rust/` (`verishield-core`, `verishield-media`, `verishield-voice`, `verishield-llm`, `verishield-enterprise`, `verishield-i18n`, `verishield-ffi`, `verishield-cli`) declares **zero** external `crates.io` dependencies.
   - CI runs `cargo metadata --manifest-path core-rust/Cargo.toml --format-version 1` and **fails the build** if any package reports a non-null `source`. No `reqwest`, `hyper`, `tokio`, `curl`, or telemetry crate can ever enter the core binary.
2. **Zero `std::net` Usage**:
   - No crate in `core-rust/` imports `std::net::TcpStream`, `std::net::UdpSocket`, or performs DNS resolution. All cryptographic verification (SHA-256, SHA-512, HMAC-SHA256, Ed25519) operates purely on in-memory byte slices.

### 2.2 Runtime Socket-Blocker Proof in `reference-python/`

- The pure-Python educational mirror (`reference-python/`) imports **zero** third-party packages.
- During `pytest -v reference-python/tests/`, an automated offline guard monkeypatches `socket.socket` (and `socket.create_connection`) to raise a fatal `RuntimeError` if any code path attempts to open a network socket during image forensics, link interception, call screening, voice forensics, semantic evaluation, Partner QR verification, or `.vsfeed` validation.

### 2.3 Mobile Dependency & Manifest Audit

- **Android (`apps/android/`)**: Zero ad SDKs, zero third-party analytics trackers, zero Google Play Billing dependencies, zero `TextToSpeech` usage.
- **iOS (`apps/ios/`)**: Zero third-party ad/analytics frameworks, zero `AVSpeechSynthesizer` usage, App Sandbox & Call Directory Extension isolation preserved intact.

---

## 3. Ephemeral Memory & OS Call-Audio / Screen-Capture Privacy Boundaries

Processing sensitive visual or audio signals on a senior's phone demands strict adherence to **platform security boundaries** and **volatile-memory-only processing**.

### 3.1 Volatile RAM-Only Processing Rule

- Screen RGBA buffers and 16 kHz PCM audio chunks are held strictly inside short, fixed-size ring buffers in volatile RAM (typically 1–4 seconds for voice frames; single-frame scratch buffers for screen checks).
- Once numeric feature vectors (Haar DWT, 8×8 DCT, 2D-FFT PSD, SRM residuals, LFCC, F0/HNR/Splice) are extracted and fused into a verdict, **the raw pixel/PCM buffers are immediately overwritten or dropped**.
- **Never persisted to flash storage, photo library, cache directory, SQLite, or logs. Never transmitted off-device.**

### 3.2 Android OS Privacy Boundaries

| Shield | Android OS API | Strict Privacy Boundary |
|---|---|---|
| **Call Shield** | `CallScreeningService` (API 29+) | Inspects only caller-ID metadata (`Call.Details.handle`) and local contacts/blocklist. **Cannot and does not record telephony audio.** |
| **Screen Shield** | Explicit opt-in `AccessibilityService` / `MediaProjection` | Requires prominent user consent in Android System Settings. Reads ephemeral visual frames / ad-link metadata strictly in RAM; zero screenshot storage, zero keylogging, zero password-field inspection (`isPassword == true` fields are ignored). |
| **Voice Guard** | Explicit opt-in `AudioRecord` (speakerphone / assistive check) | Displays Android's mandatory system green microphone privacy indicator whenever active. Never attempts root hacks, undocumented kernel hooks, or bypassing Android's telephony audio isolation. |

### 3.3 iOS OS Privacy Boundaries

| Shield | iOS OS API | Strict Privacy Boundary |
|---|---|---|
| **Call Shield** | `CXCallDirectoryProvider` (`CallDirectoryExtension`) | Runs inside Apple's strictly sandboxed Call Directory Extension with **zero network access enforced by iOS itself**. iOS matches incoming calls against VeriShield's locally registered signed blocklist without ever revealing the user's call history to the main VeriShield app. |
| **Voice Guard** | User-initiated `AVAudioEngine` / Share Extension | Apple strictly isolates live cellular downlink audio from third-party apps. **VeriShield fully respects iOS audio sandboxing and never attempts to circumvent it.** On iOS, Voice Guard analyzes user-initiated speakerphone checks, recorded voicemails, or shared voice messages in volatile RAM while displaying iOS's system orange microphone indicator. |
| **Screen & Link Shield** | Safari Web Extension / Share Extension / Photo Picker / opt-in ReplayKit Broadcast Extension | Strictly user-triggered or browser-scoped; zero unauthorized background screen capture. |

### 3.4 Zero Text-to-Speech (TTS) Dignity & Privacy Boundary

VeriShield **never** invokes `TextToSpeech` (Android) or `AVSpeechSynthesizer` (iOS). Speaking *"Warning, this is a scam!"* out loud in a crowded Hong Kong MTR carriage, clinic waiting room, or restaurant can embarrass an older adult or expose private financial activity to bystanders. All Stage-1 and Stage-2 interventions use **silent high-contrast visual alerts + gentle haptic cues**.

---

## 4. Opt-In Anonymized Salted-Hash Telemetry Boundary

Telemetry is **strictly OFF by default** (`settings_telemetry = false`). A user who leaves it off sends **zero telemetry packets ever**.

### What Happens ONLY If a User Explicitly Opts In

To help institutional partners and threat analysts detect fast-moving mass scam campaigns (e.g., a new fake HK bank domain hitting thousands of seniors simultaneously), opt-in telemetry applies a **one-way rotating salted-hash boundary** inside `verishield-enterprise`:

$$h = \mathrm{HMAC\text{-}SHA256}\big(S_{\text{epoch}}, \; \mathrm{canonicalize}(x)\big)$$

- **Rotating Salt ($S_{\text{epoch}}$)**: Rotates periodically (e.g., daily/weekly UTC epoch) so hashes cannot be linked across time to track an individual user's history.
- **Permitted Fields (Strictly Coarse & Non-Identifying)**:
  - Salted hash of a confirmed scam domain root (scheme/path/query stripped before hashing) or spoofed caller prefix bucket
  - Coarse detector category (`media`, `ad_link`, `voice_tier1`, `semantic_tier2`) and `RiskLevel`
  - Matched abstract scam tactic ID (e.g., `authority_impersonation`, `otp_harvesting`)
  - App version & broad locale code (e.g., `zh-HK`)

### Absolute Exclusion List (NEVER Collected, Even When Opted In)

| Data Category | Collected? | Enforcement |
|---|---|---|
| Raw images, photos, or screen frames | **NEVER** | Discarded in RAM before telemetry module is ever reached |
| Raw voice PCM audio, recordings, or call transcripts | **NEVER** | Discarded in RAM; no speech-to-cloud pipeline exists |
| Plaintext phone numbers or contact lists | **NEVER** | Contacts remain local-only allowlist |
| Full URLs with paths, query strings, or auth tokens | **NEVER** | Stripped to registrable host before one-way salted hashing |
| Google Account email, name, or UID | **NEVER** | Strictly decoupled from telemetry and impact counters |
| Device hardware IDs (IMEI, IDFA, GAID, MAC) or GPS location | **NEVER** | Not requested in AndroidManifest / Info.plist |

---

## 5. Regulatory Alignment & Local Data Control

VeriShield's offline-first architecture satisfies global privacy frameworks **by construction** rather than through legal disclaimers:

- **Hong Kong PDPO (Personal Data (Privacy) Ordinance, Cap. 486)**: Upholds all six Data Protection Principles (DPP1–DPP6)—minimal collection, accuracy, strict local retention, hardware-backed encryption (Keystore/Keychain), transparent settings, and instant user erasure.
- **EU GDPR (Article 25 — Data Protection by Design and by Default)**: Default state is zero personal data transmitted off-device; optional telemetry requires affirmative opt-in.
- **CCPA / CPRA**: Zero sale or sharing of personal information.
- **Apple App Store & Google Play Data Safety**: In default offline Guest Mode, VeriShield operates as **"Data Not Collected"**.

### One-Tap Local Wipe

Users (or assisting family members) can clear all local state at any time from Settings:
- Resets local daily protection counters (`summary_ai_flagged`, `summary_links_blocked`, `summary_calls_screened`) and recent activity history.
- Removes any locally cached Partner Pass certificate.
- Signs out and deletes the hardware-encrypted Google Auth session from Android Keystore / iOS Keychain.
