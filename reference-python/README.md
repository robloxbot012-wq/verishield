# VeriShield Reference Python (`verishield_py`)

> **100% Offline | Zero Third-Party Runtime Dependencies (Python 3.12 stdlib only) | Zero Network Sockets | Zero TTS | Bit/Numeric Parity (`|rust - py| <= 1e-3`)**

`verishield_py` is a heavily commented, 1-to-1 educational Python translation of the entire VeriShield Rust core workspace (`core-rust/crates/*`). Every cryptographic primitive, binary container parser, 2D wavelet/DCT/FFT transform, voice DSP pipeline, semantic coercion classifier, and enterprise trust mechanism is written in plain, readable Python standard library code so engineers, security auditors, and researchers can inspect every equation and verify cross-language parity directly against `verishield-cli`.

## Side-by-Side Rust ↔ Python Module Map

| Python Module (`reference-python/verishield_py/`) | Rust Counterpart (`core-rust/crates/`) | Algorithms & Responsibilities |
|---|---|---|
| [`core.py`](verishield_py/core.py) | `verishield-core/src/{types,sha256,base64,json}.rs` | `RiskLevel`, `InterventionAction`, `DeviceTier`, `DeviceCapabilities`, `DetectionSignal`, all 5 Verdict dataclasses, `classify_device_tier`, NaN-safe `fuse_signals`, SHA-256/SHA-512/HMAC-SHA256, strict canonical RFC 4648 Base64URL, RFC 8259 JSON serialization |
| [`provenance.py`](verishield_py/provenance.py) | `verishield-media/src/provenance.rs` | C2PA / JUMBF ISO-BMFF box parser (`trainedAlgorithmicMedia` vs authentic `digitalCapture` cameras), PNG `tEXt`/`iTXt`/`zTXt`/`caBX`/`eXIf`, JPEG `APP1`/`APP11`/`COM`, WebP `EXIF`/`XMP `, zip-bomb-safe zlib inflate, and pure-Python 8-bit PNG RGBA decoder |
| [`watermark.py`](verishield_py/watermark.py) | `verishield-media/src/watermark.rs` | 2-level 2D Haar DWT (excess kurtosis, mid-band ratio, JPEG-lag-excluded periodic autocorrelation), 8×8 orthonormal DCT-II coherent bias & isolated diagonal spike, textured-region LSB Shannon entropy, lag autocorr & PoV chi-square staircase test |
| [`forensics.py`](verishield_py/forensics.py) | `verishield-media/src/forensics.rs` | Iterative 2D Radix-2 FFT Radial PSD with explicit 8×8 JPEG harmonic masking (`N/8`, `N/4`, `3N/8`), blended SRM 3×3 8×8 patch grid + concentric 3-ring radial optical bokeh guard + 4-connected face-swap cluster detector, Bayer chromatic R-G/B-G residual correlation |
| [`ad_link.py`](verishield_py/ad_link.py) | `verishield-media/src/ad_link.rs` | Linguistic-aware zero-width steganography detector (allowing valid Arabic/Persian/Urdu/Indic/Sinhala/Khmer/Myanmar/Emoji ZWJ/ZWNJ), pure-Python RFC 3492 Punycode decoder, Cyrillic/Greek mixed-script homographs, brand lookalikes, HK + global scam lures, official domain & anti-scam advisory protection |
| [`voice_dsp.py`](verishield_py/voice_dsp.py) | `verishield-voice/src/{pre_ring,dsp,classifier}.rs` | Offline `ThreatPhoneDb`, OFCA `+852`/`00852` spoofing, neighbor-spoofing & burst rules; 16 kHz resampling, Hann window, 512-pt FFT, 20-band LFCC, telephony-aware band ratios, 1024-pt FFT autocorrelation F0 + RAP jitter + APQ3 shimmer + HNR, `-90 dBFS` digital-zero silence gate, splice/half-split detector, and exact 9-weight logistic classifier |
| [`llm_tier.py`](verishield_py/llm_tier.py) | `verishield-llm/src/{tier,model_manager,semantic}.rs` | `TierOrchestrator` (RAM/NPU/thermal/battery/free-RAM gating + instant Tier-1 fallback), offline GGUF catalog & SHA-256 atomic sideload `ModelManager`, `LlamaCppAdapterConfig` + GBNF grammar, and `OfflineCoercionEngine` (exact HK/TW Trad→Simp normalization, 8 tactic dimensions, multi-tactic synergy, Tier-2 clause-attention pooling `T=0.35`, anti-scam guardrails) |
| [`enterprise.py`](verishield_py/enterprise.py) | `verishield-enterprise/src/{ed25519,partner,threat_feed,telemetry,impact,error}.rs` | Pure-Python RFC 8032 Ed25519 signing & strict cofactored verification, offline `VS-PARTNER-V1` Partner QR certificates (`HK_PARTNER_PRESETS`), embedded baseline + monotonic anti-rollback `.vsfeed` delta store, Zero-PII `AnonymizedThreatSignal` & default-off `TelemetryQueue`, and HK ITF / Gerontech `ImpactMetricsStore` |
| [`pipeline.py`](verishield_py/pipeline.py) & [`__main__.py`](verishield_py/__main__.py) | `verishield-media/src/pipeline.rs` + `verishield-cli` | Exact orthogonal peak-preserving media fusion, Stage-2 ad/link blocking fusion, unified `VeriShieldReferenceEngine` facade, and interactive offline CLI walkthrough |

## Quick Start (100% Offline)

Run the built-in educational walkthrough across all 5 subsystems with zero dependencies:

```bash
PYTHONPATH=reference-python python3 -m verishield_py
```

## Running the Automated Verification Suites

```bash
PYTHONPATH=reference-python pytest -v reference-python/tests/
```

The test suite verifies three strict guarantees:
1. **`tests/test_offline_enforcement.py`**: Monkey-patches `socket.socket` and `socket.create_connection` to raise `RuntimeError("NETWORK_FORBIDDEN")` and exercises every media, link, call-shield, voice DSP, semantic, Ed25519, Partner QR, `.vsfeed`, telemetry, and impact API 100% offline.
2. **`tests/test_parity.py`**: Runs deterministic vectors across every subsystem through **both** `verishield_py` and the compiled Rust `verishield-cli` binary, asserting identical `RiskLevel`, `InterventionAction`, and numeric `confidence` within `<= 1e-3` (plus RFC 8032 Ed25519 bit-for-bit test vectors and Partner QR cross-verification).
3. **`tests/test_rigorous_adversarial.py`**: Runs a socket-blocked adversarial hard-positive & hard-negative benchmark across all 4 detection engines (`media`, `ad_link`, `voice_tier1`, `semantic_tier2`), asserting **Accuracy >= 99.0%**, **Precision >= 99.0%**, **Recall >= 99.0%**, and **worst-case max latency < 5.0 seconds per case** in pure Python.
