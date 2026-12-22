"""Offline Tier-1 Universal Call Shield & Deepfake Voice Forensics Engine.

1-to-1 educational Python 3.12 stdlib mirror of `core-rust/crates/verishield-voice/src/`:
  - `pre_ring.rs`   -> `ThreatPhoneDb`, `ParsedPhone`, `parse_phone_number`,
                       `screen_incoming_call`, `screen_call` (OFCA `+852`/`00852`
                       spoofing, neighbor-spoofing, burst cadence, contact allowlist).
  - `dsp.rs`        -> `sanitize_and_resample_to_16k`, `hann_window`,
                       `fft_radix2_in_place`, `extract_voice_features`, `VoiceFeatures`
                       (512-pt FFT, 20-band linear LFCC, telephony band ratios,
                        1024-pt zero-padded FFT autocorrelation F0 + parabolic peak,
                        RAP jitter, APQ3 shimmer, HNR, `-90 dBFS` digital-zero silence
                        gate, and splice / half-split consistency).
  - `classifier.rs` -> `VoiceClassifierWeights`, `DEFAULT_VOICE_WEIGHTS`, `sigmoid`,
                       `compute_voice_signals`, `classify_voice_features`,
                       `classify_voice_features_with_weights`, `analyze_voice_pcm`.

Acoustic Forensics Pipeline Diagram
-----------------------------------
.. code-block:: text

    Raw PCM (arbitrary SR)
      │
      ▼  Sanitize (NaN/Inf->0, clamp[-1,1]) + Linear Resample -> 16 kHz (max 10 s)
      │
      ├──► 20ms Hann Frame (320 samp, 10ms hop) -> 512-pt FFT
      │      ├─► Telephony-Aware Bands (300-3400 Hz vs 4000-8000 Hz) & Wiener SFM
      │      └─► Pre-emphasis (0.97) -> 20-band Linear Filterbank -> DCT-II -> LFCC & ΔLFCC
      │
      ├──► 32ms Window (512 samp) -> 1024-pt Zero-Padded FFT Linear Autocorrelation
      │      └─► Lag [40..228] (70-400 Hz) + Parabolic Sub-Sample Peak
      │            └─► F0, Relative Jitter, 3-pt Detrended RAP, APQ3 Shimmer, HNR (dB)
      │
      ├──► Interior Silence Gate (< -90 dBFS digital-zero vs ambient room tone)
      │    & Splice Detector (250ms floor jump, MAD log-flux z-score, phase tear, half-split)
      │
      ▼  Compact Logistic Classifier (9 weights, < 128 bytes) -> VoiceVerdict (Tier 1)
"""

from __future__ import annotations

import math
import struct
import time
from dataclasses import dataclass, field
from typing import Sequence

from .core import (
    CallScreenVerdict,
    DetectionSignal,
    DeviceTier,
    InterventionAction,
    RiskLevel,
    VoiceVerdict,
    clamp,
    rust_round,
    sha256_hex,
)
from .forensics import fft_1d_complex

# ===========================================================================
# PART 1: Pre-Ring Call Shield (mirroring `verishield-voice/src/pre_ring.rs`)
# ===========================================================================

BURST_WARN_THRESHOLD: int = 4
NEIGHBOR_SPOOF_MIN_SHARED_DIGITS: int = 5
CALL_WARN_THRESHOLD: float = 0.65
CALL_HIGH_RISK_THRESHOLD: float = 0.80

KNOWN_COUNTRY_CODES: tuple[str, ...] = (
    "852", "853", "886", "881", "882", "883", "252", "247", "353", "358",
    "64", "65", "66", "60", "61", "62", "63", "81", "82", "84", "86", "91",
    "44", "49", "33", "34", "39", "31", "41", "46", "47", "48", "52", "55",
    "27", "1",
)

BASELINE_THREAT_NUMBERS: tuple[str, ...] = (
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
)

BASELINE_THREAT_PREFIXES: tuple[str, ...] = (
    "+85230088",
    "+85239990",
    "+85238889",
    "+881",
    "+882",
    "+247",
)


@dataclass
class ParsedPhone:
    """Parsed caller/user phone string preserving international & spoofing cues."""

    digits: str
    country_code: str | None
    subscriber: str
    had_plus_prefix: bool
    had_double_zero_prefix: bool
    had_malformed_prefix: bool
    marked_international_spoof: bool
    is_withheld_or_empty: bool

    def canonical_e164(self) -> str | None:
        if len(self.digits) < 5:
            return None
        if self.country_code is not None:
            return f"+{self.country_code}{self.subscriber}"
        return f"+{self.digits}"


class ThreatPhoneDb:
    """Offline SHA-256 scam-phone hash & prefix database supporting signed deltas."""

    _SHARED_BASELINE: ThreatPhoneDb | None = None

    def __init__(self) -> None:
        self._sha256_hashes: set[str] = set()
        self._threat_prefixes: set[str] = set()
        self._revision: int = 0

    @classmethod
    def empty(cls) -> ThreatPhoneDb:
        return cls()

    @classmethod
    def baseline(cls) -> ThreatPhoneDb:
        db = cls()
        for num in BASELINE_THREAT_NUMBERS:
            db.add_threat_number(num)
        for prefix in BASELINE_THREAT_PREFIXES:
            db.add_threat_prefix(prefix)
        db._revision = 1
        return db

    @classmethod
    def shared_baseline(cls) -> ThreatPhoneDb:
        if cls._SHARED_BASELINE is None:
            cls._SHARED_BASELINE = cls.baseline()
        return cls._SHARED_BASELINE

    def hash_count(self) -> int:
        return len(self._sha256_hashes)

    def prefix_count(self) -> int:
        return len(self._threat_prefixes)

    def revision(self) -> int:
        return self._revision

    def add_threat_number(self, phone: str) -> None:
        parsed = parse_phone_number(phone)
        canonical = parsed.canonical_e164()
        if canonical is not None:
            self._sha256_hashes.add(sha256_hex(canonical.encode("utf-8")))

    def add_threat_hash(self, hex_digest: str) -> bool:
        trimmed = hex_digest.strip().lower()
        if len(trimmed) != 64 or not all(c in "0123456789abcdef" for c in trimmed):
            return False
        existed = trimmed in self._sha256_hashes
        self._sha256_hashes.add(trimmed)
        return not existed

    def add_threat_prefix(self, prefix: str) -> None:
        digits = "".join(c for c in prefix if "0" <= c <= "9")
        if len(digits) >= 3:
            self._threat_prefixes.add(f"+{digits}")

    def apply_delta(
        self,
        add_hashes: Sequence[str],
        add_prefixes: Sequence[str],
        remove_hashes: Sequence[str],
        remove_prefixes: Sequence[str],
    ) -> None:
        for h in add_hashes:
            self.add_threat_hash(h)
        for p in add_prefixes:
            self.add_threat_prefix(p)
        for h in remove_hashes:
            self._sha256_hashes.discard(h.strip().lower())
        for p in remove_prefixes:
            digits = "".join(c for c in p if "0" <= c <= "9")
            if digits:
                self._threat_prefixes.discard(f"+{digits}")
        self._revision += 1

    def contains_hash_for_number(self, phone: str) -> bool:
        parsed = parse_phone_number(phone)
        canonical = parsed.canonical_e164()
        if canonical is not None:
            return sha256_hex(canonical.encode("utf-8")) in self._sha256_hashes
        return False

    def matched_prefix(self, phone: str) -> str | None:
        parsed = parse_phone_number(phone)
        canonical = parsed.canonical_e164()
        if canonical is None:
            return None
        for prefix in sorted(self._threat_prefixes):
            if canonical.startswith(prefix):
                return prefix
        return None


def _strip_carrier_prefix_tag(s: str) -> str:
    cur = s.strip()
    if cur.startswith("["):
        end = cur.find("]")
        if end != -1:
            cur = cur[end + 1 :].strip()
    for prefix in ("intl:", "overseas:", "idd:", "INTL:", "OVERSEAS:", "IDD:"):
        if cur.startswith(prefix):
            cur = cur[len(prefix) :].strip()
    return cur


def _split_country_code(e164_digits: str) -> tuple[str | None, str]:
    for cc in KNOWN_COUNTRY_CODES:
        if e164_digits.startswith(cc):
            sub = e164_digits[len(cc) :]
            if len(sub) >= 4:
                return (cc, sub)
    return (None, e164_digits)


def _shared_leading_digits(a: str, b: str) -> int:
    count = 0
    for x, y in zip(a, b):
        if x == y:
            count += 1
        else:
            break
    return count


def parse_phone_number(raw: str) -> ParsedPhone:
    """Normalizes and parses a raw caller ID string without raising on arbitrary input."""
    trimmed = raw.strip()
    if not trimmed:
        return ParsedPhone("", None, "", False, False, False, False, True)

    lower = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in trimmed)
    marked_international_spoof = (
        "intl" in lower or "overseas" in lower or "idd:" in lower or "[idd]" in lower
    )
    is_withheld_keyword = lower in (
        "unknown", "private", "anonymous", "withheld", "blocked", "no caller id", "restricted",
    )

    number_part = _strip_carrier_prefix_tag(trimmed)
    compact = "".join(c for c in number_part if ("0" <= c <= "9") or c == "+")

    had_malformed_prefix = (
        compact.startswith("++")
        or compact.startswith("+00")
        or compact.startswith("00+")
        or compact.startswith("0085200852")
        or compact.startswith("+85200852")
        or compact.count("+") > 1
    )
    had_plus_prefix = compact.startswith("+")
    had_double_zero_prefix = compact.startswith("00") and not had_plus_prefix

    digits = "".join(c for c in compact if "0" <= c <= "9")
    is_international = had_plus_prefix
    if had_double_zero_prefix and len(digits) >= 10:
        digits = digits[2:]
        is_international = True
    elif had_malformed_prefix:
        if digits.startswith("00"):
            digits = digits[2:]
            is_international = True
        if digits.startswith("85200852"):
            digits = "852" + digits[8:]
            is_international = True

    if is_withheld_keyword or len(digits) < 5:
        return ParsedPhone(
            digits=digits,
            country_code=None,
            subscriber="",
            had_plus_prefix=had_plus_prefix,
            had_double_zero_prefix=had_double_zero_prefix,
            had_malformed_prefix=had_malformed_prefix,
            marked_international_spoof=marked_international_spoof,
            is_withheld_or_empty=True,
        )

    if is_international:
        country_code, subscriber = _split_country_code(digits)
    elif len(digits) == 8 and "2" <= digits[0] <= "9":
        country_code, subscriber = "852", digits
    else:
        country_code, subscriber = None, digits

    return ParsedPhone(
        digits=digits,
        country_code=country_code,
        subscriber=subscriber,
        had_plus_prefix=had_plus_prefix,
        had_double_zero_prefix=had_double_zero_prefix,
        had_malformed_prefix=had_malformed_prefix,
        marked_international_spoof=marked_international_spoof,
        is_withheld_or_empty=False,
    )


def screen_incoming_call(
    caller: str,
    user_number: str,
    recent_burst_count: int,
    is_in_contacts: bool,
    db: ThreatPhoneDb,
) -> CallScreenVerdict:
    """Screens an incoming call 100% offline using OFCA, neighbor-spoof, burst, and ThreatPhoneDb."""
    t0 = time.perf_counter()

    if is_in_contacts:
        return CallScreenVerdict(
            should_block_or_warn=False,
            risk_level=RiskLevel.SAFE,
            action=InterventionAction.NONE,
            confidence=0.0,
            reasons=[],
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    caller_parsed = parse_phone_number(caller)
    user_parsed = parse_phone_number(user_number)
    reasons: list[str] = []
    max_score = 0.0
    strong_triggers = 0

    # 1. Offline Threat DB exact SHA-256 hash & prefix lookup.
    if not caller_parsed.is_withheld_or_empty:
        if db.contains_hash_for_number(caller):
            reasons.append("threat_db_hash_match")
            max_score = max(max_score, 0.98)
            strong_triggers += 1
        else:
            prefix = db.matched_prefix(caller)
            if prefix is not None:
                reasons.append(f"threat_db_prefix_match:{prefix}")
                max_score = max(max_score, 0.90)
                strong_triggers += 1

    # 2. Malformed international double-prefix spoofing.
    if caller_parsed.had_malformed_prefix:
        reasons.append("malformed_international_prefix_spoof")
        max_score = max(max_score, 0.94)
        strong_triggers += 1

    # 3. OFCA Hong Kong international-origin +852 / 00852 spoofing checks.
    if caller_parsed.country_code == "852":
        sub = caller_parsed.subscriber
        if caller_parsed.had_double_zero_prefix:
            reasons.append("ofca_hk_00852_international_spoof")
            max_score = max(max_score, 0.92)
            strong_triggers += 1
        elif caller_parsed.had_plus_prefix:
            if caller_parsed.marked_international_spoof:
                reasons.append("ofca_hk_international_origin_spoof")
                max_score = max(max_score, 0.93)
                strong_triggers += 1
            elif sub.startswith("3") and len(sub) == 8:
                reasons.append("ofca_hk_plus852_3xxx_spoof")
                max_score = max(max_score, 0.86)
                strong_triggers += 1
            elif len(sub) != 8 or sub.startswith("0") or sub.startswith("1"):
                reasons.append("ofca_hk_invalid_range_spoof")
                max_score = max(max_score, 0.91)
                strong_triggers += 1

    # 4. Neighbor-spoofing detection (>= 5 shared leading subscriber digits, same plan, not self).
    if not caller_parsed.is_withheld_or_empty and not user_parsed.is_withheld_or_empty:
        same_plan = caller_parsed.country_code == user_parsed.country_code
        if (
            same_plan
            and caller_parsed.subscriber != user_parsed.subscriber
            and len(caller_parsed.subscriber) >= NEIGHBOR_SPOOF_MIN_SHARED_DIGITS
            and len(user_parsed.subscriber) >= NEIGHBOR_SPOOF_MIN_SHARED_DIGITS
        ):
            shared = _shared_leading_digits(caller_parsed.subscriber, user_parsed.subscriber)
            if shared >= NEIGHBOR_SPOOF_MIN_SHARED_DIGITS:
                reasons.append(f"neighbor_spoof:{shared}_shared_digits")
                score = min(0.96, 0.84 + min(shared - NEIGHBOR_SPOOF_MIN_SHARED_DIGITS, 3) * 0.04)
                max_score = max(max_score, score)
                strong_triggers += 1

    # 5. Rapid repeat-call burst cadence (>= 4 calls from unknown caller).
    if recent_burst_count >= BURST_WARN_THRESHOLD:
        reasons.append(f"rapid_burst_cadence:{recent_burst_count}")
        burst_score = min(0.95, 0.80 + min(recent_burst_count - BURST_WARN_THRESHOLD, 6) * 0.025)
        max_score = max(max_score, burst_score)
        strong_triggers += 1

    # 6. Withheld/empty caller ID without burst is only mild caution.
    if caller_parsed.is_withheld_or_empty and strong_triggers == 0:
        reasons.append("withheld_or_empty_caller_id")
        max_score = max(max_score, 0.30)

    if strong_triggers >= 2:
        confidence = clamp(max_score + 0.04 * (strong_triggers - 1), 0.0, 0.995)
    else:
        confidence = clamp(max_score, 0.0, 0.995)

    should_block_or_warn = confidence >= CALL_WARN_THRESHOLD
    if confidence >= CALL_HIGH_RISK_THRESHOLD:
        risk_level = RiskLevel.HIGH_RISK_SCAM
    elif should_block_or_warn:
        risk_level = RiskLevel.LIKELY_AI
    elif confidence >= 0.25:
        risk_level = RiskLevel.CAUTION
    else:
        risk_level = RiskLevel.SAFE

    action = InterventionAction.NOTIFY_AI_DETECTED if should_block_or_warn else InterventionAction.NONE
    return CallScreenVerdict(
        should_block_or_warn=should_block_or_warn,
        risk_level=risk_level,
        action=action,
        confidence=confidence,
        reasons=reasons,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


def screen_call(
    caller: str,
    user_number: str,
    recent_burst_count: int,
    is_in_contacts: bool,
) -> CallScreenVerdict:
    """4-argument convenience wrapper matching FFI contract using embedded baseline DB."""
    return screen_incoming_call(
        caller, user_number, recent_burst_count, is_in_contacts, ThreatPhoneDb.shared_baseline()
    )


# ===========================================================================
# PART 2: 16 kHz Voice DSP Feature Extraction (mirroring `verishield-voice/src/dsp.rs`)
# ===========================================================================

TARGET_SAMPLE_RATE: int = 16_000
FRAME_LEN: int = 320
HOP_LEN: int = 160
FFT_SIZE: int = 512
SPECTRUM_BINS: int = FFT_SIZE // 2 + 1
PITCH_WIN_LEN: int = 512
AUTOCORR_FFT_SIZE: int = 1024
MOD_HOP_SAMPLES: int = 16
MOD_FFT_SIZE: int = 1024
NUM_LFCC_COEFFS: int = 20
PRE_EMPHASIS_ALPHA: float = 0.97
MAX_ANALYZED_SAMPLES: int = 160_000

PITCH_LAG_MIN: int = 40
PITCH_LAG_MAX: int = 228

DIGITAL_ZERO_RMS_THRESHOLD: float = 3.162_277_660_168_379_5e-5  # -90 dBFS
ABRUPT_GATE_RMS_THRESHOLD: float = 5.623_413_251_903_491e-5  # -85 dBFS

_EPS: float = 1e-12


@dataclass
class VoiceFeatures:
    """Complete acoustic feature summary extracted from a PCM audio clip."""

    sample_count: int = 0
    duration_sec: float = 0.0
    num_frames: int = 0
    active_frames: int = 0
    voiced_frames: int = 0
    overall_rms: float = 0.0
    lfcc_means: list[float] = field(default_factory=lambda: [0.0] * NUM_LFCC_COEFFS)
    delta_lfcc_var: float = 0.0
    static_lfcc_var: float = 0.0
    high_order_delta_lfcc_var: float = 0.0
    telephony_band_ratio: float = 0.0
    high_band_ratio: float = 0.0
    upper_cutoff_ratio: float = 0.0
    is_narrowband_telephony: bool = False
    spectral_flatness_tele: float = 0.0
    spectral_flatness_high: float = 0.0
    spectral_flatness_std: float = 0.0
    f0_mean_hz: float = 0.0
    f0_cv: float = 0.0
    jitter_pct: float = 0.0
    rap_jitter_pct: float = 0.0
    shimmer_pct: float = 0.0
    hnr_mean_db: float = 0.0
    hnr_std_db: float = 0.0
    interior_digital_zero_frames: int = 0
    abrupt_gate_transitions: int = 0
    natural_room_tone_frames: int = 0
    noise_floor_jump_db: float = 0.0
    max_spectral_flux_zscore: float = 0.0
    max_waveform_jump_ratio: float = 0.0
    half_regime_shift: float = 0.0
    worst_half_synthetic_score: float = 0.0
    best_half_synthetic_score: float = 0.0
    brilliance_tilt_std: float = 0.0
    vocoder_frame_periodicity: float = 0.0
    codec_periodicity_score: float = 0.0


def _to_f32_clean(val: float) -> float:
    """Sanitizes NaN/Inf -> 0.0 and clamps to `[-1.0, 1.0]`."""
    if math.isfinite(val):
        return clamp(float(val), -1.0, 1.0)
    return 0.0


def sanitize_and_resample_to_16k(samples: Sequence[float], sample_rate: int) -> list[float]:
    """Sanitizes PCM samples and linearly resamples to 16 kHz mono (capped at 10 s)."""
    if not samples or sample_rate <= 0:
        return []

    max_source_samples = int(
        clamp(
            math.ceil(MAX_ANALYZED_SAMPLES * sample_rate / float(TARGET_SAMPLE_RATE)),
            1.0,
            4_800_000.0,
        )
    )
    src_len = min(len(samples), max_source_samples)

    if sample_rate == TARGET_SAMPLE_RATE:
        out_len = min(src_len, MAX_ANALYZED_SAMPLES)
        return [_to_f32_clean(samples[i]) for i in range(out_len)]

    ratio = TARGET_SAMPLE_RATE / float(sample_rate)
    out_len = int(clamp(rust_round(src_len * ratio), 0.0, float(MAX_ANALYZED_SAMPLES)))
    if out_len == 0:
        return []

    inv_ratio = sample_rate / float(TARGET_SAMPLE_RATE)
    last_src = src_len - 1
    out = [0.0] * out_len
    for i in range(out_len):
        src_pos = i * inv_ratio
        idx0 = min(int(math.floor(src_pos)), last_src)
        idx1 = min(idx0 + 1, last_src)
        frac = clamp(src_pos - idx0, 0.0, 1.0)
        s0 = _to_f32_clean(samples[idx0])
        s1 = _to_f32_clean(samples[idx1])
        out[i] = s0 * (1.0 - frac) + s1 * frac
    return out


def hann_window(length: int) -> list[float]:
    """Computes the symmetric Hann window of length `length`."""
    if length <= 0:
        return []
    if length == 1:
        return [1.0]
    denom = float(length - 1)
    return [0.5 * (1.0 - math.cos(2.0 * math.pi * n / denom)) for n in range(length)]


def fft_radix2_in_place(re: list[float], im: list[float], inverse: bool = False) -> None:
    """In-place Cooley-Tukey radix-2 FFT matching `dsp.rs::fft_radix2_in_place`."""
    n = len(re)
    if n <= 1 or n != len(im) or (n & (n - 1)) != 0:
        return
    res = fft_1d_complex([complex(r, i) for r, i in zip(re, im)], inverse=inverse)
    for idx, val in enumerate(res):
        re[idx] = val.real
        im[idx] = val.imag


def _build_linear_filterbank() -> list[list[tuple[int, float]]]:
    f_min = 0.0
    f_max = TARGET_SAMPLE_RATE * 0.5
    bin_hz = TARGET_SAMPLE_RATE / float(FFT_SIZE)
    edges = [
        f_min + m * (f_max - f_min) / (NUM_LFCC_COEFFS + 1)
        for m in range(NUM_LFCC_COEFFS + 2)
    ]
    filters: list[list[tuple[int, float]]] = []
    for m in range(NUM_LFCC_COEFFS):
        left, center, right = edges[m], edges[m + 1], edges[m + 2]
        weights: list[tuple[int, float]] = []
        for k in range(SPECTRUM_BINS):
            f = k * bin_hz
            if left <= f <= center and center > left:
                w = (f - left) / (center - left)
            elif center < f <= right and right > center:
                w = (right - f) / (right - center)
            else:
                w = 0.0
            if w > 0.0:
                weights.append((k, w))
        filters.append(weights)
    return filters


def _build_dct_matrix() -> list[list[float]]:
    scale = math.sqrt(2.0 / NUM_LFCC_COEFFS)
    return [
        [
            scale * math.cos(math.pi * q * (m + 0.5) / NUM_LFCC_COEFFS)
            for m in range(NUM_LFCC_COEFFS)
        ]
        for q in range(NUM_LFCC_COEFFS)
    ]


# Cached deterministic DSP tables (precomputed once at import time).
_HANN_320: list[float] = hann_window(FRAME_LEN)
_LINEAR_FILTERBANK: list[list[tuple[int, float]]] = _build_linear_filterbank()
_DCT_MAT_20: list[list[float]] = _build_dct_matrix()


@dataclass
class _PitchFrame:
    frame_idx: int
    voiced: bool
    period_samples: float
    f0_hz: float
    hnr_db: float
    shimmer_rel: float
    shimmer_valid: bool


def _analyze_pitch_frame(frame_idx: int, segment: list[float]) -> _PitchFrame:
    w = len(segment)
    if w <= PITCH_LAG_MAX + 2:
        return _PitchFrame(frame_idx, False, 0.0, 0.0, 0.0, 0.0, False)

    mean = sum(segment) / w
    centered = [v - mean for v in segment]
    prefix_sq = [0.0] * (w + 1)
    acc = 0.0
    for i, y in enumerate(centered):
        acc += y * y
        prefix_sq[i + 1] = acc

    total_energy = prefix_sq[w]
    if total_energy < 1e-7:
        return _PitchFrame(frame_idx, False, 0.0, 0.0, 0.0, 0.0, False)

    # Exact linear autocorrelation via zero-padded 1024-point FFT.
    fft_in = [complex(v, 0.0) for v in centered] + [0j] * (AUTOCORR_FFT_SIZE - w)
    spec = fft_1d_complex(fft_in, inverse=False)
    power_spec = [complex(c.real * c.real + c.imag * c.imag, 0.0) for c in spec]
    ac_complex = fft_1d_complex(power_spec, inverse=True)

    lag_hi = min(PITCH_LAG_MAX, w - 2)
    r_vals = [0.0] * (PITCH_LAG_MAX + 3)
    global_max = -1.0
    sqrt_fn = math.sqrt
    for tau in range(PITCH_LAG_MIN - 1, lag_hi + 2):
        e1 = prefix_sq[w - tau]
        e2 = total_energy - prefix_sq[tau]
        denom = sqrt_fn(e1 * e2) + _EPS
        r = clamp(ac_complex[tau].real / denom, -1.0, 1.0)
        r_vals[tau] = r
        if PITCH_LAG_MIN <= tau <= lag_hi and r > global_max:
            global_max = r

    if global_max < 0.30:
        return _PitchFrame(frame_idx, False, 0.0, 0.0, 0.0, 0.0, False)

    # First strong local peak (>= 0.85 * global_max) prevents octave halving.
    threshold = 0.85 * global_max
    best_tau = PITCH_LAG_MIN
    found_local = False
    for tau in range(PITCH_LAG_MIN, lag_hi + 1):
        rv = r_vals[tau]
        if rv >= threshold and rv >= r_vals[tau - 1] and rv >= r_vals[tau + 1]:
            best_tau = tau
            found_local = True
            break
    if not found_local:
        best_r = -1.0
        for tau in range(PITCH_LAG_MIN, lag_hi + 1):
            if r_vals[tau] > best_r:
                best_r = r_vals[tau]
                best_tau = tau

    # Parabolic sub-sample peak interpolation.
    r_prev = r_vals[best_tau - 1]
    r_curr = r_vals[best_tau]
    r_next = r_vals[best_tau + 1]
    curv = r_prev - 2.0 * r_curr + r_next
    delta = clamp(0.5 * (r_prev - r_next) / curv, -0.5, 0.5) if abs(curv) > _EPS else 0.0
    tau_refined = best_tau + delta
    r_peak = clamp(r_curr - 0.25 * (r_prev - r_next) * delta, 0.0, 0.9999)
    f0_hz = TARGET_SAMPLE_RATE / tau_refined
    hnr_db = clamp(10.0 * math.log10(r_peak / (1.0 - r_peak)), -10.0, 40.0)

    # Cycle-to-cycle amplitude shimmer (APQ3) across consecutive pitch periods inside the frame.
    period_int = int(clamp(rust_round(tau_refined), float(PITCH_LAG_MIN), float(lag_hi)))
    num_cycles = w // period_int
    if num_cycles >= 2:
        amps = [
            max(centered[c * period_int : (c + 1) * period_int])
            - min(centered[c * period_int : (c + 1) * period_int])
            for c in range(num_cycles)
        ]
        mean_amp = sum(amps) / len(amps)
        if mean_amp > 1e-6:
            if len(amps) >= 3:
                apq_sum = sum(
                    abs(amps[i] - (amps[i - 1] + amps[i] + amps[i + 1]) / 3.0)
                    for i in range(1, len(amps) - 1)
                )
                mean_pert = 1.5 * apq_sum / (len(amps) - 2)
            else:
                mean_pert = sum(abs(amps[i + 1] - amps[i]) for i in range(len(amps) - 1)) / (
                    len(amps) - 1
                )
            shimmer_rel, shimmer_valid = mean_pert / mean_amp, True
        else:
            shimmer_rel, shimmer_valid = 0.0, False
    else:
        shimmer_rel, shimmer_valid = 0.0, False

    return _PitchFrame(frame_idx, True, tau_refined, f0_hz, hnr_db, shimmer_rel, shimmer_valid)


def _summarize_pitch_frames(
    frames: list[_PitchFrame],
) -> tuple[float, float, float, float, float, float, float]:
    voiced = [f for f in frames if f.voiced]
    if not voiced:
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    n = float(len(voiced))
    f0_mean = sum(f.f0_hz for f in voiced) / n
    f0_var = sum((f.f0_hz - f0_mean) ** 2 for f in voiced) / n
    f0_cv = (math.sqrt(f0_var) / f0_mean) if f0_mean > _EPS else 0.0

    hnr_mean = sum(f.hnr_db for f in voiced) / n
    hnr_var = sum((f.hnr_db - hnr_mean) ** 2 for f in voiced) / n
    hnr_std = math.sqrt(hnr_var)

    jitter_diffs: list[float] = []
    jitter_periods: list[float] = []
    rap_diffs: list[float] = []
    rap_periods: list[float] = []

    nv = len(voiced)
    for i, cur in enumerate(voiced):
        if i + 1 < nv:
            nxt = voiced[i + 1]
            if nxt.frame_idx == cur.frame_idx + 1:
                if abs(nxt.f0_hz - cur.f0_hz) / (cur.f0_hz + _EPS) < 0.22:
                    jitter_diffs.append(abs(nxt.period_samples - cur.period_samples))
                    jitter_periods.append(0.5 * (cur.period_samples + nxt.period_samples))
        if 1 <= i < nv - 1:
            prev_f = voiced[i - 1]
            nxt = voiced[i + 1]
            if cur.frame_idx == prev_f.frame_idx + 1 and nxt.frame_idx == cur.frame_idx + 1:
                r1 = abs(cur.f0_hz - prev_f.f0_hz) / (prev_f.f0_hz + _EPS)
                r2 = abs(nxt.f0_hz - cur.f0_hz) / (cur.f0_hz + _EPS)
                if r1 < 0.22 and r2 < 0.22:
                    local_avg = (prev_f.period_samples + cur.period_samples + nxt.period_samples) / 3.0
                    rap_diffs.append(abs(cur.period_samples - local_avg))
                    rap_periods.append(cur.period_samples)

    if jitter_diffs:
        jitter_pct = 100.0 * (sum(jitter_diffs) / len(jitter_diffs)) / (
            (sum(jitter_periods) / len(jitter_periods)) + _EPS
        )
    else:
        jitter_pct = 0.0

    if rap_diffs:
        rap_jitter_pct = 100.0 * (sum(rap_diffs) / len(rap_diffs)) / (
            (sum(rap_periods) / len(rap_periods)) + _EPS
        )
    else:
        rap_jitter_pct = jitter_pct * 0.65

    valid_shimmer = [f.shimmer_rel for f in voiced if f.shimmer_valid]
    shimmer_pct = (100.0 * sum(valid_shimmer) / len(valid_shimmer)) if valid_shimmer else 0.0
    return (jitter_pct, rap_jitter_pct, shimmer_pct, f0_mean, f0_cv, hnr_mean, hnr_std)


def _segment_synthetic_score(
    rap_jitter_pct: float, shimmer_pct: float, hnr_mean_db: float, hnr_std_db: float
) -> float:
    low_rap = clamp((0.24 - rap_jitter_pct) / 0.18, 0.0, 1.0)
    low_shimmer = clamp((1.8 - shimmer_pct) / 1.3, 0.0, 1.0)
    high_hnr = clamp((hnr_mean_db - 20.5) / 8.0, 0.0, 1.0)
    flat_hnr = clamp((1.8 - hnr_std_db) / 1.4, 0.0, 1.0) if hnr_mean_db > 18.0 else 0.0
    return clamp(0.35 * low_rap + 0.35 * low_shimmer + 0.22 * high_hnr + 0.08 * flat_hnr, 0.0, 1.0)


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = int(rust_round((len(s) - 1) * clamp(p, 0.0, 1.0)))
    return s[min(idx, len(s) - 1)]


def _spectral_flatness(power_band: list[float]) -> float:
    n = len(power_band)
    if n == 0:
        return 0.0
    arith = sum(power_band) / n
    if arith <= _EPS:
        return 0.0
    log_fn = math.log
    log_mean = sum(log_fn(p + _EPS) for p in power_band) / n
    return clamp(math.exp(log_mean) / (arith + _EPS), 0.0, 1.0)


def extract_voice_features(samples: Sequence[float], sample_rate: int) -> VoiceFeatures:
    """Extracts complete DSP voice forensics features from arbitrary PCM samples."""
    pcm = sanitize_and_resample_to_16k(samples, sample_rate)
    n = len(pcm)
    if n < FRAME_LEN:
        return VoiceFeatures(sample_count=n, duration_sec=n / float(TARGET_SAMPLE_RATE))

    overall_rms = math.sqrt(sum(x * x for x in pcm) / n)
    num_frames = (n - FRAME_LEN) // HOP_LEN + 1

    window = _HANN_320
    filterbank = _LINEAR_FILTERBANK
    dct_mat = _DCT_MAT_20

    # Pre-emphasized signal for LFCC extraction.
    pre = [0.0] * n
    pre[0] = pcm[0]
    alpha = PRE_EMPHASIS_ALPHA
    for i in range(1, n):
        pre[i] = pcm[i] - alpha * pcm[i - 1]

    frame_rms = [0.0] * num_frames
    lfcc_frames: list[list[float]] = []
    log_mag_frames: list[list[float]] = []
    tele_ratios = [0.0] * num_frames
    high_ratios = [0.0] * num_frames
    upper_cut_ratios = [0.0] * num_frames
    sfm_tele_vec = [0.0] * num_frames
    sfm_high_vec = [0.0] * num_frames
    brill_wb_pow: list[tuple[float, float, float, float]] = []
    brill_nb_pow: list[tuple[float, float]] = []

    # Bin indices for 16 kHz / 512 FFT (31.25 Hz per bin).
    bin_100, bin_300, bin_3400 = 3, 10, 109
    bin_4000, bin_5500, bin_6000, bin_8000 = 128, 176, 192, 256
    inv_fft = 1.0 / FFT_SIZE
    pad_zeros = [0j] * (FFT_SIZE - FRAME_LEN)
    sqrt_fn = math.sqrt
    log_fn = math.log

    for f_idx in range(num_frames):
        start = f_idx * HOP_LEN
        sl = pcm[start : start + FRAME_LEN]
        frame_rms[f_idx] = sqrt_fn(sum(x * x for x in sl) / FRAME_LEN)

        # Raw Hann-windowed 512-FFT.
        raw_in = [complex(x * w_i, 0.0) for x, w_i in zip(sl, window)] + pad_zeros
        spec_raw = fft_1d_complex(raw_in, inverse=False)
        pow_raw = [
            (spec_raw[k].real * spec_raw[k].real + spec_raw[k].imag * spec_raw[k].imag) * inv_fft
            for k in range(SPECTRUM_BINS)
        ]
        log_mag_frames.append([log_fn(sqrt_fn(p) + 1e-7) for p in pow_raw])

        e_all = sum(pow_raw[bin_100 : bin_8000 + 1])
        # Include 100..=3400 Hz in the telephony numerator so low-F0 male narrowband
        # cellular voices (~85-130 Hz fundamental + 2nd harmonic) are accurately recognized.
        e_tele = sum(pow_raw[bin_100 : bin_3400 + 1])
        e_high = sum(pow_raw[bin_4000 : bin_8000 + 1])
        e_40_55 = sum(pow_raw[bin_4000 : bin_5500 + 1])
        e_60_80 = sum(pow_raw[bin_6000 : bin_8000 + 1])

        tele_ratios[f_idx] = e_tele / (e_all + _EPS)
        high_ratios[f_idx] = e_high / (e_all + _EPS)
        upper_cut_ratios[f_idx] = e_60_80 / (e_40_55 + e_60_80 + _EPS)
        sfm_tele_vec[f_idx] = _spectral_flatness(pow_raw[bin_300 : bin_3400 + 1])
        sfm_high_vec[f_idx] = _spectral_flatness(pow_raw[bin_4000 : bin_8000 + 1])

        # 2.5-4.0 kHz (4 x 375 Hz sub-bands) & 2.5-3.4 kHz (lower/upper 312.5 Hz sub-bands)
        # mean linear powers for 3-frame temporally smoothed brilliance spectral-tilt analysis.
        brill_wb_pow.append(
            (
                sum(pow_raw[80:92]) / 12.0,
                sum(pow_raw[92:104]) / 12.0,
                sum(pow_raw[104:116]) / 12.0,
                sum(pow_raw[116:128]) / 12.0,
            )
        )
        brill_nb_pow.append(
            (
                sum(pow_raw[80:90]) / 10.0,
                sum(pow_raw[100:110]) / 10.0,
            )
        )

        # Pre-emphasized Hann-windowed 512-FFT for 20-band LFCC.
        pre_sl = pre[start : start + FRAME_LEN]
        pre_in = [complex(x * w_i, 0.0) for x, w_i in zip(pre_sl, window)] + pad_zeros
        spec_pre = fft_1d_complex(pre_in, inverse=False)
        pow_pre = [
            (spec_pre[k].real * spec_pre[k].real + spec_pre[k].imag * spec_pre[k].imag) * inv_fft
            for k in range(SPECTRUM_BINS)
        ]

        log_fb = [
            log_fn(sum(pow_pre[k] * w for k, w in weights) + 1e-10)
            for weights in filterbank
        ]
        coeffs = [
            sum(lf * dm for lf, dm in zip(log_fb, dct_row))
            for dct_row in dct_mat
        ]
        lfcc_frames.append(coeffs)

    peak_rms = max(frame_rms) if frame_rms else 0.0
    active_thresh = max(0.08 * peak_rms, 0.004)
    is_active = [r >= active_thresh for r in frame_rms]
    active_indices = [i for i, a in enumerate(is_active) if a]
    active_frames = len(active_indices)

    lfcc_means = [0.0] * NUM_LFCC_COEFFS
    if active_frames > 0:
        for idx in active_indices:
            frame_c = lfcc_frames[idx]
            for q in range(NUM_LFCC_COEFFS):
                lfcc_means[q] += frame_c[q]
        for q in range(NUM_LFCC_COEFFS):
            lfcc_means[q] /= active_frames

    static_lfcc_var_acc = 0.0
    if active_frames >= 2:
        for q in range(1, 13):
            mq = lfcc_means[q]
            static_lfcc_var_acc += (
                sum((lfcc_frames[idx][q] - mq) ** 2 for idx in active_indices) / active_frames
            )
        static_lfcc_var_acc /= 12.0

    delta_frames: list[list[float]] = []
    for t in range(1, max(1, num_frames - 1)):
        if is_active[t - 1] and is_active[t] and is_active[t + 1]:
            f_prev = lfcc_frames[t - 1]
            f_next = lfcc_frames[t + 1]
            delta_frames.append([0.5 * (f_next[q] - f_prev[q]) for q in range(NUM_LFCC_COEFFS)])

    if len(delta_frames) >= 2:
        m = float(len(delta_frames))
        core_var = 0.0
        for q in range(1, 13):
            md = sum(d[q] for d in delta_frames) / m
            core_var += sum((d[q] - md) ** 2 for d in delta_frames) / m
        delta_lfcc_var = core_var / 12.0

        hi_var = 0.0
        for q in range(10, NUM_LFCC_COEFFS):
            md = sum(d[q] for d in delta_frames) / m
            hi_var += sum((d[q] - md) ** 2 for d in delta_frames) / m
        high_order_delta_lfcc_var = hi_var / (NUM_LFCC_COEFFS - 10)
    else:
        delta_lfcc_var = 0.0
        high_order_delta_lfcc_var = 0.0

    if active_frames > 0:
        af = float(active_frames)
        telephony_band_ratio = sum(tele_ratios[i] for i in active_indices) / af
        high_band_ratio = sum(high_ratios[i] for i in active_indices) / af
        upper_cutoff_ratio = sum(upper_cut_ratios[i] for i in active_indices) / af
        spectral_flatness_tele = sum(sfm_tele_vec[i] for i in active_indices) / af
        spectral_flatness_high = sum(sfm_high_vec[i] for i in active_indices) / af
        sfm_t_var = sum((sfm_tele_vec[i] - spectral_flatness_tele) ** 2 for i in active_indices) / af
        spectral_flatness_std = math.sqrt(sfm_t_var)
    else:
        telephony_band_ratio = high_band_ratio = upper_cutoff_ratio = 0.0
        spectral_flatness_tele = spectral_flatness_high = spectral_flatness_std = 0.0

    is_narrowband_telephony = high_band_ratio < 0.015 and telephony_band_ratio > 0.80

    # Autocorrelation F0 pitch contour, jitter, RAP, shimmer, & HNR.
    pitch_frames: list[_PitchFrame] = []
    for f_idx, active in enumerate(is_active):
        if not active:
            pitch_frames.append(_PitchFrame(f_idx, False, 0.0, 0.0, 0.0, 0.0, False))
            continue
        start = f_idx * HOP_LEN
        end = min(start + PITCH_WIN_LEN, n)
        seg_start = (n - PITCH_WIN_LEN) if (end - start < PITCH_WIN_LEN and n >= PITCH_WIN_LEN) else start
        pitch_frames.append(_analyze_pitch_frame(f_idx, pcm[seg_start:end]))

    voiced_frames = sum(1 for f in pitch_frames if f.voiced)
    jitter_pct, rap_jitter_pct, shimmer_pct, f0_mean_hz, f0_cv, hnr_mean_db, hnr_std_db = (
        _summarize_pitch_frames(pitch_frames)
    )

    # Interior digital-zero silence gate vs natural room-tone pauses.
    interior_digital_zero_frames = 0
    abrupt_gate_transitions = 0
    natural_room_tone_frames = 0
    if active_indices:
        first_act, last_act = active_indices[0], active_indices[-1]
        for r in frame_rms[first_act : last_act + 1]:
            if r < DIGITAL_ZERO_RMS_THRESHOLD:
                interior_digital_zero_frames += 1
            elif 1e-4 <= r < active_thresh:
                natural_room_tone_frames += 1
        for t in range(first_act, last_act):
            r0, r1 = frame_rms[t], frame_rms[t + 1]
            if max(r0, r1) >= 0.0178 and min(r0, r1) < ABRUPT_GATE_RMS_THRESHOLD:
                abrupt_gate_transitions += 1

    # Splice / noise-floor discontinuity & half-split regime consistency.
    noise_floor_jump_db = _compute_noise_floor_jump_db(frame_rms, active_thresh)
    max_spectral_flux_zscore = _compute_max_spectral_flux_zscore(log_mag_frames, is_active)
    max_waveform_jump_ratio = _compute_max_waveform_jump_ratio(pcm)
    half_regime_shift, worst_half_synthetic_score, best_half_synthetic_score = (
        _compute_half_consistency(pitch_frames, high_ratios, frame_rms, is_active, active_thresh)
    )

    # Modern Neural Codec & Vocoder Forensics (ElevenLabs / RVQ / HiFi-GAN / BigVGAN).
    brilliance_tilt_std = _compute_brilliance_tilt_std(
        brill_wb_pow, brill_nb_pow, is_active, is_narrowband_telephony
    )
    vocoder_frame_periodicity = _compute_vocoder_frame_periodicity(pre, f0_mean_hz)
    codec_periodicity_score = compute_codec_periodicity_score(
        brilliance_tilt_std, vocoder_frame_periodicity, is_narrowband_telephony, active_frames
    )

    return VoiceFeatures(
        sample_count=n,
        duration_sec=n / float(TARGET_SAMPLE_RATE),
        num_frames=num_frames,
        active_frames=active_frames,
        voiced_frames=voiced_frames,
        overall_rms=overall_rms,
        lfcc_means=lfcc_means,
        delta_lfcc_var=delta_lfcc_var,
        static_lfcc_var=static_lfcc_var_acc,
        high_order_delta_lfcc_var=high_order_delta_lfcc_var,
        telephony_band_ratio=telephony_band_ratio,
        high_band_ratio=high_band_ratio,
        upper_cutoff_ratio=upper_cutoff_ratio,
        is_narrowband_telephony=is_narrowband_telephony,
        spectral_flatness_tele=spectral_flatness_tele,
        spectral_flatness_high=spectral_flatness_high,
        spectral_flatness_std=spectral_flatness_std,
        f0_mean_hz=f0_mean_hz,
        f0_cv=f0_cv,
        jitter_pct=jitter_pct,
        rap_jitter_pct=rap_jitter_pct,
        shimmer_pct=shimmer_pct,
        hnr_mean_db=hnr_mean_db,
        hnr_std_db=hnr_std_db,
        interior_digital_zero_frames=interior_digital_zero_frames,
        abrupt_gate_transitions=abrupt_gate_transitions,
        natural_room_tone_frames=natural_room_tone_frames,
        noise_floor_jump_db=noise_floor_jump_db,
        max_spectral_flux_zscore=max_spectral_flux_zscore,
        max_waveform_jump_ratio=max_waveform_jump_ratio,
        half_regime_shift=half_regime_shift,
        worst_half_synthetic_score=worst_half_synthetic_score,
        best_half_synthetic_score=best_half_synthetic_score,
        brilliance_tilt_std=brilliance_tilt_std,
        vocoder_frame_periodicity=vocoder_frame_periodicity,
        codec_periodicity_score=codec_periodicity_score,
    )


def _compute_noise_floor_jump_db(frame_rms: list[float], active_thresh: float) -> float:
    macro = 25
    if len(frame_rms) < macro * 2:
        return 0.0
    window_floors_db: list[float] = []
    start = 0
    while start + macro <= len(frame_rms):
        win = frame_rms[start : start + macro]
        has_speech = any(r >= active_thresh for r in win)
        quiet = [r for r in win if r < active_thresh]
        if has_speech and len(quiet) >= 2:
            window_floors_db.append(20.0 * math.log10(max(_percentile(quiet, 0.20), 1e-5)))
        elif not has_speech:
            window_floors_db.append(20.0 * math.log10(max(_percentile(win, 0.50), 1e-5)))
        start += macro
    max_jump = 0.0
    for i in range(len(window_floors_db) - 1):
        jump = abs(window_floors_db[i + 1] - window_floors_db[i])
        if jump > max_jump:
            max_jump = jump
    return max_jump


def _compute_max_spectral_flux_zscore(
    log_mag_frames: list[list[float]], is_active: list[bool]
) -> float:
    if len(log_mag_frames) < 6:
        return 0.0
    fluxes: list[float] = []
    denom = float(SPECTRUM_BINS - 3)
    for t in range(1, len(log_mag_frames)):
        if is_active[t] and is_active[t - 1]:
            cur = log_mag_frames[t]
            prv = log_mag_frames[t - 1]
            s = sum((a - b) * (a - b) for a, b in zip(cur[3:], prv[3:]))
            fluxes.append(math.sqrt(s / denom))
    if len(fluxes) < 5:
        return 0.0
    med = _percentile(fluxes, 0.50)
    mad = _percentile([abs(v - med) for v in fluxes], 0.50)
    sigma = max(mad * 1.4826, 0.05)
    return max(0.0, (max(fluxes) - med) / sigma)


def _compute_max_waveform_jump_ratio(pcm: list[float]) -> float:
    n = len(pcm)
    if n < 320:
        return 0.0
    prefix_sq = [0.0] * (n + 1)
    acc = 0.0
    for i, x in enumerate(pcm):
        acc += x * x
        prefix_sq[i + 1] = acc

    max_ratio = 0.0
    for i in range(80, n - 80):
        step = abs(pcm[i] - pcm[i - 1])
        if step < 0.14:
            continue
        prev_step = abs(pcm[i - 1] - pcm[i - 2])
        next_step = abs(pcm[i + 1] - pcm[i])
        if prev_step > 0.35 * step or next_step > 0.35 * step:
            continue
        local_rms = math.sqrt((prefix_sq[i + 80] - prefix_sq[i - 80]) / 160.0)
        if local_rms >= 0.015:
            ratio = step / local_rms
            if ratio > max_ratio:
                max_ratio = ratio
    return max_ratio


def _compute_half_consistency(
    pitch_frames: list[_PitchFrame],
    high_ratios: list[float],
    frame_rms: list[float],
    is_active: list[bool],
    active_thresh: float,
) -> tuple[float, float, float]:
    n = len(pitch_frames)
    if n < 24:
        return (0.0, 0.0, 0.0)
    mid = n // 2
    h1_voiced = sum(1 for f in pitch_frames[:mid] if f.voiced)
    h2_voiced = sum(1 for f in pitch_frames[mid:] if f.voiced)
    if h1_voiced < 4 or h2_voiced < 4:
        return (0.0, 0.0, 0.0)

    _, rap1, shim1, _, _, hnr1, hnr_std1 = _summarize_pitch_frames(pitch_frames[:mid])
    _, rap2, shim2, _, _, hnr2, hnr_std2 = _summarize_pitch_frames(pitch_frames[mid:])

    s1 = _segment_synthetic_score(rap1, shim1, hnr1, hnr_std1)
    s2 = _segment_synthetic_score(rap2, shim2, hnr2, hnr_std2)
    worst = max(s1, s2)
    best = min(s1, s2)

    hnr_diff_score = clamp((abs(hnr1 - hnr2) - 5.0) / 8.0, 0.0, 1.0)
    shim_ratio = (max(shim1, shim2) + 0.15) / (min(shim1, shim2) + 0.15)
    shim_shift_score = clamp((shim_ratio - 2.2) / 2.5, 0.0, 1.0)
    rap_ratio = (max(rap1, rap2) + 0.04) / (min(rap1, rap2) + 0.04)
    rap_shift_score = clamp((rap_ratio - 2.5) / 3.0, 0.0, 1.0)

    def mean_hb(lo: int, hi: int) -> float:
        vals = [high_ratios[i] for i in range(lo, hi) if is_active[i]]
        return (sum(vals) / len(vals)) if vals else 0.0

    hb1 = mean_hb(0, mid)
    hb2 = mean_hb(mid, n)
    hb_db_diff = abs(10.0 * math.log10(hb1 + 1e-6) - 10.0 * math.log10(hb2 + 1e-6))
    hb_shift_score = clamp((hb_db_diff - 7.5) / 10.0, 0.0, 1.0)

    def half_floor(lo: int, hi: int) -> float | None:
        q = [max(frame_rms[i], 1e-5) for i in range(lo, hi) if frame_rms[i] < active_thresh]
        return (20.0 * math.log10(_percentile(q, 0.25))) if len(q) >= 2 else None

    f1 = half_floor(0, mid)
    f2 = half_floor(mid, n)
    floor_shift_score = (
        clamp((abs(f1 - f2) - 10.0) / 15.0, 0.0, 1.0) if (f1 is not None and f2 is not None) else 0.0
    )

    prosody_hnr_shift = clamp(
        0.40 * hnr_diff_score + 0.35 * shim_shift_score + 0.25 * rap_shift_score, 0.0, 1.0
    )
    combined_shift = clamp(
        0.30 * hnr_diff_score
        + 0.25 * shim_shift_score
        + 0.20 * rap_shift_score
        + 0.15 * hb_shift_score
        + 0.10 * floor_shift_score,
        0.0,
        1.0,
    )
    return (max(prosody_hnr_shift, combined_shift), worst, best)


def _compute_brilliance_tilt_std(
    brill_wb_pow: list[tuple[float, float, float, float]],
    brill_nb_pow: list[tuple[float, float]],
    is_active: list[bool],
    is_narrowband_telephony: bool,
) -> float:
    n = len(is_active)
    if n < 5:
        return 0.0
    tilts: list[float] = []
    log10 = math.log10
    for t in range(1, n - 1):
        if not (is_active[t - 1] and is_active[t] and is_active[t + 1]):
            continue
        if is_narrowband_telephony:
            p0 = (brill_nb_pow[t - 1][0] + brill_nb_pow[t][0] + brill_nb_pow[t + 1][0]) / 3.0
            p2 = (brill_nb_pow[t - 1][1] + brill_nb_pow[t][1] + brill_nb_pow[t + 1][1]) / 3.0
            n0 = 10.0 * log10(p0 + _EPS)
            n2 = 10.0 * log10(p2 + _EPS)
            tilts.append((n2 - n0) / 0.625)
        else:
            p_prev = brill_wb_pow[t - 1]
            p_cur = brill_wb_pow[t]
            p_nxt = brill_wb_pow[t + 1]
            db0 = 10.0 * log10((p_prev[0] + p_cur[0] + p_nxt[0]) / 3.0 + _EPS)
            db1 = 10.0 * log10((p_prev[1] + p_cur[1] + p_nxt[1]) / 3.0 + _EPS)
            db2 = 10.0 * log10((p_prev[2] + p_cur[2] + p_nxt[2]) / 3.0 + _EPS)
            db3 = 10.0 * log10((p_prev[3] + p_cur[3] + p_nxt[3]) / 3.0 + _EPS)
            tilts.append((-1.5 * db0 - 0.5 * db1 + 0.5 * db2 + 1.5 * db3) / 1.875)
    if len(tilts) < 4:
        return 0.0
    m = float(len(tilts))
    mean_t = sum(tilts) / m
    var_t = sum((v - mean_t) ** 2 for v in tilts) / m
    return math.sqrt(var_t)


_HANN_128: list[float] = hann_window(128)
_HANN_128_SUM: float = sum(_HANN_128)
_HANN_MOD_FFT: list[float] = hann_window(MOD_FFT_SIZE)


def _compute_vocoder_frame_periodicity(pre: list[float], f0_mean_hz: float) -> float:
    n = len(pre)
    env_win_len = 128
    if n < env_win_len:
        return 0.0
    num_env = (n - env_win_len) // MOD_HOP_SAMPLES + 1
    if num_env < 128:
        return 0.0

    env_win = _HANN_128
    win_sum = _HANN_128_SUM
    sqrt_fn = math.sqrt
    env = [0.0] * num_env
    env_peak = 0.0
    for m in range(num_env):
        s = m * MOD_HOP_SAMPLES
        w_sq = sum(w * x * x for w, x in zip(env_win, pre[s : s + env_win_len]))
        rms = sqrt_fn(w_sq / win_sum)
        if rms > env_peak:
            env_peak = rms
        env[m] = rms

    if env_peak < 1e-5:
        return 0.0
    env_thresh = max(0.20 * env_peak, 1e-4)

    log_fn = math.log
    log_env = [log_fn(r + 1e-6) for r in env]
    env_active = [r >= env_thresh for r in env]
    norm_env = [0.0] * num_env
    is_interior_act = [False] * num_env
    active_sum = 0.0
    active_cnt = 0
    for m in range(4, num_env - 4):
        if (
            env_active[m - 4]
            and env_active[m - 2]
            and env_active[m - 1]
            and env_active[m]
            and env_active[m + 2]
            and env_active[m + 4]
        ):
            val = clamp(log_env[m] - log_env[m - 1], -0.5, 0.5)
            norm_env[m] = val
            is_interior_act[m] = True
            active_sum += val
            active_cnt += 1
    if active_cnt < 64:
        return 0.0
    mean_act = active_sum / active_cnt
    for m in range(num_env):
        if is_interior_act[m]:
            norm_env[m] -= mean_act

    mod_bins = MOD_FFT_SIZE // 2 + 1
    power = [0.0] * mod_bins
    seg_count = 0

    if num_env <= MOD_FFT_SIZE:
        win = hann_window(num_env)
        fft_in = [complex(norm_env[i] * win[i], 0.0) for i in range(num_env)] + [0j] * (
            MOD_FFT_SIZE - num_env
        )
        spec = fft_1d_complex(fft_in, inverse=False)
        for k in range(mod_bins):
            c = spec[k]
            power[k] = c.real * c.real + c.imag * c.imag
        seg_count = 1
    else:
        win = _HANN_MOD_FFT
        step = MOD_FFT_SIZE // 2
        start = 0
        while start + MOD_FFT_SIZE <= num_env:
            seg = norm_env[start : start + MOD_FFT_SIZE]
            fft_in = [complex(x * w, 0.0) for x, w in zip(seg, win)]
            spec = fft_1d_complex(fft_in, inverse=False)
            for k in range(mod_bins):
                c = spec[k]
                power[k] += c.real * c.real + c.imag * c.imag
            seg_count += 1
            start += step

    if seg_count == 0:
        return 0.0
    inv_seg = 1.0 / seg_count
    power = [p * inv_seg for p in power]

    bin_hz = (TARGET_SAMPLE_RATE / float(MOD_HOP_SAMPLES)) / float(MOD_FFT_SIZE)
    mod_bin_lo = 46
    mod_bin_hi = 128
    f0_guard = max(0.06 * f0_mean_hz, 5.0)

    def in_f0_guard(freq: float) -> bool:
        return f0_mean_hz > 0.0 and (
            abs(freq - f0_mean_hz) <= f0_guard or abs(freq - 2.0 * f0_mean_hz) <= f0_guard
        )

    max_prom = 0.0
    for k in range(mod_bin_lo, mod_bin_hi + 1):
        freq = k * bin_hz
        if in_f0_guard(freq):
            continue
        neighbors: list[float] = []
        for j in range(k - 12, k - 3):
            if not in_f0_guard(j * bin_hz):
                neighbors.append(power[j])
        for j in range(k + 4, k + 13):
            if not in_f0_guard(j * bin_hz):
                neighbors.append(power[j])
        if len(neighbors) < 4:
            continue
        bg_med = _percentile(neighbors, 0.50)
        if bg_med > _EPS:
            peak_e = 0.5 * power[k - 1] + power[k] + 0.5 * power[k + 1]
            prom = peak_e / (1.25 * bg_med)
            if prom > max_prom:
                max_prom = prom

    return max_prom


def compute_codec_periodicity_score(
    brilliance_tilt_std: float,
    vocoder_frame_periodicity: float,
    is_narrowband_telephony: bool,
    active_frames: int,
) -> float:
    """Fuses vocoder frame periodicity and brilliance spectral-tilt uniformity into `[0.0, 1.0]`."""
    if active_frames < 4:
        return 0.0
    frame_mod_score = clamp((vocoder_frame_periodicity - 13.5) / 20.0, 0.0, 1.0)
    if is_narrowband_telephony:
        tilt_unif_score = clamp((3.65 - brilliance_tilt_std) / 1.95, 0.0, 1.0)
    else:
        tilt_unif_score = clamp((2.20 - brilliance_tilt_std) / 1.25, 0.0, 1.0)
    fused = clamp(0.55 * frame_mod_score + 0.45 * tilt_unif_score, 0.0, 1.0)
    return clamp(max(fused, 0.92 * frame_mod_score), 0.0, 1.0)


# ===========================================================================
# PART 3: Logistic Voice Deepfake Classifier (mirroring `classifier.rs`)
# ===========================================================================

VOICE_DECISION_THRESHOLD: float = 0.50
VOICE_HIGH_RISK_THRESHOLD: float = 0.80
VOICE_CAUTION_THRESHOLD: float = 0.35

MIN_SPEECH_RMS: float = 1e-4
MIN_ACTIVE_FRAMES: int = 4
MIN_VOICED_RATIO: float = 0.08


@dataclass(frozen=True)
class VoiceClassifierWeights:
    """Compact deterministic logistic fusion weights (< 128 bytes total)."""

    bias: float = -3.05
    w_lfcc: float = 1.85
    w_cutoff: float = 1.25
    w_prosody: float = 3.35
    w_hnr: float = 1.50
    w_silence: float = 1.45
    w_splice: float = 1.80
    w_splice_hinge: float = 6.20
    w_silence_hinge: float = 4.80
    w_codec: float = 3.10
    w_codec_hinge: float = 3.80


DEFAULT_VOICE_WEIGHTS: VoiceClassifierWeights = VoiceClassifierWeights()
_SIGNAL_DISPLAY_WEIGHTS: tuple[float, ...] = (0.18, 0.12, 0.24, 0.14, 0.09, 0.09, 0.14)


def sigmoid(z: float) -> float:
    """Overflow-safe logistic sigmoid `1 / (1 + exp(-z))`."""
    if not math.isfinite(z):
        return 0.0
    return 1.0 / (1.0 + math.exp(-clamp(z, -40.0, 40.0)))


def _compute_organic_prosody_evidence(f: VoiceFeatures) -> float:
    jitter_ok = clamp((f.rap_jitter_pct - 0.16) / 0.20, 0.0, 1.0)
    shimmer_ok = clamp((f.shimmer_pct - 1.35) / 1.40, 0.0, 1.0)
    hnr_ok = clamp((23.5 - f.hnr_mean_db) / 4.5, 0.0, 1.0)
    breath_gate = 0.30 + 0.70 * jitter_ok
    return clamp(0.45 * jitter_ok + (0.35 * shimmer_ok + 0.20 * hnr_ok) * breath_gate, 0.0, 1.0)


def compute_voice_signals(f: VoiceFeatures) -> list[DetectionSignal]:
    """Computes the 7 normalized forensic signal scores (`[0.0, 1.0]`) from `VoiceFeatures`."""
    organic_evidence = _compute_organic_prosody_evidence(f)

    # 1. LFCC temporal dynamics.
    low_delta = clamp((0.11 - f.delta_lfcc_var) / 0.095, 0.0, 1.0)
    low_static = clamp((0.45 - f.static_lfcc_var) / 0.38, 0.0, 1.0)
    low_hi_delta = clamp((0.06 - f.high_order_delta_lfcc_var) / 0.05, 0.0, 1.0)
    if f.is_narrowband_telephony:
        s_lfcc = clamp(0.65 * low_delta + 0.35 * low_static, 0.0, 1.0)
    else:
        s_lfcc = clamp(0.55 * low_delta + 0.25 * low_static + 0.20 * low_hi_delta, 0.0, 1.0)

    # 2. Telephony-aware spectral cutoff & flatness.
    if f.is_narrowband_telephony:
        synth_tele_factor = clamp(1.0 - organic_evidence, 0.0, 1.0)
        flatness_rigidity = clamp((0.035 - f.spectral_flatness_std) / 0.03, 0.0, 1.0)
        s_cutoff = clamp(synth_tele_factor * (0.75 + 0.25 * flatness_rigidity), 0.0, 1.0)
    else:
        brickwall_6k = (
            clamp((0.08 - f.upper_cutoff_ratio) / 0.075, 0.0, 1.0)
            if f.high_band_ratio >= 0.015
            else 0.0
        )
        rigid_sfm = clamp((0.03 - f.spectral_flatness_std) / 0.025, 0.0, 1.0)
        tonal_buzz = clamp((0.04 - f.spectral_flatness_tele) / 0.035, 0.0, 1.0)
        combined = clamp(0.45 * brickwall_6k + 0.35 * rigid_sfm + 0.20 * tonal_buzz, 0.0, 1.0)
        s_cutoff = clamp(combined * (1.0 - 0.55 * organic_evidence), 0.0, 1.0)

    # 3. Micro-prosody F0 jitter & cycle shimmer (elderly/hoarse high jitter/shimmer -> 0.0).
    low_rap = clamp((0.235 - f.rap_jitter_pct) / 0.175, 0.0, 1.0)
    low_jitter = clamp((0.30 - f.jitter_pct) / 0.22, 0.0, 1.0)
    low_shimmer = clamp((1.75 - f.shimmer_pct) / 1.25, 0.0, 1.0)
    locked_f0 = clamp((0.014 - f.f0_cv) / 0.012, 0.0, 1.0) if f.rap_jitter_pct < 0.24 else 0.0
    base_prosody = clamp(
        0.38 * low_rap + 0.12 * low_jitter + 0.38 * low_shimmer + 0.12 * locked_f0, 0.0, 1.0
    )
    s_prosody = clamp(max(base_prosody, 0.90 * low_rap), 0.0, 1.0)

    # 4. Harmonic-to-Noise Ratio (HNR).
    high_hnr = clamp((f.hnr_mean_db - 20.8) / 7.5, 0.0, 1.0)
    uniform_hnr = clamp((1.8 - f.hnr_std_db) / 1.4, 0.0, 1.0) if f.hnr_mean_db > 19.0 else 0.0
    s_hnr = clamp(0.75 * high_hnr + 0.25 * uniform_hnr, 0.0, 1.0)

    # 5. Synthetic -90 dBFS digital-zero silence gate vs natural room-tone pauses.
    if f.interior_digital_zero_frames >= 2:
        count_term = clamp(f.interior_digital_zero_frames / 4.0, 0.5, 1.0)
        cliff_term = 1.0 if f.abrupt_gate_transitions >= 1 else 0.72
        room_tone_ratio = f.natural_room_tone_frames / (
            f.natural_room_tone_frames + f.interior_digital_zero_frames + 1e-6
        )
        purity_factor = clamp(1.0 - 0.35 * room_tone_ratio, 0.65, 1.0)
        s_silence = clamp(count_term * cliff_term * purity_factor, 0.0, 1.0)
    elif f.abrupt_gate_transitions >= 2 and f.natural_room_tone_frames == 0:
        s_silence = 0.80
    else:
        s_silence = 0.0

    # 6. Splice / noise-floor discontinuity & half-authentic/half-cloned detection.
    floor_jump_score = clamp((f.noise_floor_jump_db - 11.5) / 14.0, 0.0, 1.0)
    flux_spike_score = clamp((f.max_spectral_flux_zscore - 4.2) / 4.0, 0.0, 1.0)
    waveform_tear_score = clamp((f.max_waveform_jump_ratio - 4.5) / 3.5, 0.0, 1.0)

    if f.worst_half_synthetic_score >= 0.52 and f.half_regime_shift >= 0.35:
        gap = max(0.0, f.worst_half_synthetic_score - f.best_half_synthetic_score)
        gap_boost = clamp((gap - 0.25) / 0.35, 0.0, 1.0)
        half_splice = clamp(
            0.35 * f.half_regime_shift + 0.40 * f.worst_half_synthetic_score + 0.25 * gap_boost,
            0.0,
            1.0,
        )
    else:
        half_splice = 0.0

    seam_plus_regime = (
        clamp(0.45 * flux_spike_score + 0.55 * f.half_regime_shift, 0.0, 1.0)
        if (flux_spike_score >= 0.65 and f.half_regime_shift >= 0.65)
        else 0.0
    )
    raw_seam = clamp(
        0.45 * floor_jump_score + 0.30 * flux_spike_score + 0.25 * waveform_tear_score, 0.0, 1.0
    )
    combo_floor = (
        0.88
        if (floor_jump_score >= 0.70 and (flux_spike_score >= 0.40 or waveform_tear_score >= 0.40))
        else 0.0
    )
    s_splice = clamp(max(half_splice, seam_plus_regime, raw_seam, combo_floor), 0.0, 1.0)

    # 7. Neural codec & vocoder frame-periodicity + brilliance tilt uniformity.
    s_codec = clamp(f.codec_periodicity_score * (1.0 - 0.55 * organic_evidence), 0.0, 1.0)

    return [
        DetectionSignal.new(
            "lfcc_temporal_dynamics",
            "spectral_cepstral",
            s_lfcc,
            _SIGNAL_DISPLAY_WEIGHTS[0],
            f"delta_lfcc_var={f.delta_lfcc_var:.4f}, static_lfcc_var={f.static_lfcc_var:.4f}, hi_delta_var={f.high_order_delta_lfcc_var:.4f}",
        ),
        DetectionSignal.new(
            "telephony_aware_spectral_cutoff",
            "spectral_band",
            s_cutoff,
            _SIGNAL_DISPLAY_WEIGHTS[1],
            f"narrowband={str(f.is_narrowband_telephony).lower()}, high_band_ratio={f.high_band_ratio:.4f}, upper_cut={f.upper_cutoff_ratio:.4f}, organic_prosody={organic_evidence:.2f}",
        ),
        DetectionSignal.new(
            "micro_prosody_jitter_shimmer",
            "prosody",
            s_prosody,
            _SIGNAL_DISPLAY_WEIGHTS[2],
            f"f0={f.f0_mean_hz:.1f}Hz(cv={f.f0_cv:.3f}), jitter={f.jitter_pct:.3f}%, rap={f.rap_jitter_pct:.3f}%, shimmer={f.shimmer_pct:.2f}%",
        ),
        DetectionSignal.new(
            "harmonic_to_noise_ratio",
            "harmonicity",
            s_hnr,
            _SIGNAL_DISPLAY_WEIGHTS[3],
            f"hnr_mean={f.hnr_mean_db:.2f}dB, hnr_std={f.hnr_std_db:.2f}dB",
        ),
        DetectionSignal.new(
            "digital_silence_gate",
            "silence_forensics",
            s_silence,
            _SIGNAL_DISPLAY_WEIGHTS[4],
            f"digital_zero_frames={f.interior_digital_zero_frames}, abrupt_gates={f.abrupt_gate_transitions}, room_tone_frames={f.natural_room_tone_frames}",
        ),
        DetectionSignal.new(
            "splice_discontinuity",
            "tampering",
            s_splice,
            _SIGNAL_DISPLAY_WEIGHTS[5],
            f"floor_jump={f.noise_floor_jump_db:.1f}dB, flux_z={f.max_spectral_flux_zscore:.2f}, tear={f.max_waveform_jump_ratio:.2f}, half_shift={f.half_regime_shift:.2f}, worst_half={f.worst_half_synthetic_score:.2f}",
        ),
        DetectionSignal.new(
            "neural_codec_periodicity",
            "vocoder_forensics",
            s_codec,
            _SIGNAL_DISPLAY_WEIGHTS[6],
            f"codec_score={f.codec_periodicity_score:.3f}, frame_prom={f.vocoder_frame_periodicity:.2f}, brilliance_tilt_std={f.brilliance_tilt_std:.2f}dB/kHz",
        ),
    ]


def classify_voice_features_with_weights(
    features: VoiceFeatures,
    weights: VoiceClassifierWeights,
    elapsed_ms: float = 0.0,
) -> VoiceVerdict:
    """Classifies `VoiceFeatures` using explicit logistic weights and hinged overrides."""
    if (
        features.sample_count < FRAME_LEN * 2
        or features.overall_rms < MIN_SPEECH_RMS
        or features.active_frames < MIN_ACTIVE_FRAMES
    ):
        return VoiceVerdict(
            is_synthetic_or_scam=False,
            risk_level=RiskLevel.SAFE,
            action=InterventionAction.NONE,
            confidence=0.0,
            tier_used=DeviceTier.STANDARD,
            signals=[],
            plain_reason="Insufficient speech energy or duration for voice forensics",
            elapsed_ms=elapsed_ms,
        )

    voiced_ratio = features.voiced_frames / features.active_frames
    if features.voiced_frames < 3 or voiced_ratio < MIN_VOICED_RATIO:
        return VoiceVerdict(
            is_synthetic_or_scam=False,
            risk_level=RiskLevel.SAFE,
            action=InterventionAction.NONE,
            confidence=0.02,
            tier_used=DeviceTier.STANDARD,
            signals=[],
            plain_reason="No sustained voiced speech detected (ambient noise only)",
            elapsed_ms=elapsed_ms,
        )

    signals = compute_voice_signals(features)
    s_lfcc, s_cutoff, s_prosody, s_hnr, s_silence, s_splice, s_codec = (s.score for s in signals)

    splice_hinge = max(0.0, s_splice - 0.55)
    silence_hinge = max(0.0, s_silence - 0.65)
    codec_hinge = max(0.0, s_codec - 0.62)

    logit = (
        weights.bias
        + weights.w_lfcc * s_lfcc
        + weights.w_cutoff * s_cutoff
        + weights.w_prosody * s_prosody
        + weights.w_hnr * s_hnr
        + weights.w_silence * s_silence
        + weights.w_splice * s_splice
        + weights.w_splice_hinge * splice_hinge
        + weights.w_silence_hinge * silence_hinge
        + weights.w_codec * s_codec
        + weights.w_codec_hinge * codec_hinge
    )

    confidence = clamp(sigmoid(logit), 0.0, 1.0)
    is_synthetic_or_scam = confidence >= VOICE_DECISION_THRESHOLD
    if confidence >= VOICE_HIGH_RISK_THRESHOLD:
        risk_level = RiskLevel.HIGH_RISK_SCAM
    elif is_synthetic_or_scam:
        risk_level = RiskLevel.LIKELY_AI
    elif confidence >= VOICE_CAUTION_THRESHOLD:
        risk_level = RiskLevel.CAUTION
    else:
        risk_level = RiskLevel.SAFE

    action = InterventionAction.NOTIFY_AI_DETECTED if is_synthetic_or_scam else InterventionAction.NONE
    plain_reason = _build_plain_reason(is_synthetic_or_scam, features, signals)
    return VoiceVerdict(
        is_synthetic_or_scam=is_synthetic_or_scam,
        risk_level=risk_level,
        action=action,
        confidence=confidence,
        tier_used=DeviceTier.STANDARD,
        signals=signals,
        plain_reason=plain_reason,
        elapsed_ms=elapsed_ms,
    )


def classify_voice_features(features: VoiceFeatures) -> VoiceVerdict:
    """Classifies `VoiceFeatures` with canonical `DEFAULT_VOICE_WEIGHTS`."""
    return classify_voice_features_with_weights(features, DEFAULT_VOICE_WEIGHTS, 0.0)


def _build_plain_reason(
    flagged: bool, features: VoiceFeatures, signals: list[DetectionSignal]
) -> str:
    if not flagged:
        if features.is_narrowband_telephony:
            return "Authentic narrowband cellular voice with natural organic micro-prosody"
        return "Natural human voice characteristics detected (organic pitch, shimmer, and room tone)"

    top = sorted(
        [(s.name, s.score) for s in signals if s.score >= 0.45],
        key=lambda item: item[1],
        reverse=True,
    )
    if not top:
        return "Combined acoustic anomalies consistent with synthetic or cloned voice"

    label_map = {
        "micro_prosody_jitter_shimmer": "unnaturally smooth vocal micro-prosody",
        "lfcc_temporal_dynamics": "over-smoothed cepstral dynamics",
        "harmonic_to_noise_ratio": "hyper-periodic synthetic harmonicity",
        "telephony_aware_spectral_cutoff": "synthetic vocoder band-cutoff artifact",
        "digital_silence_gate": "synthetic digital-zero silence gating",
        "splice_discontinuity": "audio splice / noise-floor discontinuity",
        "neural_codec_periodicity": "neural codec frame-periodicity and spectral-tilt uniformity",
    }
    labels = [label_map.get(name, name) for name, _ in top[:2]]
    return f"Suspicious AI or spliced voice detected: {' and '.join(labels)}"


def analyze_voice_pcm(samples: Sequence[float], sample_rate: int) -> VoiceVerdict:
    """Primary Tier-1 Universal voice deepfake detection entry point (100% offline)."""
    t0 = time.perf_counter()
    features = extract_voice_features(samples, sample_rate)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return classify_voice_features_with_weights(features, DEFAULT_VOICE_WEIGHTS, elapsed_ms)


def decode_wav_mono_pcm(wav_bytes: bytes) -> tuple[list[float], int] | None:
    """Pure-stdlib PCM16 / IEEE float32 WAV helper for CLI & parity testing."""
    if len(wav_bytes) < 44 or wav_bytes[:4] != b"RIFF" or wav_bytes[8:12] != b"WAVE":
        return None
    pos = 12
    audio_fmt = 1
    channels = 1
    sample_rate = 16000
    bits_per_sample = 16
    data_chunk: bytes | None = None
    while pos + 8 <= len(wav_bytes):
        cid = wav_bytes[pos : pos + 4]
        csize = struct.unpack_from("<I", wav_bytes, pos + 4)[0]
        body = wav_bytes[pos + 8 : pos + 8 + csize]
        if cid == b"fmt " and len(body) >= 16:
            audio_fmt, channels, sample_rate, _, _, bits_per_sample = struct.unpack_from(
                "<HHIIHH", body, 0
            )
        elif cid == b"data":
            data_chunk = body
        pos += 8 + csize + (csize & 1)
    if data_chunk is None or channels == 0:
        return None
    samples: list[float] = []
    if audio_fmt == 1 and bits_per_sample == 16:
        frame_bytes = 2 * channels
        n_frames = len(data_chunk) // frame_bytes
        for i in range(n_frames):
            s = sum(
                struct.unpack_from("<h", data_chunk, i * frame_bytes + ch * 2)[0]
                for ch in range(channels)
            )
            samples.append(s / (channels * 32768.0))
        return (samples, sample_rate)
    if audio_fmt == 3 and bits_per_sample == 32:
        frame_bytes = 4 * channels
        n_frames = len(data_chunk) // frame_bytes
        for i in range(n_frames):
            s = sum(
                struct.unpack_from("<f", data_chunk, i * frame_bytes + ch * 4)[0]
                for ch in range(channels)
            )
            samples.append(s / channels)
        return (samples, sample_rate)
    return None
