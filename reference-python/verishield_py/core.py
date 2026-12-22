"""Core types, signal fusion, cryptographic primitives, and codecs for VeriShield.

1-to-1 educational Python 3.12 stdlib mirror of `core-rust/crates/verishield-core/src/`:
  - `types.rs`  -> `RiskLevel`, `InterventionAction`, `DeviceTier`, `DeviceCapabilities`,
                   `DetectionSignal`, all 5 Verdict dataclasses, `classify_device_tier`,
                   and `fuse_signals`.
  - `sha256.rs` -> FIPS 180-4 `sha256`, `sha256_hex`, `sha512`, `sha512_hex`,
                   RFC 2104 `hmac_sha256`, `hmac_sha256_hex`, `hex_encode`, `hex_decode`,
                   and `constant_time_eq`.
  - `base64.rs` -> Strict, no-panic RFC 4648 standard & URL-safe Base64 codecs enforcing
                   canonical trailing zero bits (RFC 4648 §3.5).
  - `json.rs`   -> Deterministic RFC 8259 JSON formatting helpers matching Rust's wire
                   output (`json_escape`, `json_f64`, `.to_json()`).

Design Invariants
-----------------
* **Zero third-party dependencies**: Pure Python 3.12 standard library only.
* **100% offline**: Zero network imports or sockets anywhere in this package.
* **Zero TTS**: Intervention actions are strictly visual + haptic notifications
  (`notify_ai_detected`) or full-screen blocking modals (`block_link_with_modal`).
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Canonical Constants (mirroring `verishield-core/src/types.rs`)
# ---------------------------------------------------------------------------

#: Canonical Stage-2 modal i18n key for the warning title.
MODAL_AI_WARNING_TITLE_KEY: str = "modal_ai_warning_title"
#: Canonical Stage-2 modal i18n key for the warning body.
MODAL_AI_WARNING_BODY_KEY: str = "modal_ai_warning_body"
#: Canonical Stage-2 modal i18n key for the phishing / scam website warning title.
MODAL_PHISHING_WARNING_TITLE_KEY: str = "modal_phishing_warning_title"
#: Canonical Stage-2 modal i18n key for the phishing / scam website warning body.
MODAL_PHISHING_WARNING_BODY_KEY: str = "modal_phishing_warning_body"
#: Canonical Stage-2 modal i18n key for the safe default action ("Take Me Back").
MODAL_TAKE_ME_BACK_KEY: str = "modal_take_me_back"
#: Canonical Stage-2 modal i18n key for the secondary action ("Acknowledge & Continue").
MODAL_ACKNOWLEDGE_CONTINUE_KEY: str = "modal_acknowledge_continue"

#: Minimum RAM (in MiB) required to enable Tier-2 Enhanced on-device AI protection.
MIN_ENHANCED_RAM_MB: int = 6144
#: Minimum battery percentage required to run Tier-2 Enhanced on-device AI protection.
MIN_ENHANCED_BATTERY_PERCENT: int = 15


# ---------------------------------------------------------------------------
# Numeric Helpers (matching Rust IEEE-754 float64 behavior exactly)
# ---------------------------------------------------------------------------


def clamp(val: float, lo: float, hi: float) -> float:
    """Clamps `val` to `[lo, hi]`, matching Rust's `f64::clamp`."""
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def rust_round(val: float) -> float:
    """Rounds halfway cases away from zero, matching Rust's `f64::round()`.

    Python's built-in `round()` uses round-half-to-even (banker's rounding),
    whereas Rust's `f64::round()` rounds 0.5 -> 1.0 and -0.5 -> -1.0. Using
    `rust_round` ensures exact numeric parity on resampling, percentiles, and
    confidence buckets.
    """
    if val >= 0.0:
        return math.floor(val + 0.5)
    return math.ceil(val - 0.5)


def linear_ramp(val: float, lo: float, hi: float) -> float:
    """Maps `val` linearly from `[lo, hi]` onto `[0.0, 1.0]`, returning 0.0 on NaN/Inf."""
    if not math.isfinite(val) or hi <= lo:
        return 0.0
    return clamp((val - lo) / (hi - lo), 0.0, 1.0)


# ---------------------------------------------------------------------------
# Deterministic RFC 8259 JSON Helpers (mirroring `verishield-core/src/json.rs`)
# ---------------------------------------------------------------------------


def json_escape(text: str) -> str:
    """Escapes `text` for inclusion inside a JSON string literal (without outer quotes)."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def json_str(text: str) -> str:
    """Formats `text` as a quoted, RFC 8259 escaped JSON string literal."""
    return f'"{json_escape(text)}"'


def json_f64(value: float) -> str:
    """Formats a float deterministically as an RFC 8259 JSON number.

    Non-finite values (`NaN`, `+inf`, `-inf`) and `-0.0` normalize to `"0.0"`,
    matching `verishield_core::json::json_f64`.
    """
    if not math.isfinite(value) or value == 0.0:
        return "0.0"
    abs_v = abs(value)
    if not (1e-6 <= abs_v < 1e15):
        return f"{value:e}"
    s = repr(float(value))
    if "." not in s and "e" not in s and "E" not in s:
        s += ".0"
    return s


def json_bool(value: bool) -> str:
    """Formats a bool as `"true"` or `"false"`."""
    return "true" if value else "false"


def json_string_array(items: Sequence[str]) -> str:
    """Formats a sequence of strings as a compact JSON array."""
    return "[" + ",".join(json_str(item) for item in items) + "]"


# ---------------------------------------------------------------------------
# Canonical Enums (mirroring `verishield-core/src/types.rs`)
# ---------------------------------------------------------------------------

_RISK_ORDER: dict[str, int] = {
    "safe": 0,
    "caution": 1,
    "likely_ai": 2,
    "verified_ai": 3,
    "high_risk_scam": 4,
}


class RiskLevel(str, Enum):
    """Canonical ordered risk classification shared across all VeriShield engines.

    Severity ordering:
      `SAFE < CAUTION < LIKELY_AI < VERIFIED_AI < HIGH_RISK_SCAM`
    """

    SAFE = "safe"
    CAUTION = "caution"
    LIKELY_AI = "likely_ai"
    VERIFIED_AI = "verified_ai"
    HIGH_RISK_SCAM = "high_risk_scam"

    def as_str(self) -> str:
        """Canonical lowercase snake_case wire representation."""
        return self.value

    def is_flagged(self) -> bool:
        """Returns True for `LIKELY_AI`, `VERIFIED_AI`, or `HIGH_RISK_SCAM`."""
        return self in (
            RiskLevel.LIKELY_AI,
            RiskLevel.VERIFIED_AI,
            RiskLevel.HIGH_RISK_SCAM,
        )

    @classmethod
    def from_str(cls, raw: str) -> RiskLevel:
        """Parses a canonical snake_case wire string into a `RiskLevel`."""
        for member in cls:
            if member.value == raw:
                return member
        raise ValueError(f"unknown RiskLevel: {raw!r}")

    def __lt__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return _RISK_ORDER[self.value] < _RISK_ORDER[other.value]
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return _RISK_ORDER[self.value] <= _RISK_ORDER[other.value]
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return _RISK_ORDER[self.value] > _RISK_ORDER[other.value]
        return NotImplemented

    def __ge__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return _RISK_ORDER[self.value] >= _RISK_ORDER[other.value]
        return NotImplemented


class InterventionAction(str, Enum):
    """Two-stage automatic background intervention action (visual + haptic only; zero TTS).

    - `NONE`: Content/call appears safe or borderline caution; no alert fired.
    - `NOTIFY_AI_DETECTED`: Stage-1 non-intrusive visual banner + tactile haptic pulse.
    - `BLOCK_LINK_WITH_MODAL`: Stage-2 physical tap interception with AI warning modal.
    - `BLOCK_PHISHING_WITH_MODAL`: Stage-2 physical tap interception with phishing/scam warning modal.
    """

    NONE = "none"
    NOTIFY_AI_DETECTED = "notify_ai_detected"
    BLOCK_LINK_WITH_MODAL = "block_link_with_modal"
    BLOCK_PHISHING_WITH_MODAL = "block_phishing_with_modal"

    def as_str(self) -> str:
        """Canonical lowercase snake_case wire representation."""
        return self.value

    @classmethod
    def from_str(cls, raw: str) -> InterventionAction:
        for member in cls:
            if member.value == raw:
                return member
        raise ValueError(f"unknown InterventionAction: {raw!r}")


class DeviceTier(str, Enum):
    """On-device inference tier determined strictly from hardware, battery, and opt-in.

    - `STANDARD` (Tier 1 Universal): Works on all devices, <6 GB RAM, zero LLM.
    - `ENHANCED` (Tier 2 Flagship): >=6144 MB RAM, NPU/FP16, >=15% battery,
      not in Low Power Mode, and user explicitly opted in.
    """

    STANDARD = "standard"
    ENHANCED = "enhanced"

    def as_str(self) -> str:
        return self.value

    @classmethod
    def from_str(cls, raw: str) -> DeviceTier:
        for member in cls:
            if member.value == raw:
                return member
        raise ValueError(f"unknown DeviceTier: {raw!r}")


# ---------------------------------------------------------------------------
# Canonical Dataclasses (mirroring `verishield-core/src/types.rs`)
# ---------------------------------------------------------------------------


@dataclass(frozen=False)
class DeviceCapabilities:
    """Hardware and runtime capabilities used for offline Tier-1 vs Tier-2 gating."""

    ram_mb: int = 4096
    cpu_cores: int = 4
    has_npu_or_fp16: bool = False
    battery_percent: int = 100
    low_power_mode: bool = False
    user_opted_in_tier2: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ram_mb": int(self.ram_mb),
            "cpu_cores": int(self.cpu_cores),
            "has_npu_or_fp16": bool(self.has_npu_or_fp16),
            "battery_percent": int(self.battery_percent),
            "low_power_mode": bool(self.low_power_mode),
            "user_opted_in_tier2": bool(self.user_opted_in_tier2),
        }

    def to_json(self) -> str:
        return (
            "{"
            f'"ram_mb":{int(self.ram_mb)},'
            f'"cpu_cores":{int(self.cpu_cores)},'
            f'"has_npu_or_fp16":{json_bool(self.has_npu_or_fp16)},'
            f'"battery_percent":{int(self.battery_percent)},'
            f'"low_power_mode":{json_bool(self.low_power_mode)},'
            f'"user_opted_in_tier2":{json_bool(self.user_opted_in_tier2)}'
            "}"
        )


@dataclass
class DetectionSignal:
    """Individual forensic or heuristic signal contributing to a fused verdict.

    `score` is clamped to `[0.0, 1.0]` and `weight` is sanitized to finite `>= 0.0`
    in `__post_init__` (and via `DetectionSignal.new`), matching `DetectionSignal::new`.
    """

    name: str
    category: str
    score: float
    weight: float
    detail: str

    def __post_init__(self) -> None:
        if math.isnan(self.score):
            self.score = 0.0
        else:
            self.score = clamp(float(self.score), 0.0, 1.0)
        if not math.isfinite(self.weight) or self.weight < 0.0:
            self.weight = 0.0
        else:
            self.weight = float(self.weight)

    @classmethod
    def new(
        cls,
        name: str,
        category: str,
        score: float,
        weight: float,
        detail: str,
    ) -> DetectionSignal:
        """Factory matching Rust's `DetectionSignal::new`."""
        return cls(name=name, category=category, score=score, weight=weight, detail=detail)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "score": self.score,
            "weight": self.weight,
            "detail": self.detail,
        }

    def to_json(self) -> str:
        return (
            "{"
            f'"name":{json_str(self.name)},'
            f'"category":{json_str(self.category)},'
            f'"score":{json_f64(self.score)},'
            f'"weight":{json_f64(self.weight)},'
            f'"detail":{json_str(self.detail)}'
            "}"
        )


def _json_signals_array(signals: Sequence[DetectionSignal]) -> str:
    return "[" + ",".join(sig.to_json() for sig in signals) + "]"


@dataclass
class MediaVerdict:
    """Verdict produced by image/frame AI-media forensics (`provenance`, `watermark`, `forensics`)."""

    is_ai_or_scam: bool
    risk_level: RiskLevel
    action: InterventionAction
    confidence: float
    signals: list[DetectionSignal] = field(default_factory=list)
    plain_reason: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_ai_or_scam": self.is_ai_or_scam,
            "risk_level": self.risk_level.as_str(),
            "action": self.action.as_str(),
            "confidence": self.confidence,
            "signals": [s.to_dict() for s in self.signals],
            "plain_reason": self.plain_reason,
            "elapsed_ms": self.elapsed_ms,
        }

    def to_json(self) -> str:
        return (
            "{"
            f'"is_ai_or_scam":{json_bool(self.is_ai_or_scam)},'
            f'"risk_level":{json_str(self.risk_level.as_str())},'
            f'"action":{json_str(self.action.as_str())},'
            f'"confidence":{json_f64(self.confidence)},'
            f'"signals":{_json_signals_array(self.signals)},'
            f'"plain_reason":{json_str(self.plain_reason)},'
            f'"elapsed_ms":{json_f64(self.elapsed_ms)}'
            "}"
        )


@dataclass
class LinkInterceptDecision:
    """Stage-2 ad/link tap interception verdict (`ad_link` + `pipeline`)."""

    should_block: bool
    risk_level: RiskLevel
    action: InterventionAction
    confidence: float
    signals: list[DetectionSignal] = field(default_factory=list)
    modal_title_key: str = ""
    modal_body_key: str = ""
    plain_reason: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "should_block": self.should_block,
            "risk_level": self.risk_level.as_str(),
            "action": self.action.as_str(),
            "confidence": self.confidence,
            "signals": [s.to_dict() for s in self.signals],
            "modal_title_key": self.modal_title_key,
            "modal_body_key": self.modal_body_key,
            "plain_reason": self.plain_reason,
            "elapsed_ms": self.elapsed_ms,
        }

    def to_json(self) -> str:
        return (
            "{"
            f'"should_block":{json_bool(self.should_block)},'
            f'"risk_level":{json_str(self.risk_level.as_str())},'
            f'"action":{json_str(self.action.as_str())},'
            f'"confidence":{json_f64(self.confidence)},'
            f'"signals":{_json_signals_array(self.signals)},'
            f'"modal_title_key":{json_str(self.modal_title_key)},'
            f'"modal_body_key":{json_str(self.modal_body_key)},'
            f'"plain_reason":{json_str(self.plain_reason)},'
            f'"elapsed_ms":{json_f64(self.elapsed_ms)}'
            "}"
        )


@dataclass
class CallScreenVerdict:
    """Offline pre-ring incoming call-screening verdict (`voice_dsp.py`)."""

    should_block_or_warn: bool
    risk_level: RiskLevel
    action: InterventionAction
    confidence: float
    reasons: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "should_block_or_warn": self.should_block_or_warn,
            "risk_level": self.risk_level.as_str(),
            "action": self.action.as_str(),
            "confidence": self.confidence,
            "reasons": list(self.reasons),
            "elapsed_ms": self.elapsed_ms,
        }

    def to_json(self) -> str:
        return (
            "{"
            f'"should_block_or_warn":{json_bool(self.should_block_or_warn)},'
            f'"risk_level":{json_str(self.risk_level.as_str())},'
            f'"action":{json_str(self.action.as_str())},'
            f'"confidence":{json_f64(self.confidence)},'
            f'"reasons":{json_string_array(self.reasons)},'
            f'"elapsed_ms":{json_f64(self.elapsed_ms)}'
            "}"
        )


@dataclass
class VoiceVerdict:
    """Offline voice synthetic-speech / deepfake clone verdict (`voice_dsp.py`)."""

    is_synthetic_or_scam: bool
    risk_level: RiskLevel
    action: InterventionAction
    confidence: float
    tier_used: DeviceTier = DeviceTier.STANDARD
    signals: list[DetectionSignal] = field(default_factory=list)
    plain_reason: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_synthetic_or_scam": self.is_synthetic_or_scam,
            "risk_level": self.risk_level.as_str(),
            "action": self.action.as_str(),
            "confidence": self.confidence,
            "tier_used": self.tier_used.as_str(),
            "signals": [s.to_dict() for s in self.signals],
            "plain_reason": self.plain_reason,
            "elapsed_ms": self.elapsed_ms,
        }

    def to_json(self) -> str:
        return (
            "{"
            f'"is_synthetic_or_scam":{json_bool(self.is_synthetic_or_scam)},'
            f'"risk_level":{json_str(self.risk_level.as_str())},'
            f'"action":{json_str(self.action.as_str())},'
            f'"confidence":{json_f64(self.confidence)},'
            f'"tier_used":{json_str(self.tier_used.as_str())},'
            f'"signals":{_json_signals_array(self.signals)},'
            f'"plain_reason":{json_str(self.plain_reason)},'
            f'"elapsed_ms":{json_f64(self.elapsed_ms)}'
            "}"
        )


@dataclass
class SemanticVerdict:
    """Offline semantic scam-intent / coercion verdict (`llm_tier.py`)."""

    is_scam_intent: bool
    risk_level: RiskLevel
    confidence: float
    matched_tactics: list[str] = field(default_factory=list)
    tier_used: DeviceTier = DeviceTier.STANDARD
    fell_back_to_tier1: bool = True
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_scam_intent": self.is_scam_intent,
            "risk_level": self.risk_level.as_str(),
            "confidence": self.confidence,
            "matched_tactics": list(self.matched_tactics),
            "tier_used": self.tier_used.as_str(),
            "fell_back_to_tier1": self.fell_back_to_tier1,
            "elapsed_ms": self.elapsed_ms,
        }

    def to_json(self) -> str:
        return (
            "{"
            f'"is_scam_intent":{json_bool(self.is_scam_intent)},'
            f'"risk_level":{json_str(self.risk_level.as_str())},'
            f'"confidence":{json_f64(self.confidence)},'
            f'"matched_tactics":{json_string_array(self.matched_tactics)},'
            f'"tier_used":{json_str(self.tier_used.as_str())},'
            f'"fell_back_to_tier1":{json_bool(self.fell_back_to_tier1)},'
            f'"elapsed_ms":{json_f64(self.elapsed_ms)}'
            "}"
        )


# ---------------------------------------------------------------------------
# Device Tier Classification & NaN-Safe Signal Fusion
# ---------------------------------------------------------------------------


def classify_device_tier(caps: DeviceCapabilities) -> DeviceTier:
    """Classifies a device into `DeviceTier.ENHANCED` or `DeviceTier.STANDARD`.

    Returns `DeviceTier.ENHANCED` if and only if ALL FIVE conditions hold:
      1. `caps.ram_mb >= 6144` (6 GiB physical RAM)
      2. `caps.has_npu_or_fp16` (dedicated NPU or FP16 GPU acceleration)
      3. `caps.battery_percent >= 15`
      4. `not caps.low_power_mode`
      5. `caps.user_opted_in_tier2` (explicit opt-in)
    """
    if (
        caps.ram_mb >= MIN_ENHANCED_RAM_MB
        and caps.has_npu_or_fp16
        and caps.battery_percent >= MIN_ENHANCED_BATTERY_PERCENT
        and not caps.low_power_mode
        and caps.user_opted_in_tier2
    ):
        return DeviceTier.ENHANCED
    return DeviceTier.STANDARD


def fuse_signals(signals: Sequence[DetectionSignal]) -> float:
    """Computes a NaN-safe, overflow-safe weighted mean of signal scores in `[0.0, 1.0]`.

    Matches `verishield_core::fuse_signals`:
      - Signals with `NaN` score or non-finite / non-positive (`<= 0.0`) weight are skipped.
      - Scores are clamped to `[0.0, 1.0]` before weighting.
      - Automatically rescales weights by `max_weight` if direct summation overflows `float`.
      - Returns `0.0` if no valid positively weighted signals are present.
    """
    weighted_sum = 0.0
    total_weight = 0.0

    for sig in signals:
        if math.isnan(sig.score) or not math.isfinite(sig.weight) or sig.weight <= 0.0:
            continue
        score = clamp(sig.score, 0.0, 1.0)
        weighted_sum += score * sig.weight
        total_weight += sig.weight

    if total_weight <= 0.0:
        return 0.0

    if not math.isfinite(total_weight) or not math.isfinite(weighted_sum):
        max_weight = 0.0
        for sig in signals:
            if not math.isnan(sig.score) and math.isfinite(sig.weight) and sig.weight > 0.0:
                if sig.weight > max_weight:
                    max_weight = sig.weight
        if max_weight <= 0.0 or not math.isfinite(max_weight):
            return 0.0

        scaled_num = 0.0
        scaled_den = 0.0
        for sig in signals:
            if math.isnan(sig.score) or not math.isfinite(sig.weight) or sig.weight <= 0.0:
                continue
            w = sig.weight / max_weight
            scaled_num += clamp(sig.score, 0.0, 1.0) * w
            scaled_den += w

        if scaled_den <= 0.0 or not math.isfinite(scaled_den):
            return 0.0
        res = scaled_num / scaled_den
        return 0.0 if math.isnan(res) else clamp(res, 0.0, 1.0)

    result = weighted_sum / total_weight
    return 0.0 if math.isnan(result) else clamp(result, 0.0, 1.0)


# ---------------------------------------------------------------------------
# Cryptographic Hash & MAC Primitives (mirroring `verishield-core/src/sha256.rs`)
# ---------------------------------------------------------------------------


def sha256(data: bytes) -> bytes:
    """Computes the 32-byte FIPS 180-4 SHA-256 digest of `data`."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Computes the lowercase 64-char hex FIPS 180-4 SHA-256 digest of `data`."""
    return hashlib.sha256(data).hexdigest()


def sha512(data: bytes) -> bytes:
    """Computes the 64-byte FIPS 180-4 SHA-512 digest of `data` (used by RFC 8032 Ed25519)."""
    return hashlib.sha512(data).digest()


def sha512_hex(data: bytes) -> str:
    """Computes the lowercase 128-char hex FIPS 180-4 SHA-512 digest of `data`."""
    return hashlib.sha512(data).hexdigest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Computes the 32-byte RFC 2104 HMAC-SHA256 of `(key, data)`."""
    return _hmac.new(key, data, hashlib.sha256).digest()


def hmac_sha256_hex(key: bytes, data: bytes) -> str:
    """Computes the lowercase 64-char hex RFC 2104 HMAC-SHA256 of `(key, data)`."""
    return _hmac.new(key, data, hashlib.sha256).hexdigest()


def hex_encode(data: bytes) -> str:
    """Encodes bytes as lowercase hexadecimal."""
    return data.hex()


def hex_decode(hex_str: str) -> bytes | None:
    """Decodes an even-length hexadecimal string into bytes, returning `None` on invalid input."""
    if len(hex_str) % 2 != 0:
        return None
    try:
        # Reject whitespace accepted by Python's `bytes.fromhex` to match Rust strictly.
        if any(c not in "0123456789abcdefABCDEF" for c in hex_str):
            return None
        return bytes.fromhex(hex_str)
    except ValueError:
        return None


def constant_time_eq(a: bytes, b: bytes) -> bool:
    """Constant-time byte-sequence equality comparison (for digests, HMACs, signatures)."""
    return _hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Strict RFC 4648 Standard & URL-Safe Base64 (mirroring `verishield-core/src/base64.rs`)
# ---------------------------------------------------------------------------

_STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


class Base64Error(ValueError):
    """Error raised when decoding malformed or non-canonical Base64 input."""


def _encode_b64(data: bytes, alphabet: str, pad: bool) -> str:
    if not data:
        return ""
    out: list[str] = []
    n = len(data)
    full = (n // 3) * 3
    for i in range(0, full, 3):
        b0, b1, b2 = data[i], data[i + 1], data[i + 2]
        out.append(alphabet[b0 >> 2])
        out.append(alphabet[((b0 & 0x03) << 4) | (b1 >> 4)])
        out.append(alphabet[((b1 & 0x0F) << 2) | (b2 >> 6)])
        out.append(alphabet[b2 & 0x3F])
    rem = n - full
    if rem == 1:
        b0 = data[full]
        out.append(alphabet[b0 >> 2])
        out.append(alphabet[(b0 & 0x03) << 4])
        if pad:
            out.append("==")
    elif rem == 2:
        b0, b1 = data[full], data[full + 1]
        out.append(alphabet[b0 >> 2])
        out.append(alphabet[((b0 & 0x03) << 4) | (b1 >> 4)])
        out.append(alphabet[(b1 & 0x0F) << 2])
        if pad:
            out.append("=")
    return "".join(out)


def _decode_sextet(byte_val: int, index: int, url_safe: bool) -> int:
    if 65 <= byte_val <= 90:  # 'A'..'Z'
        return byte_val - 65
    if 97 <= byte_val <= 122:  # 'a'..'z'
        return byte_val - 97 + 26
    if 48 <= byte_val <= 57:  # '0'..'9'
        return byte_val - 48 + 52
    if not url_safe and byte_val == 43:  # '+'
        return 62
    if not url_safe and byte_val == 47:  # '/'
        return 63
    if url_safe and byte_val == 45:  # '-'
        return 62
    if url_safe and byte_val == 95:  # '_'
        return 63
    if byte_val == 61:  # '='
        raise Base64Error("invalid base64 padding")
    raise Base64Error(f"invalid base64 byte 0x{byte_val:02x} at index {index}")


def _decode_b64(text: str, url_safe: bool) -> bytes:
    raw = text.encode("utf-8")
    if not raw:
        return b""

    if raw.endswith(b"=="):
        pad_count = 2
    elif raw.endswith(b"="):
        pad_count = 1
    else:
        pad_count = 0

    if pad_count > 0 and len(raw) % 4 != 0:
        raise Base64Error("invalid base64 padding")

    data = raw[: len(raw) - pad_count]
    if not data:
        raise Base64Error("invalid base64 padding")
    if len(data) % 4 == 1:
        raise Base64Error("invalid base64 length")

    out = bytearray()
    full_groups = len(data) // 4
    for g in range(full_groups):
        base = g * 4
        v0 = _decode_sextet(data[base], base, url_safe)
        v1 = _decode_sextet(data[base + 1], base + 1, url_safe)
        v2 = _decode_sextet(data[base + 2], base + 2, url_safe)
        v3 = _decode_sextet(data[base + 3], base + 3, url_safe)
        out.append((v0 << 2) | (v1 >> 4))
        out.append(((v1 & 0x0F) << 4) | (v2 >> 2))
        out.append(((v2 & 0x03) << 6) | v3)

    tail_start = full_groups * 4
    tail = data[tail_start:]
    if len(tail) == 2:
        v0 = _decode_sextet(tail[0], tail_start, url_safe)
        v1 = _decode_sextet(tail[1], tail_start + 1, url_safe)
        if (v1 & 0x0F) != 0:
            raise Base64Error("non-zero trailing bits in final base64 quantum")
        out.append((v0 << 2) | (v1 >> 4))
    elif len(tail) == 3:
        v0 = _decode_sextet(tail[0], tail_start, url_safe)
        v1 = _decode_sextet(tail[1], tail_start + 1, url_safe)
        v2 = _decode_sextet(tail[2], tail_start + 2, url_safe)
        if (v2 & 0x03) != 0:
            raise Base64Error("non-zero trailing bits in final base64 quantum")
        out.append((v0 << 2) | (v1 >> 4))
        out.append(((v1 & 0x0F) << 4) | (v2 >> 2))
    elif len(tail) != 0:
        raise Base64Error("invalid base64 length")

    return bytes(out)


def encode_standard(data: bytes) -> str:
    """Encodes `data` using RFC 4648 §4 standard Base64 (`+`, `/`) with `=` padding."""
    return _encode_b64(data, _STD_ALPHABET, pad=True)


def encode_standard_no_pad(data: bytes) -> str:
    """Encodes `data` using RFC 4648 §4 standard Base64 (`+`, `/`) without `=` padding."""
    return _encode_b64(data, _STD_ALPHABET, pad=False)


def decode_standard(text: str) -> bytes:
    """Strictly decodes RFC 4648 §4 standard Base64, rejecting non-canonical trailing bits."""
    return _decode_b64(text, url_safe=False)


def encode_url(data: bytes) -> str:
    """Encodes `data` using RFC 4648 §5 URL-safe Base64 (`-`, `_`) without `=` padding."""
    return _encode_b64(data, _URL_ALPHABET, pad=False)


def encode_url_padded(data: bytes) -> str:
    """Encodes `data` using RFC 4648 §5 URL-safe Base64 (`-`, `_`) with `=` padding."""
    return _encode_b64(data, _URL_ALPHABET, pad=True)


def decode_url(text: str) -> bytes:
    """Strictly decodes RFC 4648 §5 URL-safe Base64, rejecting non-canonical trailing bits."""
    return _decode_b64(text, url_safe=True)
