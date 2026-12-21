"""Offline RFC 8032 Ed25519, Partner QR Certificates, Threat Feeds, Zero-PII Telemetry & Impact.

1-to-1 educational Python 3.12 stdlib mirror of `core-rust/crates/verishield-enterprise/src/`:
  - `ed25519.rs`     -> Pure-Python RFC 8032 Ed25519 (`Keypair`, `PublicKey`, `Signature`,
                        `ed25519_sign`, `ed25519_verify`, `ed25519_verify_raw`) with strict
                        canonical `y < p`, canonical `0 <= S < L`, small-order key rejection,
                        and cofactored verification `[8S]B == [8]R + [8k]A`.
  - `partner.rs`     -> Offline B2B2C Partner Pass QR provisioning (`VS-PARTNER-V1.<payload>.<sig>`),
                        `HK_PARTNER_PRESETS`, `DEFAULT_PARTNER_ROOT_PUBKEY`,
                        `demo_partner_root_keypair`, `issue_signed_partner_qr`,
                        `issue_preset_partner_qr`, `verify_partner_qr`, `verify_partner_qr_to_json`.
  - `threat_feed.rs` -> Embedded offline HK + global baseline (`ThreatFeedStore.with_embedded_baseline()`),
                        monotonic anti-rollback `.vsfeed` delta engine (`ThreatFeedDelta`,
                        `FeedApplyReport`, `sign_feed_delta`, `hash_phone_indicator`,
                        `canonicalize_domain`).
  - `telemetry.rs`   -> Hard Zero-PII boundary (`ThreatCategory`, `derive_daily_salt`,
                        `AnonymizedThreatSignal`, `TelemetryQueue` defaulting to `opt_in_enabled=False`).
  - `impact.rs`      -> Offline HK ITF / Gerontech grant aggregate metrics (`ImpactMetricsStore`).

RFC 8032 Ed25519 Mathematical Overview
--------------------------------------
Twisted Edwards curve over prime field ``GF(p)`` where ``p = 2^255 - 19``::

    -x^2 + y^2  ==  1 + d * x^2 * y^2   (mod p)
    d = -121665 * 121666^(-1) mod p
    L = 2^252 + 27742317777372353535851937790883648493   (prime subgroup order)

Point arithmetic uses homogeneous extended coordinates ``(X : Y : Z : T)`` with
``x = X/Z, y = Y/Z, xy = T/Z``, enabling complete unified addition without
modular inversions during scalar multiplication.
"""

from __future__ import annotations

import json
import math
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .core import (
    Base64Error,
    clamp,
    decode_url,
    encode_url,
    hex_decode,
    hmac_sha256,
    hmac_sha256_hex,
    json_bool,
    json_str,
    json_string_array,
    rust_round,
    sha256,
    sha256_hex,
    sha512,
)

# ===========================================================================
# Unified Enterprise Error (`error.rs`)
# ===========================================================================


class EnterpriseError(Exception):
    """Unified error type matching `verishield_enterprise::EnterpriseError`."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


# ===========================================================================
# PART 1: Pure-Python RFC 8032 Ed25519 (`ed25519.rs`)
# ===========================================================================

PUBLIC_KEY_LENGTH: int = 32
SECRET_KEY_LENGTH: int = 32
SIGNATURE_LENGTH: int = 64

_P: int = (1 << 255) - 19
_L: int = (1 << 252) + 27742317777372353535851937790883648493
_D: int = (-121665 * pow(121666, _P - 2, _P)) % _P
_TWO_D: int = (2 * _D) % _P
_SQRT_M1: int = pow(2, (_P - 1) // 4, _P)
_BASE_Y: int = (4 * pow(5, _P - 2, _P)) % _P
_BASE_X: int = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BASE_T: int = (_BASE_X * _BASE_Y) % _P

_IDENTITY: tuple[int, int, int, int] = (0, 1, 1, 0)
_BASEPOINT: tuple[int, int, int, int] = (_BASE_X, _BASE_Y, 1, _BASE_T)


def _point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    """Complete unified extended twisted Edwards addition (RFC 8032 §5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _TWO_D * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Complete extended twisted Edwards doubling (RFC 8032 §5.1.4)."""
    x1, y1, z1, _ = pt
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    e = (h - ((x1 + y1) * (x1 + y1))) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_negate(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x, y, z, t = pt
    return ((-x) % _P, y, z, (-t) % _P)


def _point_mul_cofactor(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    return _point_double(_point_double(_point_double(pt)))


def _point_is_identity(pt: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = pt
    return (x % _P == 0) and ((y - z) % _P == 0)


def _point_is_small_order(pt: tuple[int, int, int, int]) -> bool:
    return _point_is_identity(_point_mul_cofactor(pt))


def _scalar_mul(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    """Double-and-add scalar multiplication `[scalar]P` over Ed25519."""
    acc = _IDENTITY
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_double(addend)
        k >>= 1
    return acc


def _point_compress(pt: tuple[int, int, int, int]) -> bytes:
    """Encodes an extended curve point into 32 compressed bytes (RFC 8032 §5.1.2)."""
    x, y, z, _ = pt
    z_inv = pow(z, _P - 2, _P)
    ax = (x * z_inv) % _P
    ay = (y * z_inv) % _P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, "little")


def _point_decompress(data: bytes) -> tuple[int, int, int, int]:
    """Strictly decodes a 32-byte compressed point per RFC 8032 §5.1.3."""
    if len(data) != 32:
        raise EnterpriseError("invalid_key_length", "invalid Ed25519 key length")
    raw_int = int.from_bytes(data, "little")
    x_sign = (raw_int >> 255) & 1
    y = raw_int & ((1 << 255) - 1)
    if y >= _P:
        raise EnterpriseError("invalid_point_encoding", "non-canonical Ed25519 y >= p")

    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P

    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P

    vx2 = (v * x * x) % _P
    if vx2 != u:
        if vx2 == (-u) % _P:
            x = (x * _SQRT_M1) % _P
        else:
            raise EnterpriseError("invalid_point_encoding", "point not on Ed25519 curve")

    if x == 0 and x_sign == 1:
        raise EnterpriseError("invalid_point_encoding", "non-canonical negative zero x")
    if (x & 1) != x_sign:
        x = (-x) % _P

    return (x, y, 1, (x * y) % _P)


class PublicKey:
    """RFC 8032 Ed25519 compressed 32-byte public key (canonical, non-small-order)."""

    def __init__(self, raw: bytes) -> None:
        if len(raw) != PUBLIC_KEY_LENGTH:
            raise EnterpriseError("invalid_key_length", "invalid Ed25519 key length")
        pt = _point_decompress(raw)
        if _point_is_small_order(pt):
            raise EnterpriseError("invalid_point_encoding", "small-order Ed25519 public key")
        self._bytes = bytes(raw)

    @classmethod
    def from_bytes(cls, data: bytes) -> PublicKey:
        return cls(data)

    def to_bytes(self) -> bytes:
        return self._bytes

    def verify(self, message: bytes, signature: Signature) -> None:
        ed25519_verify(self, message, signature)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, PublicKey) and self._bytes == other._bytes

    def __repr__(self) -> str:
        return f"PublicKey({self._bytes.hex()})"


class Signature:
    """RFC 8032 Ed25519 64-byte signature (`R || S`)."""

    def __init__(self, raw: bytes) -> None:
        if len(raw) != SIGNATURE_LENGTH:
            raise EnterpriseError("invalid_signature_length", "invalid Ed25519 signature length")
        self._bytes = bytes(raw)

    @classmethod
    def from_bytes(cls, data: bytes) -> Signature:
        return cls(data)

    def to_bytes(self) -> bytes:
        return self._bytes

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Signature) and self._bytes == other._bytes

    def __repr__(self) -> str:
        return f"Signature({self._bytes.hex()})"


class Keypair:
    """Deterministic RFC 8032 §5.1.5 Ed25519 signing keypair derived from a 32-byte seed."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != SECRET_KEY_LENGTH:
            raise EnterpriseError("invalid_key_length", "invalid Ed25519 seed length")
        digest = sha512(seed)
        clamped = bytearray(digest[:32])
        clamped[0] &= 248
        clamped[31] &= 63
        clamped[31] |= 64

        self._seed = bytes(seed)
        self._scalar = int.from_bytes(clamped, "little")
        self._prefix = bytes(digest[32:64])
        pub_bytes = _point_compress(_scalar_mul(_BASEPOINT, self._scalar))
        self._public = PublicKey(pub_bytes)

    @classmethod
    def from_seed(cls, seed: bytes) -> Keypair:
        return cls(seed)

    def seed(self) -> bytes:
        return self._seed

    def public_key(self) -> PublicKey:
        return self._public

    def sign(self, message: bytes) -> Signature:
        return ed25519_sign(self, message)

    def __repr__(self) -> str:
        return f"Keypair(public={self._public!r}, seed=<redacted>)"


def ed25519_sign(keypair: Keypair, message: bytes) -> Signature:
    """Deterministic PureEd25519 signing per RFC 8032 §5.1.6."""
    r = int.from_bytes(sha512(keypair._prefix + message), "little") % _L
    r_bytes = _point_compress(_scalar_mul(_BASEPOINT, r))
    k = int.from_bytes(sha512(r_bytes + keypair.public_key().to_bytes() + message), "little") % _L
    s = (r + k * keypair._scalar) % _L
    return Signature(r_bytes + s.to_bytes(32, "little"))


def ed25519_verify_raw(pubkey_bytes: bytes, message: bytes, sig_bytes: bytes) -> None:
    """Verifies raw 32-byte public key and 64-byte signature per RFC 8032 §5.1.7."""
    if len(pubkey_bytes) != PUBLIC_KEY_LENGTH:
        raise EnterpriseError("invalid_key_length", "invalid Ed25519 key length")
    if len(sig_bytes) != SIGNATURE_LENGTH:
        raise EnterpriseError("invalid_signature_length", "invalid Ed25519 signature length")

    a_point = _point_decompress(pubkey_bytes)
    if _point_is_small_order(a_point):
        raise EnterpriseError("invalid_point_encoding", "small-order Ed25519 public key")

    r_bytes = sig_bytes[:32]
    s_bytes = sig_bytes[32:64]
    r_point = _point_decompress(r_bytes)

    s_val = int.from_bytes(s_bytes, "little")
    if s_val >= _L:
        raise EnterpriseError("invalid_scalar", "non-canonical Ed25519 scalar (S >= L)")

    k_val = int.from_bytes(sha512(r_bytes + pubkey_bytes + message), "little") % _L
    sb = _scalar_mul(_BASEPOINT, s_val)
    ka = _scalar_mul(a_point, k_val)
    rhs = _point_add(r_point, ka)
    diff = _point_add(sb, _point_negate(rhs))
    if not _point_is_identity(_point_mul_cofactor(diff)):
        raise EnterpriseError("signature_verification_failed", "Ed25519 signature verification failed")


def ed25519_verify(public_key: PublicKey, message: bytes, signature: Signature) -> None:
    """Verifies an Ed25519 `Signature` under `PublicKey`."""
    ed25519_verify_raw(public_key.to_bytes(), message, signature.to_bytes())


# ===========================================================================
# PART 2: Offline B2B2C Partner Pass QR Provisioning (`partner.rs`)
# ===========================================================================

PARTNER_QR_PREFIX: str = "VS-PARTNER-V1"
MAX_PARTNER_QR_BYTES: int = 8 * 1024

DEFAULT_PARTNER_ROOT_PUBKEY: bytes = bytes(
    [
        0xD6, 0x71, 0xC5, 0xF1, 0x52, 0xBB, 0xDB, 0x84, 0x0E, 0xE1, 0xA0, 0x89, 0xE1, 0x46, 0x45, 0xC0,
        0xD3, 0xB0, 0x85, 0xFD, 0x6B, 0xF4, 0x29, 0x33, 0x71, 0xCD, 0xC7, 0xB5, 0x1E, 0xB2, 0x2F, 0xF8,
    ]
)


def demo_partner_root_keypair() -> Keypair:
    """Deterministic demo/CLI Partner Root `Keypair` matching `DEFAULT_PARTNER_ROOT_PUBKEY`."""
    return Keypair.from_seed(sha256(b"verishield-partner-root-v1"))


@dataclass(frozen=True)
class PartnerPreset:
    partner_id: str
    partner_name: str
    tier_badge: str
    region: str
    feed_channel: str


HK_PARTNER_PRESETS: tuple[PartnerPreset, ...] = (
    PartnerPreset("csl-hk-senior", "CSL Mobile Hong Kong", "telco_carrier", "HK", "hk-telco-v1"),
    PartnerPreset("smartone-hk-care", "SmarTone Hong Kong", "telco_carrier", "HK", "hk-telco-v1"),
    PartnerPreset("hkt-senior-shield", "HKT Hong Kong Telecom", "telco_carrier", "HK", "hk-telco-v1"),
    PartnerPreset("hsbc-hk-antiscam", "HSBC Hong Kong", "bank_retail", "HK", "hk-banking-v1"),
    PartnerPreset("hangseng-hk-safe", "Hang Seng Bank", "bank_retail", "HK", "hk-banking-v1"),
    PartnerPreset("bochk-elder-guard", "Bank of China (Hong Kong)", "bank_retail", "HK", "hk-banking-v1"),
    PartnerPreset(
        "hkcss-elderly-centers",
        "HK Elderly Centers Network (HKCSS)",
        "senior_center",
        "HK",
        "hk-community-v1",
    ),
)


@dataclass
class PartnerPass:
    """Verified offline B2B2C Partner Pass extracted from a signed QR certificate."""

    partner_id: str
    partner_name: str
    tier_badge: str
    region: str
    issued_at: int
    expires_at: int
    feed_channel: str
    verified: bool = True

    def is_active_at(self, now_unix: int) -> bool:
        return self.verified and self.issued_at <= now_unix < self.expires_at

    def to_json(self) -> str:
        return (
            "{"
            f'"partner_id":{json_str(self.partner_id)},'
            f'"partner_name":{json_str(self.partner_name)},'
            f'"tier_badge":{json_str(self.tier_badge)},'
            f'"region":{json_str(self.region)},'
            f'"issued_at":{self.issued_at},'
            f'"expires_at":{self.expires_at},'
            f'"feed_channel":{json_str(self.feed_channel)},'
            f'"verified":{json_bool(self.verified)}'
            "}"
        )


def _validate_non_empty_bounded(val: str, field_name: str, max_len: int) -> None:
    if not val.strip() or len(val.encode("utf-8")) > max_len:
        raise EnterpriseError("invalid_field_value", f"invalid value for field '{field_name}'")


def issue_signed_partner_qr(
    partner_id: str,
    partner_name: str,
    tier_badge: str,
    region: str,
    issued_at: int,
    expires_at: int,
    feed_channel: str,
    signing_key: Keypair,
) -> str:
    """Issues a self-contained Ed25519-signed `VS-PARTNER-V1.<payload>.<sig>` QR string."""
    _validate_non_empty_bounded(partner_id, "partner_id", 128)
    _validate_non_empty_bounded(partner_name, "partner_name", 256)
    _validate_non_empty_bounded(tier_badge, "tier_badge", 64)
    _validate_non_empty_bounded(region, "region", 32)
    _validate_non_empty_bounded(feed_channel, "feed_channel", 128)
    if expires_at <= issued_at:
        raise EnterpriseError("invalid_field_value", "invalid value for field 'expires_at'")

    payload_json = (
        "{"
        f'"partner_id":{json_str(partner_id)},'
        f'"partner_name":{json_str(partner_name)},'
        f'"tier_badge":{json_str(tier_badge)},'
        f'"region":{json_str(region)},'
        f'"issued_at":{issued_at},'
        f'"expires_at":{expires_at},'
        f'"feed_channel":{json_str(feed_channel)}'
        "}"
    )
    payload_b64 = encode_url(payload_json.encode("utf-8"))
    signing_input = f"{PARTNER_QR_PREFIX}.{payload_b64}"
    sig = ed25519_sign(signing_key, signing_input.encode("utf-8"))
    qr = f"{signing_input}.{encode_url(sig.to_bytes())}"
    if len(qr) > MAX_PARTNER_QR_BYTES:
        raise EnterpriseError(
            "payload_too_large",
            f"payload size {len(qr)} exceeds maximum allowed {MAX_PARTNER_QR_BYTES} bytes",
        )
    return qr


def issue_preset_partner_qr(
    preset: PartnerPreset, issued_at: int, expires_at: int, signing_key: Keypair
) -> str:
    return issue_signed_partner_qr(
        preset.partner_id,
        preset.partner_name,
        preset.tier_badge,
        preset.region,
        issued_at,
        expires_at,
        preset.feed_channel,
        signing_key,
    )


def verify_partner_qr(
    qr: str,
    trusted_pubkey: bytes = DEFAULT_PARTNER_ROOT_PUBKEY,
    now_unix: int = 0,
) -> PartnerPass:
    """Verifies a `VS-PARTNER-V1.<payload>.<sig>` certificate 100% offline.

    Verifies Ed25519 signature over `VS-PARTNER-V1.<payload>` BEFORE parsing JSON.
    """
    trimmed = qr.strip()
    if len(trimmed.encode("utf-8")) > MAX_PARTNER_QR_BYTES:
        raise EnterpriseError("payload_too_large", "partner QR exceeds max size")

    parts = trimmed.split(".")
    if len(parts) != 3:
        raise EnterpriseError("malformed_qr_format", "expected 3 '.'-delimited QR segments")
    prefix, payload_b64, sig_b64 = parts
    if prefix != PARTNER_QR_PREFIX:
        raise EnterpriseError("malformed_qr_format", f"unsupported QR prefix '{prefix}'")
    if not payload_b64 or not sig_b64:
        raise EnterpriseError("malformed_qr_format", "empty payload or signature segment")

    try:
        sig_bytes = decode_url(sig_b64)
    except Base64Error as exc:
        raise EnterpriseError("base64_decode_error", str(exc)) from exc
    if len(sig_bytes) != SIGNATURE_LENGTH:
        raise EnterpriseError("invalid_signature_length", "invalid Ed25519 signature length")

    signed_portion = f"{prefix}.{payload_b64}".encode("utf-8")
    ed25519_verify_raw(trusted_pubkey, signed_portion, sig_bytes)

    try:
        payload_bytes = decode_url(payload_b64)
    except Base64Error as exc:
        raise EnterpriseError("base64_decode_error", str(exc)) from exc
    try:
        payload_str = payload_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EnterpriseError("invalid_utf8", "payload is not valid UTF-8") from exc
    try:
        parsed = json.loads(payload_str)
    except json.JSONDecodeError as exc:
        raise EnterpriseError("json_parse_error", str(exc)) from exc
    if not isinstance(parsed, dict):
        raise EnterpriseError("json_parse_error", "payload root must be JSON object")

    def req_str(name: str, max_len: int) -> str:
        val = parsed.get(name)
        if not isinstance(val, str):
            raise EnterpriseError("missing_field", f"missing required field '{name}'")
        _validate_non_empty_bounded(val, name, max_len)
        return val

    def req_u64(name: str) -> int:
        val = parsed.get(name)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise EnterpriseError("missing_field", f"missing required field '{name}'")
        return val

    partner_id = req_str("partner_id", 128)
    partner_name = req_str("partner_name", 256)
    tier_badge = req_str("tier_badge", 64)
    region = req_str("region", 32)
    feed_channel = req_str("feed_channel", 128)
    issued_at = req_u64("issued_at")
    expires_at = req_u64("expires_at")

    if expires_at <= issued_at:
        raise EnterpriseError("invalid_field_value", "invalid value for field 'expires_at'")
    if now_unix < issued_at:
        raise EnterpriseError(
            "partner_pass_not_yet_valid",
            f"partner pass not valid until {issued_at} (current time {now_unix})",
        )
    if now_unix >= expires_at:
        raise EnterpriseError(
            "partner_pass_expired",
            f"partner pass expired at {expires_at} (current time {now_unix})",
        )

    return PartnerPass(
        partner_id=partner_id,
        partner_name=partner_name,
        tier_badge=tier_badge,
        region=region,
        issued_at=issued_at,
        expires_at=expires_at,
        feed_channel=feed_channel,
        verified=True,
    )


def verify_partner_qr_to_json(
    qr: str,
    trusted_pubkey: bytes = DEFAULT_PARTNER_ROOT_PUBKEY,
    now_unix: int = 0,
) -> str:
    """FFI-compatible wrapper returning JSON even on verification failure."""
    try:
        return verify_partner_qr(qr, trusted_pubkey, now_unix).to_json()
    except EnterpriseError as exc:
        return f'{{"verified":false,"error":{json_str(str(exc))}}}'


# ===========================================================================
# PART 3: Embedded Baseline + `.vsfeed` Anti-Rollback Delta Store (`threat_feed.rs`)
# ===========================================================================

VSFEED_FORMAT_V1: str = "vsfeed-v1"
EMBEDDED_BASELINE_VERSION: int = 1
MAX_FEED_DELTA_BYTES: int = 4 * 1024 * 1024

_EMBEDDED_BASELINE_PHONES: tuple[str, ...] = (
    "+85239990001", "+85239990002", "+85230089999", "+85221119999", "+85258089999",
    "+85269990001", "+85299990000", "+8613800009999", "+18005550199", "+442079460999",
)

_EMBEDDED_BASELINE_DOMAINS: tuple[str, ...] = (
    "hsbc-hk-security-verify.xyz", "hangseng-ebank-alert.top", "bochk-reward-claim.vip",
    "hkma-anti-fraud-verify.xyz", "immd-hk-notice.top", "hkpost-parcel-redelivery.cc",
    "csl-5g-points-redeem.shop", "smartone-bill-refund.click", "hkt-club-bonus.vip",
    "octopus-subsidy-hk.top", "mpf-early-claim-hk.xyz", "ai-quant-profit-vip.top",
    "celebrity-crypto-giveaway.cc", "deepfake-wallet-recovery.xyz",
)

_EMBEDDED_BASELINE_PHASHES: tuple[str, ...] = (
    "8f7e6d5c4b3a2918", "a1b2c3d4e5f60718", "f0e1d2c3b4a59687",
    "1122334455667788", "99aabbccddeeff00", "deadbeefcafebabe",
)


def hash_phone_indicator(raw_phone: str) -> str:
    """Domain-separated SHA-256 hex digest of a normalized caller ID (zero plaintext retention)."""
    trimmed = raw_phone.strip()
    digits = "".join(
        ch for idx, ch in enumerate(trimmed) if ("0" <= ch <= "9") or (ch == "+" and idx == 0)
    )
    normalized = ("+" + digits[2:]) if digits.startswith("00") else digits
    return sha256_hex(f"verishield:phone:v1:{normalized}".encode("utf-8"))


def canonicalize_domain(raw: str) -> str | None:
    """Extracts and canonicalizes a lowercase ASCII hostname from a domain or URL."""
    s = raw.strip()
    if not s:
        return None
    sep = s.find("://")
    if sep != -1:
        s = s[sep + 3 :]
    for ch in ("/", "?", "#"):
        idx = s.find(ch)
        if idx != -1:
            s = s[:idx]
    at_idx = s.rfind("@")
    if at_idx != -1:
        s = s[at_idx + 1 :]
    colon = s.rfind(":")
    if colon != -1:
        s = s[:colon]
    host = s.rstrip(".").lower()
    if not host or len(host) > 253 or "." not in host:
        return None
    if host.startswith(".") or host.startswith("-") or host.endswith("-") or ".." in host:
        return None
    if not all(("a" <= c <= "z") or ("0" <= c <= "9") or c in ("-", ".") for c in host):
        return None
    return host


@dataclass
class FeedApplyReport:
    previous_version: int
    new_version: int
    added_phone_hashes: int
    added_domains: int
    added_ai_phashes: int
    removed_entries: int
    total_phone_hashes: int
    total_domains: int
    total_ai_phashes: int

    def to_json(self) -> str:
        return (
            "{"
            f'"previous_version":{self.previous_version},'
            f'"new_version":{self.new_version},'
            f'"added_phone_hashes":{self.added_phone_hashes},'
            f'"added_domains":{self.added_domains},'
            f'"added_ai_phashes":{self.added_ai_phashes},'
            f'"removed_entries":{self.removed_entries},'
            f'"total_phone_hashes":{self.total_phone_hashes},'
            f'"total_domains":{self.total_domains},'
            f'"total_ai_phashes":{self.total_ai_phashes}'
            "}"
        )


@dataclass
class ThreatFeedDelta:
    version: int
    channel: str
    issued_at: int
    expires_at: int | None = None
    scam_phone_hashes: list[str] = field(default_factory=list)
    scam_domains: list[str] = field(default_factory=list)
    ai_perceptual_hashes: list[str] = field(default_factory=list)
    remove_scam_phone_hashes: list[str] = field(default_factory=list)
    remove_scam_domains: list[str] = field(default_factory=list)
    remove_ai_perceptual_hashes: list[str] = field(default_factory=list)

    def to_json_bytes(self) -> bytes:
        parts = [
            f'"format":{json_str(VSFEED_FORMAT_V1)}',
            f'"version":{self.version}',
            f'"channel":{json_str(self.channel)}',
            f'"issued_at":{self.issued_at}',
        ]
        if self.expires_at is not None:
            parts.append(f'"expires_at":{self.expires_at}')
        parts.append(f'"scam_phone_hashes":{json_string_array(self.scam_phone_hashes)}')
        parts.append(f'"scam_domains":{json_string_array(self.scam_domains)}')
        parts.append(f'"ai_perceptual_hashes":{json_string_array(self.ai_perceptual_hashes)}')
        if self.remove_scam_phone_hashes:
            parts.append(
                f'"remove_scam_phone_hashes":{json_string_array(self.remove_scam_phone_hashes)}'
            )
        if self.remove_scam_domains:
            parts.append(f'"remove_scam_domains":{json_string_array(self.remove_scam_domains)}')
        if self.remove_ai_perceptual_hashes:
            parts.append(
                f'"remove_ai_perceptual_hashes":{json_string_array(self.remove_ai_perceptual_hashes)}'
            )
        return ("{" + ",".join(parts) + "}").encode("utf-8")


def sign_feed_delta(feed_json_bytes: bytes, signing_key: Keypair) -> bytes:
    """Computes the detached 64-byte RFC 8032 Ed25519 signature over `.vsfeed` JSON bytes."""
    return ed25519_sign(signing_key, feed_json_bytes).to_bytes()


class ThreatFeedStore:
    """Offline threat intelligence store with embedded HK+global baseline & monotonic `.vsfeed` deltas."""

    def __init__(self) -> None:
        self._version: int = 0
        self._channel: str = "uninitialized"
        self._scam_phone_hashes: set[str] = set()
        self._scam_domains: set[str] = set()
        self._ai_perceptual_hashes: set[str] = set()

    @classmethod
    def empty(cls) -> ThreatFeedStore:
        return cls()

    @classmethod
    def with_embedded_baseline(cls) -> ThreatFeedStore:
        store = cls()
        store._version = EMBEDDED_BASELINE_VERSION
        store._channel = "hk-global-baseline"
        store._scam_phone_hashes = {hash_phone_indicator(p) for p in _EMBEDDED_BASELINE_PHONES}
        store._scam_domains = set(_EMBEDDED_BASELINE_DOMAINS)
        store._ai_perceptual_hashes = set(_EMBEDDED_BASELINE_PHASHES)
        return store

    def version(self) -> int:
        return self._version

    def channel(self) -> str:
        return self._channel

    def phone_hash_count(self) -> int:
        return len(self._scam_phone_hashes)

    def domain_count(self) -> int:
        return len(self._scam_domains)

    def ai_phash_count(self) -> int:
        return len(self._ai_perceptual_hashes)

    def is_scam_phone_hash(self, sha256_hex_digest: str) -> bool:
        return sha256_hex_digest.strip().lower() in self._scam_phone_hashes

    def is_scam_phone(self, raw_phone: str) -> bool:
        return hash_phone_indicator(raw_phone) in self._scam_phone_hashes

    def is_scam_domain(self, domain_or_url: str) -> bool:
        host = canonicalize_domain(domain_or_url)
        if host is None:
            return False
        if host in self._scam_domains:
            return True
        cur = host
        while "." in cur:
            cur = cur.split(".", 1)[1]
            if "." not in cur:
                break
            if cur in self._scam_domains:
                return True
        return False

    def is_known_ai_phash(self, phash_hex: str) -> bool:
        return phash_hex.strip().lower() in self._ai_perceptual_hashes

    def apply_signed_feed_delta(
        self, feed_json_bytes: bytes, signature: bytes, trusted_pubkey: bytes
    ) -> FeedApplyReport:
        return self._apply_internal(feed_json_bytes, signature, trusted_pubkey, None)

    def apply_signed_feed_delta_at(
        self, feed_json_bytes: bytes, signature: bytes, trusted_pubkey: bytes, now_unix: int
    ) -> FeedApplyReport:
        return self._apply_internal(feed_json_bytes, signature, trusted_pubkey, now_unix)

    def _apply_internal(
        self,
        feed_json_bytes: bytes,
        signature: bytes,
        trusted_pubkey: bytes,
        now_unix: int | None,
    ) -> FeedApplyReport:
        if len(feed_json_bytes) > MAX_FEED_DELTA_BYTES:
            raise EnterpriseError("payload_too_large", "threat feed delta exceeds max size")

        # 1. Authenticate raw bytes BEFORE parsing JSON.
        ed25519_verify_raw(trusted_pubkey, feed_json_bytes, signature)

        # 2. Decode UTF-8 & parse JSON.
        try:
            root = json.loads(feed_json_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EnterpriseError("json_parse_error", str(exc)) from exc
        if not isinstance(root, dict):
            raise EnterpriseError("json_parse_error", "feed root must be a JSON object")

        if "format" in root:
            if root["format"] != VSFEED_FORMAT_V1:
                raise EnterpriseError("invalid_field_value", "invalid value for field 'format'")

        received_version = root.get("version")
        if isinstance(received_version, bool) or not isinstance(received_version, int) or received_version < 0:
            raise EnterpriseError("missing_field", "missing required field 'version'")
        if received_version <= self._version:
            raise EnterpriseError(
                "threat_feed_rollback",
                f"threat feed rollback/replay rejected: received version {received_version} <= current version {self._version}",
            )

        if now_unix is not None and "expires_at" in root:
            exp = root["expires_at"]
            if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0:
                raise EnterpriseError("invalid_field_value", "invalid value for field 'expires_at'")
            if now_unix >= exp:
                raise EnterpriseError(
                    "threat_feed_expired",
                    f"threat feed delta expired at {exp} (current time {now_unix})",
                )

        next_channel: str | None = None
        if "channel" in root:
            ch = root["channel"]
            if not isinstance(ch, str) or not ch.strip() or len(ch) > 128:
                raise EnterpriseError("invalid_field_value", "invalid value for field 'channel'")
            next_channel = ch

        # Stage and validate ALL lists before mutating store (strict atomicity).
        add_phones = _parse_hex_list(root, "scam_phone_hashes", 64, 64)
        add_domains = _parse_domain_list(root, "scam_domains")
        add_phashes = _parse_hex_list(root, "ai_perceptual_hashes", 16, 64)
        rem_phones = _parse_hex_list(root, "remove_scam_phone_hashes", 64, 64)
        rem_domains = _parse_domain_list(root, "remove_scam_domains")
        rem_phashes = _parse_hex_list(root, "remove_ai_perceptual_hashes", 16, 64)

        prev_version = self._version
        self._version = received_version
        if next_channel is not None:
            self._channel = next_channel

        removed = 0
        for h in rem_phones:
            if h in self._scam_phone_hashes:
                self._scam_phone_hashes.remove(h)
                removed += 1
        for d in rem_domains:
            if d in self._scam_domains:
                self._scam_domains.remove(d)
                removed += 1
        for p in rem_phashes:
            if p in self._ai_perceptual_hashes:
                self._ai_perceptual_hashes.remove(p)
                removed += 1

        added_p = 0
        for h in add_phones:
            if h not in self._scam_phone_hashes:
                self._scam_phone_hashes.add(h)
                added_p += 1
        added_d = 0
        for d in add_domains:
            if d not in self._scam_domains:
                self._scam_domains.add(d)
                added_d += 1
        added_a = 0
        for p in add_phashes:
            if p not in self._ai_perceptual_hashes:
                self._ai_perceptual_hashes.add(p)
                added_a += 1

        return FeedApplyReport(
            previous_version=prev_version,
            new_version=self._version,
            added_phone_hashes=added_p,
            added_domains=added_d,
            added_ai_phashes=added_a,
            removed_entries=removed,
            total_phone_hashes=len(self._scam_phone_hashes),
            total_domains=len(self._scam_domains),
            total_ai_phashes=len(self._ai_perceptual_hashes),
        )

    def to_summary_json(self) -> str:
        return (
            "{"
            f'"format":{json_str(VSFEED_FORMAT_V1)},'
            f'"version":{self._version},'
            f'"channel":{json_str(self._channel)},'
            f'"scam_phone_hashes_count":{len(self._scam_phone_hashes)},'
            f'"scam_domains_count":{len(self._scam_domains)},'
            f'"ai_perceptual_hashes_count":{len(self._ai_perceptual_hashes)}'
            "}"
        )


def _parse_hex_list(root: dict[str, Any], name: str, min_len: int, max_len: int) -> list[str]:
    if name not in root:
        return []
    arr = root[name]
    if not isinstance(arr, list):
        raise EnterpriseError("invalid_field_value", f"invalid value for field '{name}'")
    out: list[str] = []
    for item in arr:
        if not isinstance(item, str):
            raise EnterpriseError("invalid_field_value", f"invalid value for field '{name}'")
        s = item.strip()
        if not (min_len <= len(s) <= max_len) or hex_decode(s) is None:
            raise EnterpriseError("invalid_field_value", f"invalid value for field '{name}'")
        out.append(s.lower())
    return out


def _parse_domain_list(root: dict[str, Any], name: str) -> list[str]:
    if name not in root:
        return []
    arr = root[name]
    if not isinstance(arr, list):
        raise EnterpriseError("invalid_field_value", f"invalid value for field '{name}'")
    out: list[str] = []
    for item in arr:
        if not isinstance(item, str):
            raise EnterpriseError("invalid_field_value", f"invalid value for field '{name}'")
        canon = canonicalize_domain(item)
        if canon is None:
            raise EnterpriseError("invalid_field_value", f"invalid value for field '{name}'")
        out.append(canon)
    return out


# ===========================================================================
# PART 4: Zero-PII Opt-In Salted-Hash Telemetry (`telemetry.rs`)
# ===========================================================================

DEFAULT_TELEMETRY_QUEUE_CAPACITY: int = 1024


class ThreatCategory(str, Enum):
    AI_MEDIA = "ai_media"
    AI_SCAM_AD_LINK = "ai_scam_ad_link"
    SCAM_CALL = "scam_call"
    SYNTHETIC_VOICE = "synthetic_voice"
    SEMANTIC_SCAM = "semantic_scam"

    def as_str(self) -> str:
        return self.value


def derive_daily_salt(epoch_seed: bytes, unix_timestamp: int) -> bytes:
    """Derives a daily UTC rotating 32-byte salt (`day = unix_timestamp // 86400`)."""
    utc_day = max(0, int(unix_timestamp)) // 86_400
    msg = b"verishield:daily-salt:v1:" + utc_day.to_bytes(8, "big")
    return hmac_sha256(epoch_seed, msg)


def _sanitize_region_code(raw: str) -> str:
    trimmed = raw.strip()
    if not (2 <= len(trimmed) <= 6):
        return "UNK"
    if not all(("A" <= c <= "Z") or ("a" <= c <= "z") or c == "-" for c in trimmed):
        return "UNK"
    if trimmed.startswith("-") or trimmed.endswith("-"):
        return "UNK"
    return trimmed.upper()


@dataclass(frozen=True, slots=True)
class AnonymizedThreatSignal:
    """Hard Zero-PII telemetry boundary (`slots=True`, frozen).

    Only stores: `salted_hash_hex`, `category`, `region_code`, `confidence_bucket` (`0..=10`),
    and `timestamp_hour` (`ts - ts % 3600`). Raw PII cannot be attached.
    """

    salted_hash_hex: str
    category: ThreatCategory
    region_code: str
    confidence_bucket: int
    timestamp_hour: int

    @classmethod
    def from_indicator(
        cls,
        raw_indicator: str,
        daily_salt: bytes,
        category: ThreatCategory,
        region_code: str,
        confidence_bucket: int,
        timestamp_unix: int,
    ) -> AnonymizedThreatSignal:
        canonical = raw_indicator.strip().lower()
        digest_hex = hmac_sha256_hex(daily_salt, canonical.encode("utf-8"))
        return cls(
            salted_hash_hex=digest_hex,
            category=category,
            region_code=_sanitize_region_code(region_code),
            confidence_bucket=min(max(0, int(confidence_bucket)), 10),
            timestamp_hour=(max(0, int(timestamp_unix)) // 3600) * 3600,
        )

    @classmethod
    def from_confidence(
        cls,
        raw_indicator: str,
        daily_salt: bytes,
        category: ThreatCategory,
        region_code: str,
        confidence: float,
        timestamp_unix: int,
    ) -> AnonymizedThreatSignal:
        bucket = int(rust_round(clamp(confidence, 0.0, 1.0) * 10.0)) if math.isfinite(confidence) else 0
        return cls.from_indicator(
            raw_indicator, daily_salt, category, region_code, bucket, timestamp_unix
        )

    def to_json(self) -> str:
        return (
            "{"
            f'"salted_hash_hex":{json_str(self.salted_hash_hex)},'
            f'"category":{json_str(self.category.as_str())},'
            f'"region_code":{json_str(self.region_code)},'
            f'"confidence_bucket":{self.confidence_bucket},'
            f'"timestamp_hour":{self.timestamp_hour}'
            "}"
        )


class TelemetryQueue:
    """Strictly opt-in (`opt_in_enabled=False` default) bounded offline store-and-forward queue."""

    def __init__(self, max_queue_len: int = DEFAULT_TELEMETRY_QUEUE_CAPACITY) -> None:
        self._opt_in_enabled: bool = False
        self._max_queue_len: int = max(1, int(max_queue_len))
        self._pending: deque[AnonymizedThreatSignal] = deque()

    def is_opted_in(self) -> bool:
        return self._opt_in_enabled

    def set_opt_in(self, enabled: bool) -> None:
        self._opt_in_enabled = bool(enabled)
        if not self._opt_in_enabled:
            self._pending.clear()

    def __len__(self) -> int:
        return len(self._pending)

    def is_empty(self) -> bool:
        return len(self._pending) == 0

    def clear(self) -> None:
        self._pending.clear()

    def enqueue_if_opted_in(self, signal: AnonymizedThreatSignal) -> bool:
        if not self._opt_in_enabled:
            return False
        if len(self._pending) >= self._max_queue_len:
            self._pending.popleft()
        self._pending.append(signal)
        return True

    def drain_batch(self, max_items: int) -> list[AnonymizedThreatSignal]:
        if not self._opt_in_enabled or max_items <= 0:
            return []
        take = min(max_items, len(self._pending))
        return [self._pending.popleft() for _ in range(take)]

    def drain_batch_json(self, max_items: int) -> str:
        batch = self.drain_batch(max_items)
        signals_arr = "[" + ",".join(s.to_json() for s in batch) + "]"
        return (
            "{"
            '"schema":"verishield-telemetry-v1",'
            f'"opt_in_enabled":{json_bool(self._opt_in_enabled)},'
            '"pii_free":true,'
            f'"count":{len(batch)},'
            f'"signals":{signals_arr}'
            "}"
        )


# ===========================================================================
# PART 5: Offline Gerontech Grant Impact Metrics (`impact.rs`)
# ===========================================================================

DEFAULT_HKD_SAVED_PER_AI_LINK_BLOCKED: int = 3_500
DEFAULT_HKD_SAVED_PER_SCAM_CALL_BLOCKED: int = 12_000
_U64_MAX: int = (1 << 64) - 1


def _sat_add_u64(a: int, b: int) -> int:
    return min(_U64_MAX, a + max(0, b))


def _sanitize_cohort_region(raw: str) -> str:
    trimmed = raw.strip()
    if (
        2 <= len(trimmed) <= 6
        and all(("A" <= c <= "Z") or ("a" <= c <= "z") or c == "-" for c in trimmed)
        and not trimmed.startswith("-")
        and not trimmed.endswith("-")
    ):
        return trimmed.upper()
    return "HK"


def _sanitize_partner_id(raw: str | None) -> str | None:
    if raw is None:
        return None
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 64:
        return None
    if not all(
        ("A" <= c <= "Z") or ("a" <= c <= "z") or ("0" <= c <= "9") or c in ("-", "_")
        for c in trimmed
    ):
        return None
    return trimmed


class ImpactMetricsStore:
    """Offline append-only aggregate impact counter store for HK ITF / Gerontech grants."""

    def __init__(self, region: str = "HK", partner_id: str | None = None) -> None:
        self._cohort_region: str = _sanitize_cohort_region(region)
        self._partner_id: str | None = _sanitize_partner_id(partner_id)
        self._ai_items_flagged: int = 0
        self._ai_links_blocked: int = 0
        self._calls_screened: int = 0
        self._scam_calls_blocked: int = 0
        self._estimated_hkd_saved: int = 0
        self._window_start_hour: int | None = None
        self._window_end_hour: int | None = None

    @classmethod
    def with_cohort(cls, region: str, partner_id: str | None = None) -> ImpactMetricsStore:
        return cls(region=region, partner_id=partner_id)

    def record_ai_item_flagged(self) -> None:
        self._ai_items_flagged = _sat_add_u64(self._ai_items_flagged, 1)

    def record_ai_link_blocked(self) -> None:
        self.record_ai_link_blocked_with_hkd(DEFAULT_HKD_SAVED_PER_AI_LINK_BLOCKED)

    def record_ai_link_blocked_with_hkd(self, hkd_saved: int) -> None:
        self._ai_links_blocked = _sat_add_u64(self._ai_links_blocked, 1)
        self._estimated_hkd_saved = _sat_add_u64(self._estimated_hkd_saved, hkd_saved)

    def record_call_screened(self) -> None:
        self._calls_screened = _sat_add_u64(self._calls_screened, 1)

    def record_scam_call_blocked(self) -> None:
        self.record_scam_call_blocked_with_hkd(DEFAULT_HKD_SAVED_PER_SCAM_CALL_BLOCKED)

    def record_scam_call_blocked_with_hkd(self, hkd_saved: int) -> None:
        self._scam_calls_blocked = _sat_add_u64(self._scam_calls_blocked, 1)
        self._estimated_hkd_saved = _sat_add_u64(self._estimated_hkd_saved, hkd_saved)

    def record_screened_call_outcome(self, was_scam_blocked: bool) -> None:
        self.record_call_screened()
        if was_scam_blocked:
            self.record_scam_call_blocked()

    def record_estimated_hkd_saved(self, hkd_amount: int) -> None:
        self._estimated_hkd_saved = _sat_add_u64(self._estimated_hkd_saved, hkd_amount)

    def record_event_timestamp(self, unix_timestamp: int) -> None:
        hour = (max(0, int(unix_timestamp)) // 3600) * 3600
        self._window_start_hour = (
            hour if self._window_start_hour is None else min(self._window_start_hour, hour)
        )
        self._window_end_hour = (
            hour if self._window_end_hour is None else max(self._window_end_hour, hour)
        )

    def merge_aggregate(self, other: ImpactMetricsStore) -> None:
        self._ai_items_flagged = _sat_add_u64(self._ai_items_flagged, other._ai_items_flagged)
        self._ai_links_blocked = _sat_add_u64(self._ai_links_blocked, other._ai_links_blocked)
        self._calls_screened = _sat_add_u64(self._calls_screened, other._calls_screened)
        self._scam_calls_blocked = _sat_add_u64(self._scam_calls_blocked, other._scam_calls_blocked)
        self._estimated_hkd_saved = _sat_add_u64(
            self._estimated_hkd_saved, other._estimated_hkd_saved
        )
        if other._window_start_hour is not None:
            self._window_start_hour = (
                other._window_start_hour
                if self._window_start_hour is None
                else min(self._window_start_hour, other._window_start_hour)
            )
        if other._window_end_hour is not None:
            self._window_end_hour = (
                other._window_end_hour
                if self._window_end_hour is None
                else max(self._window_end_hour, other._window_end_hour)
            )

    def reset_local_wipe(self) -> None:
        self._ai_items_flagged = 0
        self._ai_links_blocked = 0
        self._calls_screened = 0
        self._scam_calls_blocked = 0
        self._estimated_hkd_saved = 0
        self._window_start_hour = None
        self._window_end_hour = None

    def ai_items_flagged(self) -> int:
        return self._ai_items_flagged

    def ai_links_blocked(self) -> int:
        return self._ai_links_blocked

    def calls_screened(self) -> int:
        return self._calls_screened

    def scam_calls_blocked(self) -> int:
        return self._scam_calls_blocked

    def estimated_hkd_saved(self) -> int:
        return self._estimated_hkd_saved

    def total_interventions(self) -> int:
        return _sat_add_u64(
            _sat_add_u64(self._ai_items_flagged, self._ai_links_blocked),
            self._scam_calls_blocked,
        )

    def cohort_region(self) -> str:
        return self._cohort_region

    def partner_id(self) -> str | None:
        return self._partner_id

    def export_grant_summary_json(self) -> str:
        partner_json = json_str(self._partner_id) if self._partner_id is not None else "null"
        parts = [
            '"schema":"verishield-gerontech-impact-v1"',
            '"grant_framework":"HK-ITF-Gerontech"',
            '"privacy_mode":"aggregate_zero_pii"',
            f'"cohort_region":{json_str(self._cohort_region)}',
            f'"partner_id":{partner_json}',
            f'"ai_items_flagged":{self._ai_items_flagged}',
            f'"ai_links_blocked":{self._ai_links_blocked}',
            f'"calls_screened":{self._calls_screened}',
            f'"scam_calls_blocked":{self._scam_calls_blocked}',
            f'"total_interventions":{self.total_interventions()}',
            f'"estimated_hkd_saved":{self._estimated_hkd_saved}',
        ]
        if self._window_start_hour is not None:
            parts.append(f'"window_start_hour":{self._window_start_hour}')
        if self._window_end_hour is not None:
            parts.append(f'"window_end_hour":{self._window_end_hour}')
        return "{" + ",".join(parts) + "}"
