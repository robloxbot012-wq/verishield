"""Educational 100% offline CLI walkthrough for `python3 -m verishield_py`.

Demonstrates every VeriShield forensic, call-screening, voice DSP, semantic
coercion, RFC 8032 Ed25519 Partner QR, threat-feed, and Gerontech impact module
step-by-step using zero external dependencies and zero network access.
"""

from __future__ import annotations

import argparse
import math
import struct
import sys

from . import (
    DEFAULT_PARTNER_ROOT_PUBKEY,
    HK_PARTNER_PRESETS,
    DeviceCapabilities,
    ThreatFeedDelta,
    VeriShieldReferenceEngine,
    demo_partner_root_keypair,
    hash_phone_indicator,
    issue_preset_partner_qr,
    sign_feed_delta,
    verify_partner_qr,
)


def _build_demo_c2pa_jpeg(claim_json: str) -> bytes:
    uuid = bytes(
        [
            0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10,
            0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
        ]
    )
    jumd_payload = uuid + b"\x03c2pa\x00"
    jumd = struct.pack(">I4s", 8 + len(jumd_payload), b"jumd") + jumd_payload
    cbor_b = claim_json.encode("utf-8")
    cbor = struct.pack(">I4s", 8 + len(cbor_b), b"cbor") + cbor_b
    inner = jumd + cbor
    jumb = struct.pack(">I4s", 8 + len(inner), b"jumb") + inner
    app11 = b"JP\x00\x01\x00\x00\x00\x01" + jumb
    return b"\xff\xd8\xff\xeb" + struct.pack(">H", len(app11) + 2) + app11 + b"\xff\xd9"


def _synth_quick_voice(cloned: bool) -> list[float]:
    sr = 16_000
    n = sr
    out = [0.0] * n
    phase = 0.0
    state = 0x123456789ABCDEF1
    f0 = 160.0
    amp = 1.0
    for i in range(n):
        t = i / sr
        if cloned and int(0.44 * n) <= i < int(0.54 * n):
            out[i] = 0.0
            continue
        state ^= (state << 13) & 0xFFFFFFFFFFFFFFFF
        state ^= state >> 7
        state ^= (state << 17) & 0xFFFFFFFFFFFFFFFF
        u = ((state >> 11) / float(1 << 53)) * 2.0 - 1.0
        if cloned:
            inst_f0 = 160.0 * (1.0 + 0.05 * math.sin(2.0 * math.pi * 0.9 * t))
            phase += 2.0 * math.pi * inst_f0 / sr
            v = sum((1.0 / (h**0.95)) * math.sin(h * phase) for h in range(1, 12))
            out[i] = max(-0.98, min(0.98, 0.22 * v + 0.002 * u))
        else:
            phase += 2.0 * math.pi * f0 * (1.0 + 0.08 * math.sin(2.0 * math.pi * 1.4 * t)) / sr
            if phase >= 2.0 * math.pi:
                phase -= 2.0 * math.pi
                f0 = 160.0 * (1.0 + 0.025 * u)
                amp = 1.0 + 0.12 * u
            v = sum((1.0 / (h**0.85)) * math.sin(h * phase) for h in range(1, 14))
            out[i] = max(-0.98, min(0.98, 0.19 * amp * v + 0.05 * u))
    return out


def run_walkthrough() -> int:
    """Runs an end-to-end educational walkthrough across all 5 VeriShield subsystems."""
    caps = DeviceCapabilities(
        ram_mb=8192,
        cpu_cores=8,
        has_npu_or_fp16=True,
        battery_percent=90,
        low_power_mode=False,
        user_opted_in_tier2=True,
    )
    engine = VeriShieldReferenceEngine(capabilities=caps, region="HK")

    print("=" * 74)
    print(" VeriShield Pure-Python Educational Reference Walkthrough (100% Offline)")
    print(" Zero third-party dependencies | Zero network sockets | Zero TTS")
    print("=" * 74)

    # 1. C2PA Provenance (AI vs Authentic Camera)
    ai_jpg = _build_demo_c2pa_jpeg(
        '{"claim_generator":"OpenAI DALL-E 3","c2pa.actions":[{"digitalSourceType":"trainedAlgorithmicMedia"}]}'
    )
    cam_jpg = _build_demo_c2pa_jpeg(
        '{"claim_generator":"Leica Camera AG Leica M11-P","c2pa.actions":[{"digitalSourceType":"digitalCapture"}]}'
    )
    v_ai = engine.analyze_image(ai_jpg)
    v_cam = engine.analyze_image(cam_jpg)
    print("\n[1] Media Provenance (C2PA / JUMBF)")
    print(f"    AI Image (DALL-E 3):  risk={v_ai.risk_level.value:14s} action={v_ai.action.value} conf={v_ai.confidence:.3f}")
    print(f"    Camera (Leica M11-P): risk={v_cam.risk_level.value:14s} action={v_cam.action.value} conf={v_cam.confidence:.3f}")

    # 2. Stage-2 Ad/Link Interception
    scam_link = engine.evaluate_link(
        "https://hsbc.com.hk.verify-alert.xyz/otp",
        "H\u200bS\u200bB\u200bC 帳戶凍結 立即驗證 轉數快異常",
        is_ad_container=True,
    )
    gov_link = engine.evaluate_link(
        "https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/",
        "香港警務處 防騙視伏器 提防假冒銀行短訊",
    )
    print("\n[2] Stage-2 Ad & Link Guard (Homograph + Zero-Width + HK Scam Lures)")
    print(f"    Phishing Ad Link:     block={str(scam_link.should_block):5s} risk={scam_link.risk_level.value:14s} modal={scam_link.modal_title_key}")
    print(f"    HK Police Advisory:   block={str(gov_link.should_block):5s} risk={gov_link.risk_level.value:14s} conf={gov_link.confidence:.3f}")

    # 3. Pre-Ring Call Shield & Voice Guard DSP
    call_spoof = engine.screen_call("00852 3456 7890", "+852 9123 4567", recent_burst_count=0)
    call_uk = engine.screen_call("+44 20 7946 0123", "+852 9123 4567", recent_burst_count=0)
    v_clone = engine.analyze_voice(_synth_quick_voice(cloned=True), 16_000)
    v_human = engine.analyze_voice(_synth_quick_voice(cloned=False), 16_000)
    print("\n[3] Call Shield & Voice Guard DSP (16 kHz LFCC + FFT Autocorrelation)")
    print(f"    00852 OFCA Spoof:     warn={str(call_spoof.should_block_or_warn):5s} risk={call_spoof.risk_level.value:14s} reasons={call_spoof.reasons}")
    print(f"    +44 Family Call:      warn={str(call_uk.should_block_or_warn):5s} risk={call_uk.risk_level.value:14s}")
    print(f"    Cloned TTS Voice:     flag={str(v_clone.is_synthetic_or_scam):5s} risk={v_clone.risk_level.value:14s} conf={v_clone.confidence:.3f}")
    print(f"    Natural Human Voice:  flag={str(v_human.is_synthetic_or_scam):5s} risk={v_human.risk_level.value:14s} conf={v_human.confidence:.3f}")

    # 4. Tier-2 Semantic Coercion Engine
    sem_scam = engine.analyze_semantic(
        "喂姨媽，猜猜我是誰呀？我換咗新號碼，唔好同阿媽講住，聽日搵你幫手周轉一下。"
    )
    sem_safe = engine.analyze_semantic(
        "阿媽，我聽日兩點陪你去匯豐銀行換存摺，順便飲茶。"
    )
    print("\n[4] Offline Semantic Coercion Engine (Tier-2 Clause-Attention)")
    print(f"    HK Guess-Who Scam:    scam={str(sem_scam.is_scam_intent):5s} risk={sem_scam.risk_level.value:14s} conf={sem_scam.confidence:.3f} tactics={sem_scam.matched_tactics}")
    print(f"    Family Bank Visit:    scam={str(sem_safe.is_scam_intent):5s} risk={sem_safe.risk_level.value:14s} conf={sem_safe.confidence:.3f}")

    # 5. Enterprise RFC 8032 Ed25519 Partner QR, .vsfeed Delta & Gerontech Impact
    kp = demo_partner_root_keypair()
    qr = issue_preset_partner_qr(HK_PARTNER_PRESETS[3], 1_700_000_000, 1_900_000_000, kp)
    partner = verify_partner_qr(qr, DEFAULT_PARTNER_ROOT_PUBKEY, 1_766_000_000)
    delta = ThreatFeedDelta(
        version=2,
        channel="hk-banking-v1",
        issued_at=1_766_000_000,
        scam_phone_hashes=[hash_phone_indicator("+852 6888 9999")],
        scam_domains=["fake-fps-bonus.vip"],
    )
    delta_bytes = delta.to_json_bytes()
    feed_report = engine.threat_feed.apply_signed_feed_delta(
        delta_bytes, sign_feed_delta(delta_bytes, kp), DEFAULT_PARTNER_ROOT_PUBKEY
    )
    print("\n[5] Enterprise Ed25519 Partner Pass, .vsfeed & Gerontech Impact")
    print(f"    Partner Verified:     {partner.partner_name} ({partner.tier_badge}) verified={partner.verified}")
    print(f"    Threat Feed Delta:    v{feed_report.previous_version} -> v{feed_report.new_version} (+{feed_report.added_domains} domain, +{feed_report.added_phone_hashes} phone hash)")
    print(f"    Gerontech Grant JSON: {engine.impact.export_grant_summary_json()}")
    print("\nAll 5 subsystems completed 100% offline with zero third-party dependencies.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m verishield_py",
        description="VeriShield Pure-Python 100% Offline Educational Reference Walkthrough",
    )
    parser.parse_args(argv)
    return run_walkthrough()


if __name__ == "__main__":
    sys.exit(main())
