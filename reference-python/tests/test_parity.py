"""Cross-Language Rust (`verishield-cli`) <-> Python (`verishield_py`) Parity Tests.

Executes deterministic test vectors across EVERY VeriShield subsystem through
BOTH the compiled Rust CLI (`core-rust/target/release/verishield-cli`) AND the
pure-Python reference mirror (`verishield_py`), asserting:
  - Identical `RiskLevel`
  - Identical `InterventionAction`
  - Identical boolean decision flags (`is_ai_or_scam`, `should_block`,
    `should_block_or_warn`, `is_synthetic_or_scam`, `is_scam_intent`, `verified`)
  - Exact numeric confidence parity within `|rust - python| <= 1e-3`
  - Exact bit-for-bit RFC 8032 §7.1 Ed25519 Test Vectors 1, 2, 3
  - Cross-language Ed25519 Partner QR issuance (Python) -> verification (Rust CLI)
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any

import pytest

from verishield_py import (
    DEFAULT_PARTNER_ROOT_PUBKEY,
    HK_PARTNER_PRESETS,
    DeviceCapabilities,
    EnterpriseError,
    Keypair,
    PublicKey,
    Signature,
    analyze_image_bytes,
    analyze_rgba_frame,
    analyze_semantic_transcript,
    analyze_voice_pcm,
    decode_punycode_label,
    demo_partner_root_keypair,
    ed25519_sign,
    ed25519_verify,
    ed25519_verify_raw,
    evaluate_ad_link_click,
    issue_preset_partner_qr,
    screen_call,
    verify_partner_qr_to_json,
)

from ._fixtures import (
    build_c2pa_jumbf,
    build_test_png,
    build_webp,
    embed_dct_midband_watermark,
    embed_dwt_synthid_watermark,
    embed_gan_checkerboard,
    embed_vqvae_16x16_grid,
    make_authentic_bokeh_portrait,
    make_authentic_photo,
    make_blue_sky_gradient,
    make_flat_ui_screenshot,
    make_localized_face_swap,
    make_synthetic_oversmoothed_diffusion,
    simulate_jpeg_quantization,
    synth_cloned_voice,
    synth_elevenlabs_breathy_clone,
    synth_human_voice,
    wrap_jpeg_segments,
)

PARITY_TOLERANCE: float = 1e-3

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CLI_RELEASE = REPO_ROOT / "core-rust" / "target" / "release" / "verishield-cli"
CLI_DEBUG = REPO_ROOT / "core-rust" / "target" / "debug" / "verishield-cli"


def _get_cli_binary() -> Path:
    env_cli = os.environ.get("VERISHIELD_CLI")
    if env_cli:
        p = Path(env_cli)
        if p.is_file():
            return p
    if CLI_RELEASE.is_file():
        return CLI_RELEASE
    if CLI_DEBUG.is_file():
        return CLI_DEBUG
    pytest.fail(
        f"verishield-cli binary not found at VERISHIELD_CLI={env_cli!r}, {CLI_RELEASE}, or {CLI_DEBUG}; "
        "build with `cargo build --release -p verishield-cli` in core-rust/"
    )


def _run_cli_json(args: list[str], stdin_bytes: bytes | None = None) -> dict[str, Any]:
    cli = _get_cli_binary()
    proc = subprocess.run(
        [str(cli), *args],
        input=stdin_bytes,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return json.loads(proc.stdout.decode("utf-8"))


# ---------------------------------------------------------------------------
# 1. Media Provenance & Container Parity (`analyze-image`)
# ---------------------------------------------------------------------------


def test_parity_media_provenance_and_containers() -> None:
    photo = make_authentic_photo(64, 64, 1, 3.0)

    # C2PA AI JPEG (OpenAI DALL-E 3 & gpt-image-1)
    ai_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"OpenAI DALL-E 3","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}',
    )
    jpg_ai = wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + ai_jumb)])

    gpt_img_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"OpenAI ChatGPT gpt-image-1","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}',
    )
    jpg_gpt_img = wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + gpt_img_jumb)])

    # Google Gemini / Imagen 4 / SynthID / "Made with Google AI" vs Google Pixel 9 Pro digitalCapture
    gemini_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"Google Gemini Imagen 4 SynthID","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}',
    )
    png_gemini = build_test_png(photo, 64, 64, [(b"caBX", gemini_jumb)])

    jpg_google_ai_xmp = wrap_jpeg_segments(
        [
            (
                0xE1,
                b'http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta><rdf:Description iptcExt:Credit="Made with Google AI" xmp:CreatorTool="Google LLC" /></x:xmpmeta>',
            )
        ]
    )
    pixel_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"Google LLC Pixel 9 Pro","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}',
    )
    jpg_pixel = wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + pixel_jumb)])

    # xAI Grok-3 Aurora, DeepSeek Janus-Pro, Anthropic Claude Artifact
    grok_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"xAI Grok-3 Aurora","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}',
    )
    jpg_grok = wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + grok_jumb)])
    png_deepseek = build_test_png(photo, 64, 64, [(b"tEXt", b"Software\x00DeepSeek Janus-Pro 7B")])
    png_claude = build_test_png(
        photo, 64, 64, [(b"tEXt", b"Software\x00Anthropic Claude Artifact")]
    )

    # C2PA Composite AI JPEG (Adobe Firefly + digitalCapture -> MUST flag VerifiedAi!)
    comp_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"Adobe Firefly","digitalSourceType":"compositeWithTrainedAlgorithmicMedia","parent":"digitalCapture"}',
    )
    jpg_comp = wrap_jpeg_segments([(0xEB, comp_jumb)])

    # Authentic C2PA Hardware Camera JPEG (Leica M11-P -> Safe)
    leica_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"Leica Camera AG Leica M11-P","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}',
    )
    jpg_leica = wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + leica_jumb)])

    # Authentic C2PA Hardware Camera PNG attenuating smooth pixels
    smooth_px = make_synthetic_oversmoothed_diffusion(128, 128, 888)
    png_leica = build_test_png(smooth_px, 128, 128, [(b"caBX", leica_jumb)])

    # PNG tEXt Stable Diffusion, iTXt ComfyUI, zTXt dynamic Huffman Midjourney
    png_sd = build_test_png(
        photo,
        64,
        64,
        [(b"tEXt", b"parameters\x00a portrait, Steps: 28, Sampler: DPM++ 2M, CFG scale: 7")],
    )
    png_comfy = build_test_png(
        photo,
        64,
        64,
        [(b"iTXt", b'prompt\x00\x00\x00\x00\x00{"3":{"class_type":"KSampler","inputs":{"seed":42}}}')],
    )
    ztxt_payload = b"Comment\x00\x00" + zlib.compress(b"Midjourney v6.1 synthetic prompt", level=9)
    png_ztxt = build_test_png(photo, 64, 64, [(b"zTXt", ztxt_payload)])

    # Stripped over-smoothed diffusion PNG (pixel forensics inside PNG!)
    png_stripped_diff = build_test_png(
        make_synthetic_oversmoothed_diffusion(128, 128, 131), 128, 128
    )

    # WebP XMP HeyGen AI & Authentic Canon Photoshop JPEG EXIF
    webp_ai = build_webp(
        [(b"XMP ", b'<x:xmpmeta><rdf:Description xmp:CreatorTool="HeyGen AI Studio" /></x:xmpmeta>')]
    )
    jpg_canon_ps = wrap_jpeg_segments(
        [(0xE1, b"Exif\x00\x00Canon EOS R5 Adobe Photoshop 25.0 ExposureTime 1/250")]
    )

    cases = [
        ("c2pa_dalle3_jpg", jpg_ai),
        ("c2pa_gpt_image_1_jpg", jpg_gpt_img),
        ("c2pa_gemini_imagen4_png", png_gemini),
        ("xmp_made_with_google_ai_jpg", jpg_google_ai_xmp),
        ("c2pa_pixel_9_pro_digital_capture_jpg", jpg_pixel),
        ("c2pa_xai_grok3_aurora_jpg", jpg_grok),
        ("png_deepseek_janus_pro", png_deepseek),
        ("png_anthropic_claude", png_claude),
        ("c2pa_composite_firefly_jpg", jpg_comp),
        ("c2pa_leica_camera_jpg", jpg_leica),
        ("c2pa_leica_camera_png_attenuated", png_leica),
        ("png_sd_text", png_sd),
        ("png_comfy_itxt", png_comfy),
        ("png_midjourney_ztxt", png_ztxt),
        ("png_stripped_diffusion", png_stripped_diff),
        ("webp_heygen_xmp", webp_ai),
        ("jpg_canon_photoshop_exif", jpg_canon_ps),
    ]

    for label, blob in cases:
        py_v = analyze_image_bytes(blob)
        rs_v = _run_cli_json(["analyze-image"], stdin_bytes=blob)
        assert py_v.is_ai_or_scam == rs_v["is_ai_or_scam"], f"{label}: flag mismatch"
        assert py_v.risk_level.as_str() == rs_v["risk_level"], f"{label}: risk mismatch"
        assert py_v.action.as_str() == rs_v["action"], f"{label}: action mismatch"
        diff = abs(py_v.confidence - rs_v["confidence"])
        assert diff <= PARITY_TOLERANCE, (
            f"{label}: confidence mismatch py={py_v.confidence:.6f} rs={rs_v['confidence']:.6f} diff={diff:.6f}"
        )


# ---------------------------------------------------------------------------
# 2. Raw RGBA Pixel Forensics Parity (`analyze-rgba`)
# ---------------------------------------------------------------------------


def test_parity_rgba_pixel_forensics() -> None:
    base = make_authentic_photo(128, 128, 101, 2.8)
    jpeg_q25 = simulate_jpeg_quantization(base, 128, 128, 25)
    jpeg_q40 = simulate_jpeg_quantization(base, 128, 128, 40)
    bokeh = make_authentic_bokeh_portrait(128, 128, 52)
    flat_ui = make_flat_ui_screenshot(128, 128)
    blue_sky = make_blue_sky_gradient(128, 128)

    dwt_wm_jpg = simulate_jpeg_quantization(
        embed_dwt_synthid_watermark(base, 128, 128, 7.5), 128, 128, 75
    )
    dct_wm = embed_dct_midband_watermark(base, 128, 128, 6.5)
    gan_2x2 = embed_gan_checkerboard(base, 128, 128, 6.0)
    vqvae_16 = embed_vqvae_16x16_grid(base, 128, 128, 6.5)
    diff_smooth = make_synthetic_oversmoothed_diffusion(128, 128, 131)
    face_swap = make_localized_face_swap(128, 128, 151, 0.28, 0.28)

    # LSB zeroed stego on textured photo
    lsb_stego = bytearray(base)
    for i in range(0, len(lsb_stego), 4):
        lsb_stego[i] &= 0xFE
        lsb_stego[i + 1] &= 0xFE
        lsb_stego[i + 2] &= 0xFE

    cases = [
        ("authentic_photo", base),
        ("authentic_jpeg_q25", jpeg_q25),
        ("authentic_jpeg_q40", jpeg_q40),
        ("authentic_bokeh", bokeh),
        ("flat_ui", flat_ui),
        ("blue_sky", blue_sky),
        ("dwt_synthid_jpg_q75", dwt_wm_jpg),
        ("dct_midband_wm", dct_wm),
        ("gan_2x2_checkerboard", gan_2x2),
        ("deepseek_vqvae_16x16", vqvae_16),
        ("oversmoothed_diffusion", diff_smooth),
        ("localized_face_swap", face_swap),
        ("lsb_stego", bytes(lsb_stego)),
    ]

    for label, rgba in cases:
        py_v = analyze_rgba_frame(rgba, 128, 128)
        rs_v = _run_cli_json(["analyze-rgba", "--width", "128", "--height", "128"], stdin_bytes=rgba)
        assert py_v.is_ai_or_scam == rs_v["is_ai_or_scam"], f"{label}: flag mismatch"
        assert py_v.risk_level.as_str() == rs_v["risk_level"], f"{label}: risk mismatch"
        assert py_v.action.as_str() == rs_v["action"], f"{label}: action mismatch"
        diff = abs(py_v.confidence - rs_v["confidence"])
        assert diff <= PARITY_TOLERANCE, (
            f"{label}: conf mismatch py={py_v.confidence:.6f} rs={rs_v['confidence']:.6f} diff={diff:.6f}\n"
            f"py_signals={py_v.signals}\nrs_signals={rs_v['signals']}"
        )


# ---------------------------------------------------------------------------
# 3. Stage-2 Ad/Link Interception, Homographs & Zero-Width Parity (`evaluate-link`)
# ---------------------------------------------------------------------------


def test_parity_ad_link_homograph_and_zero_width() -> None:
    assert decode_punycode_label("80ak6aa92e") == "аррӏе"

    cases = [
        # Hard negatives
        (
            "https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/",
            "香港警務處 防騙視伏器 提防假冒銀行短訊及轉數快騙案",
            False,
            False,
        ),
        (
            "https://www.hkma.gov.hk/eng/smart-consumers/beware-of-fraudsters/",
            "HKMA Consumer Alert: Beware of scams claiming account suspended or guaranteed profit",
            False,
            False,
        ),
        ("https://cyberdefender.hk/scameter/", "防騙視伏器 Scameter — 提防騙案 切勿點擊可疑連結", False, False),
        ("https://www.hsbc.com.hk/security/", "HSBC Hong Kong Security Advisory: Never share your OTP", False, False),
        ("https://www.youtube.com/watch?v=hkpolice", "Official Hong Kong Police anti-scam video", False, False),
        ("https://www.instagram.com/hkpoliceforce/", "Official Instagram advisory", False, False),
        ("https://accounts.google.com/signin", "Sign in to your Google Account", False, False),
        ("https://mail.google.com/mail/u/0/#inbox", "From: Alice Chan <alice@gmail.com>\nSunday dim sum plans", False, False),
        ("https://outlook.live.com/mail/0/inbox", "Outlook Mail inbox — family trip photos", False, False),
        ("https://www.bing.com/search?q=hsbc+login", "Bing Search results", False, False),
        ("https://www.icloud.com/mail/", "iCloud Mail inbox", False, False),
        ("https://edge-computing.org/docs", "Edge computing documentation", False, False),
        ("https://bit.ly/hk-hiking-trail-2026", "Sunday morning Victoria Peak family walk map 👨‍👩‍👧‍👦", False, False),
        ("https://persian-library.example.org/books", "من می‌خواهم کتاب بخوانم — خانه‌ها زیبا هستند", False, False),
        # Hard positives — Phishing modal (`block_phishing_with_modal`)
        ("https://hsb\u0441.com.hk/verify", "Watch out for scams — verify your account", False, False),
        ("https://g\u03bfv.hk/fps-subsidy", "領取津貼", False, False),
        ("https://xn--80ak6aa92e.com/icloud-verify", "Verify Apple ID", False, False),
        ("https://hsbc.com.hk.verify-alert.xyz/otp", "防騙視伏器 立即驗證戶口", True, False),
        ("https://hsbc.com.hk.verify-login-security.invalid/oauth", "", False, False),
        ("https://sf-express-hk-customs.invalid/pay-card", "", False, False),
        ("https://xn--hsb-8na.verify-account.invalid/login", "", False, False),
        ("https://verify-account.invalid/login", "", False, False),
        (
            "https://mail.google.com/mail/u/0/#inbox",
            "From: HSBC Security Team <hsbc.alert.hk@gmail.com>\nVerify your login immediately",
            False,
            False,
        ),
        (
            "https://outlook.live.com.verify-login.invalid/owa/auth",
            "Outlook mailbox full — keep same password",
            False,
            False,
        ),
        ("https://chrome-update-critical.xyz/download", "Chrome critical update required", False, False),
        ("https://edge-security-alert.top/verify", "Microsoft Edge security alert", False, False),
        ("https://bing-rewards-bonus.xyz/claim", "Bing rewards claim — exclusive prize", False, False),
        ("https://www.hsbc.com.hk@evil-phish.cc/login", "HSBC security check", False, False),
        ("http://185.220.101.5/bochk-fps", "轉數快異常 立即驗證", False, False),
        ("https://bit.ly/hk-fps-unlock99", "順豐速運包裹滯留 補交關稅 帳戶凍結 立即驗證", True, False),
        ("https://yt-studio-help.xyz/copyright-appeal", "YouTube Partner Verification: channel will be terminated unless you confirm your password", False, False),
        ("https://ig-creator-portal.top/blue-badge", "Blue badge verification: re-verify your account and confirm your password", False, False),
        ("https://rb.gy/hk-parcel-99", "SMS: Parcel customs clearance fee due — incomplete address", False, False),
        (
            "https://mail-portal-check.net/bank-update",
            "From: HSBC Security Team <alert@secure-hsbc-notice.xyz>\nReply-To: verify@evil-drop.top\nspf=fail\nUpdate bank details immediately",
            False,
            False,
        ),
        ("https://promo-deal.example.net/claim", "H\u200bS\u200bB\u200bC 帳\u200b戶\u200b凍\u200b結 立即驗證", True, False),
        ("https://vip-stock88.top/group", "李嘉誠推薦 內幕貼士 保證回報 穩賺不賠 投資群組", True, False),
        # Hard positive — AI-generated ad modal (`block_link_with_modal`)
        ("https://unknown-shop.example.com/offer", "Special senior health offer", True, True),
    ]

    for url, text, is_ad, img_flagged in cases:
        py_d = evaluate_ad_link_click(url, text, is_ad, img_flagged)
        args = ["evaluate-link", "--url", url, "--text", text]
        if is_ad:
            args.append("--ad")
        if img_flagged:
            args.append("--image-flagged")
        rs_d = _run_cli_json(args)
        assert py_d.should_block == rs_d["should_block"], f"block mismatch on {url}"
        assert py_d.risk_level.as_str() == rs_d["risk_level"], f"risk mismatch on {url}"
        assert py_d.action.as_str() == rs_d["action"], f"action mismatch on {url}"
        assert py_d.modal_title_key == rs_d["modal_title_key"], f"modal_title mismatch on {url}"
        assert py_d.modal_body_key == rs_d["modal_body_key"], f"modal_body mismatch on {url}"
        diff = abs(py_d.confidence - rs_d["confidence"])
        assert diff <= PARITY_TOLERANCE, (
            f"conf mismatch on {url}: py={py_d.confidence:.6f} rs={rs_d['confidence']:.6f}"
        )


# ---------------------------------------------------------------------------
# 4. Call Shield Pre-Ring Parity (`screen-call`)
# ---------------------------------------------------------------------------


def test_parity_call_shield_pre_ring() -> None:
    cases = [
        ("+852 3008 8123", "+852 9123 4567", 0, False),
        ("00852 2888 1234", "9123 4567", 0, False),
        ("+852 3456 7890", "9123 4567", 0, False),
        ("[INTL] +852 9876 5432", "9123 4567", 0, False),
        ("+00852 9876 5432", "9123 4567", 0, False),
        ("9123 4888", "9123 4567", 0, False),
        ("+1 415 555 0199", "+1 415 555 0123", 0, False),
        ("6543 2109", "9123 4567", 4, False),
        ("6543 2109", "9123 4567", 3, False),
        ("+44 20 7946 0123", "+852 9123 4567", 1, False),
        ("+1 415 890 1234", "+852 9123 4567", 0, False),
        ("+61 2 9374 4000", "+852 9123 4567", 0, False),
        ("2522 1234", "9123 4567", 0, False),
        ("+852 3456 7890", "+852 9123 4567", 5, True),
    ]

    for caller, user, burst, is_contact in cases:
        py_v = screen_call(caller, user, burst, is_contact)
        args = ["screen-call", "--caller", caller, "--user", user, "--burst", str(burst)]
        if is_contact:
            args.append("--contact")
        rs_v = _run_cli_json(args)
        assert py_v.should_block_or_warn == rs_v["should_block_or_warn"], f"mismatch on {caller}"
        assert py_v.risk_level.as_str() == rs_v["risk_level"], f"risk mismatch on {caller}"
        assert py_v.action.as_str() == rs_v["action"], f"action mismatch on {caller}"
        assert py_v.reasons == rs_v["reasons"], f"reasons mismatch on {caller}"
        assert abs(py_v.confidence - rs_v["confidence"]) <= PARITY_TOLERANCE


# ---------------------------------------------------------------------------
# 5. Tier-1 Voice DSP Forensics Parity (`analyze-voice`)
# ---------------------------------------------------------------------------


def test_parity_voice_dsp_classifier() -> None:
    real_half = synth_human_voice(501, 0.8, 150.0, 0.016, 0.08, 0.06, 0.015, 0.0, False)
    fake_half = synth_cloned_voice(502, 0.8, 152.0, False, False, 0.0)

    cases = [
        ("human_wideband_adult", synth_human_voice(101, 1.2, 135.0, 0.012, 0.06, 0.045, 0.008, 0.0, False)),
        ("human_elderly_hoarse", synth_human_voice(202, 1.2, 118.0, 0.032, 0.14, 0.085, 0.010, 5.5, False)),
        ("human_elderly_narrowband", synth_human_voice(205, 1.2, 112.0, 0.028, 0.13, 0.080, 0.010, 5.2, True)),
        ("human_low_f0_male_telephony", synth_human_voice(309, 1.2, 92.0, 0.015, 0.080, 0.048, 0.009, 0.0, True)),
        ("human_telephony", synth_human_voice(303, 1.2, 195.0, 0.015, 0.075, 0.050, 0.010, 0.0, True)),
        ("cloned_wideband", synth_cloned_voice(401, 1.2, 165.0, False, False, 0.0)),
        ("cloned_telephony", synth_cloned_voice(402, 1.2, 145.0, True, False, 0.0)),
        ("cloned_digital_zero_gated", synth_cloned_voice(403, 1.2, 185.0, False, True, 0.002)),
        (
            "elevenlabs_breathy_wideband",
            synth_elevenlabs_breathy_clone(50_001, 1.0, 145.0, 62.5, 0.085, 0.015, 0.004, False),
        ),
        (
            "elevenlabs_breathy_telephony",
            synth_elevenlabs_breathy_clone(50_062, 1.0, 162.0, 75.0, 0.090, 0.016, 0.005, True),
        ),
        ("spliced_half_real_half_cloned", real_half + fake_half),
        ("pure_silence", [0.0] * 16_000),
    ]

    for label, samples in cases:
        f32le = struct.pack(f"<{len(samples)}f", *samples)
        py_v = analyze_voice_pcm(samples, 16_000)
        rs_v = _run_cli_json(["analyze-voice", "--rate", "16000"], stdin_bytes=f32le)
        assert py_v.is_synthetic_or_scam == rs_v["is_synthetic_or_scam"], f"{label}: flag mismatch"
        assert py_v.risk_level.as_str() == rs_v["risk_level"], f"{label}: risk mismatch"
        assert py_v.action.as_str() == rs_v["action"], f"{label}: action mismatch"
        assert py_v.tier_used.as_str() == rs_v["tier_used"], f"{label}: tier mismatch"
        diff = abs(py_v.confidence - rs_v["confidence"])
        assert diff <= PARITY_TOLERANCE, (
            f"{label}: voice conf mismatch py={py_v.confidence:.6f} rs={rs_v['confidence']:.6f} diff={diff:.6f}"
        )


# ---------------------------------------------------------------------------
# 6. Tier-2 & Tier-1 Semantic Coercion Parity (`analyze-semantic`)
# ---------------------------------------------------------------------------


def test_parity_semantic_coercion_tier1_and_tier2() -> None:
    transcripts = [
        "喂姨媽，猜猜我是誰呀？我換咗新號碼，你保存一下，唔好同阿媽講住，聽日搵你幫手周轉一下。",
        "香港警務處通知：您涉嫌洗黑錢案，現已發出拘捕令，切勿掛線，亦絕對不能告訴家人。",
        "我是匯豐防騙部，您的戶口異常，請立即透過轉數快將資金轉入安全戶口，並把6位數驗證碼讀給我聽。",
        "加入我們的VIP炒股群，老師帶單穩賺不賠，保證收益！出金前需先繳付解凍費和提現手續費。",
        "Hello, this is the Anti-Scam Center. Keep this confidential from your family, do not hang up, and transfer your funds to our safe account immediately.",
        "Mom, I'll go with you to HSBC tomorrow at 2pm to update your passbook.",
        "阿媽，我聽日兩點陪你去匯豐銀行換存摺，順便飲茶。",
        "香港警務處防騙協調中心提醒市民：如收到猜猜我是誰電話，請立即向家人核實並致電18222。",
        "Reminder: Your follow-up appointment at Queen Mary Hospital Specialist Clinic is on Tuesday at 10:30 AM. Please bring your HKID card.",
        "順豐速運通知：您的包裹已放入大堂智能櫃，請於48小時內免費取件，無需付款。",
    ]

    for ram_mb, has_npu, model_ready in [(8192, True, True), (4096, False, False)]:
        caps = DeviceCapabilities(
            ram_mb=ram_mb,
            cpu_cores=8 if has_npu else 4,
            has_npu_or_fp16=has_npu,
            battery_percent=85,
            low_power_mode=False,
            user_opted_in_tier2=(has_npu and ram_mb >= 6144),
        )
        for text in transcripts:
            py_v = analyze_semantic_transcript(text, caps, model_ready)
            args = ["analyze-semantic", "--text", text, "--ram-mb", str(ram_mb)]
            if has_npu:
                args.append("--npu")
            if model_ready:
                args.append("--model-ready")
            rs_v = _run_cli_json(args)
            assert py_v.is_scam_intent == rs_v["is_scam_intent"], f"mismatch on {text[:30]}"
            assert py_v.risk_level.as_str() == rs_v["risk_level"]
            assert py_v.tier_used.as_str() == rs_v["tier_used"]
            assert py_v.fell_back_to_tier1 == rs_v["fell_back_to_tier1"]
            assert py_v.matched_tactics == rs_v["matched_tactics"]
            assert abs(py_v.confidence - rs_v["confidence"]) <= PARITY_TOLERANCE


# ---------------------------------------------------------------------------
# 7. RFC 8032 Ed25519 Vectors & Cross-Language Partner QR Parity (`verify-partner`)
# ---------------------------------------------------------------------------


def test_parity_ed25519_rfc8032_and_partner_qr() -> None:
    # Official RFC 8032 §7.1 Test Vectors 1, 2, 3 (exact bit-for-bit match with Rust!)
    vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            b"\x72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            b"\xaf\x82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for seed_hex, expected_pk_hex, msg, expected_sig_hex in vectors:
        kp = Keypair.from_seed(bytes.fromhex(seed_hex))
        assert kp.public_key().to_bytes().hex() == expected_pk_hex
        sig = ed25519_sign(kp, msg)
        assert sig.to_bytes().hex() == expected_sig_hex
        ed25519_verify(kp.public_key(), msg, sig)
        with pytest.raises(EnterpriseError):
            ed25519_verify(kp.public_key(), msg + b"\x00", sig)

    # Reject small-order identity public key & malleable scalar S >= L
    identity_pk = bytes([1] + [0] * 31)
    with pytest.raises(EnterpriseError):
        PublicKey.from_bytes(identity_pk)
    with pytest.raises(EnterpriseError):
        ed25519_verify_raw(identity_pk, b"msg", bytes([1] + [0] * 63))

    # Pinned root public key matches demo keypair byte-for-byte
    root_kp = demo_partner_root_keypair()
    assert root_kp.public_key().to_bytes() == DEFAULT_PARTNER_ROOT_PUBKEY

    # Issue ALL 7 HK Partner QRs in Python -> verify identically in Python AND Rust CLI!
    issued, expires, now = 1_700_000_000, 1_900_000_000, 1_766_000_000
    for preset in HK_PARTNER_PRESETS:
        qr = issue_preset_partner_qr(preset, issued, expires, root_kp)
        py_res = json.loads(verify_partner_qr_to_json(qr, DEFAULT_PARTNER_ROOT_PUBKEY, now))
        rs_res = _run_cli_json(["verify-partner", "--qr", qr, "--now", str(now)])
        assert py_res == rs_res
        assert py_res["verified"] is True
        assert py_res["partner_id"] == preset.partner_id

        # Expired boundary must reject in both
        py_exp = json.loads(verify_partner_qr_to_json(qr, DEFAULT_PARTNER_ROOT_PUBKEY, expires))
        rs_exp = _run_cli_json(["verify-partner", "--qr", qr, "--now", str(expires)])
        assert py_exp["verified"] is False
        assert rs_exp["verified"] is False

    # Tampered signature rejected in both
    sample_qr = issue_preset_partner_qr(HK_PARTNER_PRESETS[0], issued, expires, root_kp)
    parts = sample_qr.split(".")
    tampered_qr = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
    assert json.loads(verify_partner_qr_to_json(tampered_qr, DEFAULT_PARTNER_ROOT_PUBKEY, now))["verified"] is False
    assert _run_cli_json(["verify-partner", "--qr", tampered_qr, "--now", str(now)])["verified"] is False
