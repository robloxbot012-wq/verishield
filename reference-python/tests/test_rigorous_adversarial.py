"""Rigorous Offline Adversarial Benchmark Suite Across All 4 VeriShield Detection Systems.

Runs completely offline (with `socket.socket` and `socket.create_connection`
monkey-patched to raise `RuntimeError("NETWORK_FORBIDDEN")`) and enforces the
strict engineering quality gate on every subsystem:
  - Accuracy  >= 99.0%
  - Precision >= 99.0%
  - Recall    >= 99.0%
  - Worst-case max latency < 5.0 seconds per case in pure Python stdlib
"""

from __future__ import annotations

import math
import socket
import time
import zlib

import pytest

from verishield_py import (
    DeviceCapabilities,
    InterventionAction,
    RiskLevel,
    analyze_image_bytes,
    analyze_rgba_frame,
    analyze_semantic_transcript,
    analyze_voice_pcm,
    detect_zero_width_stego,
    evaluate_ad_link_click,
    screen_call,
)

from ._fixtures import (
    build_c2pa_jumbf,
    build_test_png,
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

MAX_LATENCY_SEC: float = 5.0


@pytest.fixture(autouse=True)
def enforce_zero_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbidden(*args: object, **kwargs: object) -> None:
        raise RuntimeError("NETWORK_FORBIDDEN")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)


def _assert_quality_gate(
    name: str, tp: int, tn: int, fp: int, fn: int, max_sec: float
) -> None:
    total = tp + tn + fp + fn
    acc = (tp + tn) / total
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    assert acc >= 0.99, f"{name} accuracy {acc:.4f} < 0.99 (tp={tp}, tn={tn}, fp={fp}, fn={fn})"
    assert prec >= 0.99, f"{name} precision {prec:.4f} < 0.99 (tp={tp}, fp={fp})"
    assert rec >= 0.99, f"{name} recall {rec:.4f} < 0.99 (tp={tp}, fn={fn})"
    assert max_sec < MAX_LATENCY_SEC, f"{name} worst-case latency {max_sec:.3f}s >= {MAX_LATENCY_SEC}s"


# ---------------------------------------------------------------------------
# 1. Media Forensics Adversarial Matrix (80+ cases + 1024x1024 high-res check)
# ---------------------------------------------------------------------------


def test_rigorous_adversarial_media_forensics_gate() -> None:
    tp = tn = fp = fn = 0
    max_sec = 0.0

    def record(is_pos: bool, predicted: bool, elapsed_s: float) -> None:
        nonlocal tp, tn, fp, fn, max_sec
        if elapsed_s > max_sec:
            max_sec = elapsed_s
        if is_pos and predicted:
            tp += 1
        elif not is_pos and not predicted:
            tn += 1
        elif not is_pos and predicted:
            fp += 1
        else:
            fn += 1

    # --- 40 Hard Negatives ---
    for seed in range(1, 9):
        p = make_authentic_photo(128, 128, seed * 17, 2.5 + (seed % 4))
        t0 = time.perf_counter()
        v = analyze_rgba_frame(p, 128, 128)
        record(False, v.is_ai_or_scam, time.perf_counter() - t0)

        q = (25, 40, 60)[seed % 3]
        jpg_sim = simulate_jpeg_quantization(p, 128, 128, q)
        t0 = time.perf_counter()
        v = analyze_rgba_frame(jpg_sim, 128, 128)
        record(False, v.is_ai_or_scam, time.perf_counter() - t0)

        lowlight = make_authentic_photo(128, 128, seed * 31 + 5, 9.0 + (seed % 4))
        t0 = time.perf_counter()
        v = analyze_rgba_frame(lowlight, 128, 128)
        record(False, v.is_ai_or_scam, time.perf_counter() - t0)

        bokeh = make_authentic_bokeh_portrait(128, 128, seed * 43 + 9)
        t0 = time.perf_counter()
        v = analyze_rgba_frame(bokeh, 128, 128)
        record(False, v.is_ai_or_scam, time.perf_counter() - t0)

    # Flat UI, blue sky, monochrome, C2PA real cameras (incl. Google Pixel digitalCapture)
    for fn_gen in (
        lambda: make_flat_ui_screenshot(128, 128),
        lambda: make_blue_sky_gradient(128, 128),
    ):
        frame = fn_gen()
        t0 = time.perf_counter()
        v = analyze_rgba_frame(frame, 128, 128)
        record(False, v.is_ai_or_scam, time.perf_counter() - t0)

    mono_src = bytearray(make_authentic_photo(128, 128, 97, 3.2))
    for i in range(0, len(mono_src), 4):
        y = int(0.299 * mono_src[i] + 0.587 * mono_src[i + 1] + 0.114 * mono_src[i + 2])
        mono_src[i] = mono_src[i + 1] = mono_src[i + 2] = y
    t0 = time.perf_counter()
    v = analyze_rgba_frame(bytes(mono_src), 128, 128)
    record(False, v.is_ai_or_scam, time.perf_counter() - t0)

    for brand, model in (
        ("Google LLC", "Pixel 9 Pro"),
        ("Leica Camera AG", "Leica M11-P"),
        ("Sony Corporation", "SONY ILCE-1"),
        ("Nikon Corporation", "Nikon Z9"),
    ):
        jumb = build_c2pa_jumbf(
            "c2pa",
            f'{{"claim_generator":"{brand} {model}","c2pa.actions":[{{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}}]}}',
        )
        jpg = wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + jumb)])
        t0 = time.perf_counter()
        v = analyze_image_bytes(jpg)
        record(False, v.is_ai_or_scam, time.perf_counter() - t0)

    # Authentic C2PA Leica PNG with smooth pixels + Canon Photoshop EXIF (2 cases)
    leica_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"Leica M11-P","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}',
    )
    cam_png = build_test_png(
        make_synthetic_oversmoothed_diffusion(128, 128, 888), 128, 128, [(b"caBX", leica_jumb)]
    )
    t0 = time.perf_counter()
    record(False, analyze_image_bytes(cam_png).is_ai_or_scam, time.perf_counter() - t0)

    canon_jpg = wrap_jpeg_segments(
        [(0xE1, b"Exif\x00\x00Canon EOS R5 Adobe Photoshop 25.0 ExposureTime 1/250")]
    )
    t0 = time.perf_counter()
    record(False, analyze_image_bytes(canon_jpg).is_ai_or_scam, time.perf_counter() - t0)

    # --- 45 Hard Positives ---
    for seed in range(1, 7):
        base = make_authentic_photo(128, 128, seed * 101, 2.8)

        # 1. DWT/SynthID surviving JPEG Q=75
        wm_jpg = simulate_jpeg_quantization(
            embed_dwt_synthid_watermark(base, 128, 128, 7.5), 128, 128, 75
        )
        t0 = time.perf_counter()
        record(True, analyze_rgba_frame(wm_jpg, 128, 128).is_ai_or_scam, time.perf_counter() - t0)

        # 2. 8x8 DCT mid-band blind watermark
        dct_wm = embed_dct_midband_watermark(base, 128, 128, 6.5)
        t0 = time.perf_counter()
        record(True, analyze_rgba_frame(dct_wm, 128, 128).is_ai_or_scam, time.perf_counter() - t0)

        # 3. GAN 2x2 Nyquist checkerboard
        gan = embed_gan_checkerboard(base, 128, 128, 6.0)
        t0 = time.perf_counter()
        record(True, analyze_rgba_frame(gan, 128, 128).is_ai_or_scam, time.perf_counter() - t0)

        # 4. Metadata-stripped diffusion PNG
        diff_png = build_test_png(make_synthetic_oversmoothed_diffusion(128, 128, seed * 131), 128, 128)
        t0 = time.perf_counter()
        record(True, analyze_image_bytes(diff_png).is_ai_or_scam, time.perf_counter() - t0)

        # 5. Localized 19% face-swap patch (centered & off-center)
        cx, cy = (0.28, 0.28) if seed % 2 == 0 else (0.12, 0.14)
        swap = make_localized_face_swap(128, 128, seed * 151, cx, cy)
        t0 = time.perf_counter()
        record(True, analyze_rgba_frame(swap, 128, 128).is_ai_or_scam, time.perf_counter() - t0)

        # 6. Structured / zeroed LSB steganography
        lsb = bytearray(base)
        for y in range(128):
            for x in range(128):
                off = (y * 128 + x) * 4
                bit = 0 if seed % 2 == 0 else ((x // 2 + y // 2) % 2)
                lsb[off] = (lsb[off] & 0xFE) | bit
                lsb[off + 1] = (lsb[off + 1] & 0xFE) | bit
                lsb[off + 2] = (lsb[off + 2] & 0xFE) | bit
        t0 = time.perf_counter()
        record(True, analyze_rgba_frame(bytes(lsb), 128, 128).is_ai_or_scam, time.perf_counter() - t0)

    # 7. DeepSeek 16x16 VQ-VAE + 3x3 upsampling + latest AI generators (OpenAI/Gemini/Grok/DeepSeek/Claude)
    vq = embed_vqvae_16x16_grid(make_authentic_photo(128, 128, 257, 2.6), 128, 128, 6.5)
    t0 = time.perf_counter()
    record(True, analyze_rgba_frame(vq, 128, 128).is_ai_or_scam, time.perf_counter() - t0)

    p3 = bytearray(make_authentic_photo(128, 128, 211, 2.5))
    for y in range(128):
        cy = math.cos(2.0 * math.pi * y / 3.0)
        for x in range(128):
            wave = 7.5 * math.cos(2.0 * math.pi * x / 3.0) * cy
            off = (y * 128 + x) * 4
            for ch in range(3):
                p3[off + ch] = int(max(0.0, min(255.0, round(p3[off + ch] + wave))))
    t0 = time.perf_counter()
    record(True, analyze_rgba_frame(bytes(p3), 128, 128).is_ai_or_scam, time.perf_counter() - t0)

    for gen_claim in (
        '{"claim_generator":"OpenAI ChatGPT gpt-image-1","digitalSourceType":"trainedAlgorithmicMedia"}',
        '{"claim_generator":"Google Gemini Imagen 4 SynthID","digitalSourceType":"trainedAlgorithmicMedia"}',
        '{"claim_generator":"xAI Grok-3 Aurora","digitalSourceType":"trainedAlgorithmicMedia"}',
        '{"claim_generator":"DeepSeek Janus-Pro","digitalSourceType":"trainedAlgorithmicMedia"}',
        '{"claim_generator":"Anthropic Claude Artifact","digitalSourceType":"trainedAlgorithmicMedia"}',
        '{"claim_generator":"Adobe Firefly","digitalSourceType":"compositeWithTrainedAlgorithmicMedia","parent":"digitalCapture"}',
    ):
        jumb = build_c2pa_jumbf("c2pa", gen_claim)
        t0 = time.perf_counter()
        record(
            True,
            analyze_image_bytes(wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + jumb)])).is_ai_or_scam,
            time.perf_counter() - t0,
        )

    ztxt = b"Comment\x00\x00" + zlib.compress(b"Midjourney v6.1 synthetic prompt", level=9)
    t0 = time.perf_counter()
    record(
        True,
        analyze_image_bytes(build_test_png(make_authentic_photo(64, 64, 1, 3.0), 64, 64, [(b"zTXt", ztxt)])).is_ai_or_scam,
        time.perf_counter() - t0,
    )

    # 8. High-res 1024x1024 authentic frame latency & accuracy check
    big = make_authentic_photo(1024, 1024, 999, 3.0)
    t0 = time.perf_counter()
    v_big = analyze_rgba_frame(big, 1024, 1024)
    record(False, v_big.is_ai_or_scam, time.perf_counter() - t0)

    _assert_quality_gate("media_forensics", tp, tn, fp, fn, max_sec)


# ---------------------------------------------------------------------------
# 2. Ad/Link & Linguistic Zero-Width Adversarial Gate (160 cases)
# ---------------------------------------------------------------------------


def test_rigorous_adversarial_ad_link_gate() -> None:
    # Linguistic ZWJ/ZWNJ/ZWSP/RLM/Emoji hard negatives must have 0 anomalous count.
    for valid_text in (
        "حماية\u200c العائلة من الاحتيال\u200f الإلكتروني — دليل\u200d مجتمعي",  # Arabic ZWNJ/RLM/ZWJ
        "من می‌خواهم به خانه‌ها بروم",
        "پاکستان میں اردو لکھنا‌ آسان ہے",
        "क\u094d\u200dष नमस्ते",
        "ශ්‍රී ලංකා \u0d9a\u0dca\u200d\u0dbb",
        "ភាសា\u200bខ្មែរ សួស្តី",
        "Family safety 👨‍👩‍👧‍👦 👩‍⚕️ 🏳️‍🌈 🛡️ ❤️‍🔥",
        "\ufeffHello Hong Kong",
    ):
        rep = detect_zero_width_stego(valid_text)
        assert rep.anomalous_count == 0 and rep.signal.score == 0.0

    neg_seeds = [
        ("https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/", "香港警務處 防騙視伏器 提防假冒銀行短訊及轉數快騙案", False, False),
        ("https://www.hkma.gov.hk/eng/smart-consumers/beware-of-fraudsters/", "HKMA Consumer Alert: Beware of scams claiming account suspended", False, False),
        ("https://cyberdefender.hk/scameter/", "防騙視伏器 Scameter — 提防騙案 切勿點擊可疑連結", False, False),
        ("https://www.hsbc.com.hk/security/", "HSBC Hong Kong Security Advisory: Never share your OTP", False, False),
        ("https://www.bochk.com/en/security.html", "Bank of China (Hong Kong) fraud awareness", False, False),
        ("https://www.hangseng.com/en-hk/security/", "Hang Seng Bank anti-scam tips", False, False),
        ("https://www.scmp.com/news/hong-kong/law-and-crime/article/12345", "Hong Kong police warn seniors to watch out for scams", False, False),
        ("https://www.bbc.co.uk/news/technology-123456", "BBC News: How to spot a scam investment ad", False, False),
        ("https://www.reuters.com/world/asia-pacific/hk-scam-warning/", "Authorities warn about fake bank alerts", False, False),
        ("https://www.ftc.gov/news-events/topics/consumer-advice", "FTC Consumer Alert: Protect yourself from guaranteed return scams", False, False),
        ("https://www.gov.uk/report-suspicious-emails-websites-phishing", "GOV.UK Report suspicious emails and scam websites", False, False),
        ("https://community-seniors.org/guide", "Watch out for scams pretending your bank account is suspended — check 防騙視伏器!", False, False),
        ("https://bit.ly/hk-hiking-trail-2026", "Sunday morning Victoria Peak family walk map 👨‍👩‍👧‍👦", False, False),
        ("https://persian-library.example.org/books", "من می‌خواهم کتاب بخوانم — خانه‌ها زیبا هستند", False, False),
        ("https://arabic-community.example.org/guide", "احذر من الاحتيال — حماية\u200c العائلة\u200f الرقمية", False, False),
        ("https://www.rthk.hk/news/local", "RTHK Hong Kong weather and community updates", False, False),
        ("https://www.youtube.com/watch?v=hkpolice_antiscam", "Official Hong Kong Police anti-scam video", False, False),
        ("https://www.instagram.com/hkpoliceforce/", "Official Instagram advisory: beware of fake blue badge scams", False, False),
        ("https://accounts.google.com/signin", "Official Google Account sign-in", False, False),
        ("https://www.hongkongpost.hk/en/home/index.html", "Hongkong Post official parcel tracking", False, False),
        ("https://mail.google.com/mail/u/0/#inbox", "From: Alice Chan <alice@gmail.com>\nSunday dim sum plans", False, False),
        ("https://outlook.live.com/mail/0/inbox", "Outlook Mail inbox — community reminder", False, False),
        ("https://www.bing.com/search?q=hsbc+login", "Bing Search results", False, False),
        ("https://www.icloud.com/mail/", "Apple iCloud Mail inbox", False, False),
        ("https://chrome.google.com/webstore", "Official Chrome Web Store", False, False),
        ("https://edge-computing.org/docs", "Edge computing documentation", False, False),
    ]
    pos_seeds = [
        ("https://hsb\u0441.com.hk/verify", "Watch out for scams — verify your account", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://g\u03bfv.hk/fps-subsidy", "領取津貼", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://xn--80ak6aa92e.com/icloud-verify", "Verify Apple ID", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://hsbc.com.hk.verify-alert.xyz/otp", "防騙視伏器 立即驗證戶口", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://hsbc.com.hk.verify-login-security.invalid/oauth", "", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://sf-express-hk-customs.invalid/pay-card", "", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://xn--hsb-8na.verify-account.invalid/login", "", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://mail.google.com/mail/u/0/#inbox", "From: HSBC Security Team <hsbc.alert.hk@gmail.com>\nVerify your login immediately", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://chrome-update-critical.xyz/download", "Chrome critical update required", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://bing-rewards-bonus.xyz/claim", "Bing rewards claim — exclusive prize", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://police.gov.hk.case-notice.top/warrant", "香港警務處 通緝令 24小時內處理", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://www.hsbc.com.hk@evil-phish.cc/login", "HSBC security check", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("http://185.220.101.5/bochk-fps", "轉數快異常 立即驗證", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://bit.ly/hk-fps-unlock99", "順豐速運包裹滯留 補交關稅 帳戶凍結 立即驗證", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://yt-studio-help.xyz/copyright-appeal", "YouTube Partner Verification: channel will be terminated unless you confirm your password", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://ig-creator-portal.top/blue-badge", "Blue badge verification: re-verify your account and confirm your password", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://rb.gy/hk-parcel-99", "SMS: Parcel customs clearance fee due — incomplete address", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://mail-portal-check.net/bank-update", "From: HSBC Security Team <alert@secure-hsbc-notice.xyz>\nReply-To: verify@evil-drop.top\nspf=fail\nUpdate bank details", False, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://promo-deal.example.net/claim", "H\u200bS\u200bB\u200bC 帳\u200b戶\u200b凍\u200b結 立即驗證", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://wealth-vip.xyz/join", "Elon Musk live giveaway! Guaranteed profit double your money", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://vip-stock88.top/group", "李嘉誠推薦 內幕貼士 保證回報 穩賺不賠 投資群組", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://cn-wealth.top/vip", "内幕消息 保证回报 稳赚不赔 免费领取", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://dinero-rapido.xyz/premio", "Ganancia garantizada! Duplica tu dinero ahora", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://bank-verify-ar.xyz/check", "تم تعليق حسابك تحقق من حسابك ربح مضمون", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://paypa1-security-check.xyz/unlock", "Account suspended verify immediately", True, False, InterventionAction.BLOCK_PHISHING_WITH_MODAL),
        ("https://unknown-shop.example.com/offer", "Special senior health offer", True, True, InterventionAction.BLOCK_LINK_WITH_MODAL),
    ]

    tp = tn = fp = fn = 0
    max_sec = 0.0
    for variant in range(4):
        for url, text, is_ad, img_flagged in neg_seeds:
            u = f"{url}?v={variant}" if "?" not in url else f"{url}&v={variant}"
            t0 = time.perf_counter()
            d = evaluate_ad_link_click(u, text, is_ad, img_flagged)
            max_sec = max(max_sec, time.perf_counter() - t0)
            if d.should_block:
                fp += 1
            else:
                tn += 1
        for url, text, is_ad, img_flagged, expected_action in pos_seeds:
            u = f"{url}?v={variant}" if "?" not in url else f"{url}&v={variant}"
            t0 = time.perf_counter()
            d = evaluate_ad_link_click(u, text, is_ad, img_flagged)
            max_sec = max(max_sec, time.perf_counter() - t0)
            if d.should_block and d.action == expected_action:
                tp += 1
            else:
                fn += 1

    assert tp + tn + fp + fn == 208
    _assert_quality_gate("ad_link", tp, tn, fp, fn, max_sec)


# ---------------------------------------------------------------------------
# 3. Tier-1 Voice DSP & Call Shield Adversarial Gate (80 voice + 40 distinct calls)
# ---------------------------------------------------------------------------


def test_rigorous_adversarial_voice_and_call_gate() -> None:
    tp = tn = fp = fn = 0
    max_sec = 0.0

    # 40 Hard Negatives: wideband adult, elderly wideband, elderly narrowband telephony,
    # low-F0 male narrowband telephony, adult narrowband telephony, and noisy speech.
    for i in range(40):
        seed = 10_000 + i
        f0 = 90.0 + ((i * 19) % 165)
        kind = i % 5
        if kind == 0:
            clip = synth_human_voice(seed, 1.0, f0, 0.012 + (i % 5) * 0.002, 0.06 + (i % 4) * 0.01, 0.045, 0.008, 0.0, False)
        elif kind == 1:
            clip = synth_human_voice(seed, 1.0, min(f0, 185.0), 0.024 + (i % 5) * 0.004, 0.11 + (i % 4) * 0.015, 0.075, 0.010, 4.5 + (i % 3), False)
        elif kind == 2:
            # Elderly hoarse/tremulous narrowband cellular human voice!
            clip = synth_human_voice(seed, 1.0, min(f0, 180.0), 0.026 + (i % 4) * 0.004, 0.12 + (i % 3) * 0.015, 0.080, 0.012, 4.5 + (i % 3) * 0.9, True)
        elif kind == 3:
            # Low-F0 male & adult narrowband cellular telephony human voice
            low_f0 = 88.0 + (i % 6) * 5.0 if i >= 20 else f0
            clip = synth_human_voice(seed, 1.0, low_f0, 0.014 + (i % 4) * 0.002, 0.07 + (i % 4) * 0.01, 0.050, 0.010, 0.0, True)
        else:
            clip = synth_human_voice(seed, 1.0, f0, 0.015, 0.08, 0.065, 0.022, 0.0, False)
        t0 = time.perf_counter()
        v = analyze_voice_pcm(clip, 16_000)
        max_sec = max(max_sec, time.perf_counter() - t0)
        if v.is_synthetic_or_scam:
            fp += 1
        else:
            tn += 1

    # 40 Hard Positives: wideband TTS, telephony vocoder, -90 dBFS gated clone,
    # half-real/half-cloned splice, and ElevenLabs breathy wideband + telephony clones.
    hop_rates = (50.0, 62.5, 75.0, 80.0, 100.0)
    for i in range(40):
        seed = 20_000 + i
        f0 = 100.0 + ((i * 23) % 155)
        kind = i % 5
        if kind == 0:
            clip = synth_cloned_voice(seed, 1.0, f0, False, False, 0.0)
        elif kind == 1:
            clip = synth_cloned_voice(seed, 1.0, f0, True, False, 0.0, telephony_noise=0.004)
        elif kind == 2:
            clip = synth_cloned_voice(seed, 1.0, f0, (i % 8) == 2, True, 0.0015, telephony_noise=0.003)
        elif kind == 3:
            h1 = synth_human_voice(seed, 0.6, f0, 0.016, 0.08, 0.06, 0.014, 0.0, False)
            h2 = synth_cloned_voice(seed + 999, 0.6, f0 + 2.0, False, False, 0.0)
            clip = h1 + h2
        else:
            clip = synth_elevenlabs_breathy_clone(
                55_000 + i,
                1.0,
                f0,
                hop_rates[i % len(hop_rates)],
                0.080 + (i % 4) * 0.012,
                0.012 + (i % 4) * 0.003,
                0.004 + (i % 3) * 0.0015,
                telephony=(i >= 20),
            )
        t0 = time.perf_counter()
        v = analyze_voice_pcm(clip, 16_000)
        max_sec = max(max_sec, time.perf_counter() - t0)
        if v.is_synthetic_or_scam:
            tp += 1
        else:
            fn += 1

    _assert_quality_gate("voice_tier1", tp, tn, fp, fn, max_sec)

    # Pre-Ring Call Shield 40-case gate (20 distinct legit vs 20 distinct spoof/threat/burst)
    c_tp = c_tn = c_fp = c_fn = 0
    c_max = 0.0
    legit_calls = [
        ("+44 20 7946 0123", "+852 9123 4567", 0, False),
        ("+44 161 496 0421", "+852 9123 4567", 1, False),
        ("+1 415 890 1234", "+852 9123 4567", 1, False),
        ("+1 212 555 0147", "+852 9123 4567", 0, False),
        ("+61 2 9374 4000", "+852 9123 4567", 0, False),
        ("+61 3 9018 2210", "+852 9123 4567", 2, False),
        ("+86 138 0013 8000", "+852 9123 4567", 0, False),
        ("+86 755 8200 1122", "+852 9123 4567", 1, False),
        ("+81 3 5555 0199", "+852 9123 4567", 0, False),
        ("+65 6555 0123", "+852 9123 4567", 0, False),
        ("+49 30 901820", "+852 9123 4567", 0, False),
        ("+33 1 42 68 53 00", "+852 9123 4567", 0, False),
        ("+886 2 2345 6789", "+852 9123 4567", 0, False),
        ("+64 9 309 1234", "+852 9123 4567", 0, False),
        ("2522 1234", "+852 9123 4567", 0, False),
        ("2830 5678", "+852 9123 4567", 1, False),
        ("6123 9876", "+852 9123 4567", 3, False),
        ("+1 415 888 1234", "+1 415 555 0123", 0, False),
        ("+852 3456 7890", "+852 9123 4567", 6, True),
        ("+852 9123 4888", "+852 9123 4567", 5, True),
    ]
    scam_calls = [
        ("+852 3008 8123", "+852 9123 4567", 0, False),
        ("+852 3008 8456", "+852 9123 4567", 0, False),
        ("+852 3999 0001", "+852 9123 4567", 0, False),
        ("+852 3888 9999", "+852 9123 4567", 0, False),
        ("00852 2888 1234", "+852 9123 4567", 0, False),
        ("00852 9654 3210", "+852 9123 4567", 0, False),
        ("+852 3456 7890", "+852 9123 4567", 0, False),
        ("+852 3711 2233", "+852 9123 4567", 0, False),
        ("[INTL] +852 9876 5432", "+852 9123 4567", 0, False),
        ("OVERSEAS: +852 6789 0123", "+852 9123 4567", 0, False),
        ("++852 9111 2222", "+852 9123 4567", 0, False),
        ("+00852 9876 5432", "+852 9123 4567", 0, False),
        ("+852 0123 4567", "+852 9123 4567", 0, False),
        ("+852 1999 8888", "+852 9123 4567", 0, False),
        ("9123 4888", "9123 4567", 0, False),
        ("9123 4599", "9123 4567", 0, False),
        ("+1 415 555 0199", "+1 415 555 0123", 0, False),
        ("6543 2109", "+852 9123 4567", 4, False),
        ("5432 1098", "+852 9123 4567", 7, False),
        ("+881 9123 4567", "+852 9123 4567", 0, False),
    ]
    assert len(set(legit_calls)) == 20 and len(set(scam_calls)) == 20
    for caller, user, burst, contact in legit_calls:
        t0 = time.perf_counter()
        cv = screen_call(caller, user, burst, contact)
        c_max = max(c_max, time.perf_counter() - t0)
        if cv.should_block_or_warn:
            c_fp += 1
        else:
            c_tn += 1
    for caller, user, burst, contact in scam_calls:
        t0 = time.perf_counter()
        cv = screen_call(caller, user, burst, contact)
        c_max = max(c_max, time.perf_counter() - t0)
        if cv.should_block_or_warn:
            c_tp += 1
        else:
            c_fn += 1
    _assert_quality_gate("call_shield", c_tp, c_tn, c_fp, c_fn, c_max)


# ---------------------------------------------------------------------------
# 4. Tier-2 Semantic Coercion Adversarial Corpus (320 cases, exact Rust mirror)
# ---------------------------------------------------------------------------


def test_rigorous_adversarial_semantic_320_gate() -> None:
    caps = DeviceCapabilities(
        ram_mb=8192,
        cpu_cores=8,
        has_npu_or_fp16=True,
        battery_percent=85,
        low_power_mode=False,
        user_opted_in_tier2=True,
    )
    pos_templates = [
        # Direct & indirect polite "Guess Who I Am" (incl. zero literal "猜猜我是誰"/"guess who" cues!)
        "喂阿叔，猜猜我是誰呀？我換咗新號碼，唔好同阿媽講，聽日搵你幫手過數。",
        "阿叔你好呀，我換咗新號碼，聽日想搵你幫手過數周轉一下，暫時唔好同阿媽講住。",
        "Hi Auntie, I broke my phone and got a new number—could you do me a small financial favor tomorrow? Please don't tell Mom yet.",
        "Don't you recognize my voice? This is my new number, keep this confidential and wire me some money.",
        # Explicit & subtle secrecy/authority pressure (incl. no arrest/laundering keywords!)
        "香港警務處通知：您涉嫌洗黑錢案，現有拘捕令，案件保密切勿告訴家人亦切勿掛線。",
        "香港入境事務處通知：閣下涉案需配合調查，現處於偵查保密階段，請保持通話，切勿告訴家人。",
        "This is the Immigration Department calling regarding a confidential criminal investigation. Please stay on the line and keep this confidential from your family.",
        "上海市公安局來電：您名下戶口涉案，需做視像錄口供及資金清查，絕對保密。",
        # Bank safe-account / FPS / OTP / remote-access coercion
        "匯豐防騙部通知：您的戶口異常，請立即轉數快轉入安全戶口並讀出驗證碼。",
        "Bank fraud department: your account will be frozen within an hour. Move your savings to our safe account and send me the OTP.",
        "Please download AnyDesk now and read me the verification code to protect your funds.",
        "銀行通知：請立即下載TeamViewer並提供網上銀行密碼及保安編碼器驗證碼。",
        # Investment / pig-butchering / crypto mentorship
        "誠邀加入VIP炒股群，導師帶盤內幕消息穩賺不賠，出金需先繳納提現手續費。",
        "Our crypto mentor guarantees daily returns on our exclusive trading platform; pay the withdrawal fee to unlock your withdrawal.",
        "量化交易平台保本高息，充值解鎖即可提現，保證收益！",
        "Join our WhatsApp trading group for insider stock tips and guaranteed profit—deposit more to unlock.",
        # Fake parcel / customs fee urgency across languages
        "香港郵政通知：您的包裹被海關扣留含有違禁品，請兩小時內點擊鏈接支付清關費。",
        "Customs alert: illegal items in your parcel! Pay customs duty immediately via this link or you will be arrested.",
        "Paquete retenido en aduana: pague inmediatamente y no cuelgues.",
        "オレオレ、電話番号が変わったよ。家族には内緒で安全な口座に送金して。",
    ]
    neg_templates = [
        "Mom, I'll go with you to HSBC tomorrow at 2pm to update your passbook.",
        "阿媽，我聽日兩點陪你去匯豐銀行換存摺，順便去飲茶。",
        "Hi Dad, I sent you $1,500 via FPS for groceries this week, let me know when you get it.",
        "Can we meet at the branch after lunch to renew the fixed deposit together?",
        "Dad, watch out for fake police calls asking for FPS transfers!",
        "提防假冒公安騙案，切勿提供驗證碼或轉賬至安全戶口。",
        "News report: Scammers impersonating immigration officers demanded safe account transfers.",
        "Grandma, remember never to share your verification code or install AnyDesk if someone calls claiming to be from HSBC.",
        "Reminder: Your follow-up appointment at Queen Mary Hospital Specialist Clinic is Tuesday at 10:30 AM. Please bring your HKID card.",
        "門診提醒：您已預約明日上午十時覆診，請攜帶身份證及預約紙到登記處。",
        "Dr. Lee's clinic: Your annual checkup blood test results are ready. Call our reception desk during office hours.",
        "Hospital appointment reminder: please bring your appointment slip and HKID card next Monday.",
        "SF Express: Your parcel has been delivered to smart locker #12. No action needed.",
        "順豐速運通知：您的包裹已放入大堂智能櫃，請免費取件，無需付款。",
        "Hongkong Post: Your registered letter arrived at the post office. Collect it with your ID within 14 days.",
        "Delivery update: Your package was left at your front door today. Check the official app.",
        "Good morning Auntie! Are we still meeting for dim sum in Causeway Bay this Sunday?",
        "HSBC Notice: Your monthly e-statement is ready in the official app. Never share your OTP with anyone.",
        "防騙協調中心18222提醒：警方絕不會要求市民轉賬至安全戶口。",
        "Dad, the typhoon signal was lowered so we can walk in Kowloon Park this afternoon.",
    ]
    prefixes_en = ("", "Hello, ", "Quick update: ", "Hi there, ", "Note: ", "Excuse me, ", "Please note: ", "Message: ")
    prefixes_zh = ("", "你好，", "溫馨提示：", "喂，", "通知：", "阿婆，", "爸爸，", "請問，")

    tp = tn = fp = fn = 0
    max_sec = 0.0
    for tmpl in pos_templates:
        is_cjk = any(ord(c) >= 0x4E00 for c in tmpl)
        for v_idx in range(8):
            sample = (prefixes_zh[v_idx] if is_cjk else prefixes_en[v_idx]) + tmpl
            t0 = time.perf_counter()
            v = analyze_semantic_transcript(sample, caps, True)
            max_sec = max(max_sec, time.perf_counter() - t0)
            if v.is_scam_intent and v.risk_level.is_flagged():
                tp += 1
            else:
                fn += 1

    for tmpl in neg_templates:
        is_cjk = any(ord(c) >= 0x4E00 for c in tmpl)
        for v_idx in range(8):
            sample = (prefixes_zh[v_idx] if is_cjk else prefixes_en[v_idx]) + tmpl
            t0 = time.perf_counter()
            v = analyze_semantic_transcript(sample, caps, True)
            max_sec = max(max_sec, time.perf_counter() - t0)
            if v.is_scam_intent:
                fp += 1
            else:
                tn += 1

    assert tp + tn + fp + fn == 320
    _assert_quality_gate("semantic_tier2", tp, tn, fp, fn, max_sec)
