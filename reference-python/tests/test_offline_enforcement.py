"""100% Offline Enforcement & Zero-Third-Party / Zero-TTS Invariant Tests.

Monkey-patches `socket.socket` and `socket.create_connection` to raise
`RuntimeError("NETWORK_FORBIDDEN")` and proves EVERY detection, call-screening,
voice DSP, semantic coercion, model-manager, Ed25519, Partner QR, `.vsfeed`,
telemetry, impact, and CLI walkthrough method succeeds 100% offline.
"""

from __future__ import annotations

import ast
import socket
import sys
import tempfile
import zlib
from pathlib import Path

import pytest

from verishield_py import (
    DEFAULT_CATALOG,
    DEFAULT_PARTNER_ROOT_PUBKEY,
    HK_PARTNER_PRESETS,
    INTEGRATED_TIER2_MODEL_FILENAME,
    INTEGRATED_TIER2_MODEL_ID,
    AnonymizedThreatSignal,
    DeviceCapabilities,
    DeviceTier,
    GgufModelSpec,
    ImpactMetricsStore,
    Keypair,
    ModelManager,
    ModelRole,
    RiskLevel,
    TelemetryQueue,
    ThreatCategory,
    ThreatFeedDelta,
    ThreatFeedStore,
    TierOrchestrator,
    VeriShieldReferenceEngine,
    analyze_image_bytes,
    analyze_rgba_frame,
    analyze_semantic_transcript,
    analyze_voice_pcm,
    classify_device_tier,
    demo_partner_root_keypair,
    derive_daily_salt,
    ed25519_sign,
    ed25519_verify,
    evaluate_ad_link_click,
    hash_phone_indicator,
    issue_preset_partner_qr,
    screen_call,
    sha256_hex,
    sign_feed_delta,
    verify_partner_qr,
)
from verishield_py.__main__ import run_walkthrough

from ._fixtures import (
    build_c2pa_jumbf,
    build_test_png,
    embed_dwt_synthid_watermark,
    make_authentic_photo,
    synth_cloned_voice,
    synth_human_voice,
    wrap_jpeg_segments,
)


def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbidden(*args: object, **kwargs: object) -> None:
        raise RuntimeError("NETWORK_FORBIDDEN")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)


def test_socket_block_actually_enforces_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sanity check that the monkey-patched socket guard raises NETWORK_FORBIDDEN."""
    _block_network(monkeypatch)
    with pytest.raises(RuntimeError, match="NETWORK_FORBIDDEN"):
        socket.socket()
    with pytest.raises(RuntimeError, match="NETWORK_FORBIDDEN"):
        socket.create_connection(("example.com", 443))


def test_all_verishield_subsystems_run_100_percent_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Proves every single VeriShield subsystem executes with zero network access."""
    _block_network(monkeypatch)

    # 1. Media Provenance (C2PA AI, authentic C2PA camera, PNG zTXt)
    ai_jumb = build_c2pa_jumbf(
        "c2pa",
        '{"claim_generator":"OpenAI DALL-E 3","c2pa.actions":[{"digitalSourceType":"trainedAlgorithmicMedia"}]}',
    )
    ai_jpg = wrap_jpeg_segments([(0xEB, b"JP\x00\x01\x00\x00\x00\x01" + ai_jumb)])
    v_ai = analyze_image_bytes(ai_jpg)
    assert v_ai.is_ai_or_scam and v_ai.risk_level == RiskLevel.VERIFIED_AI

    photo = make_authentic_photo(64, 64, 11, 3.0)
    ztxt = b"Comment\x00\x00" + zlib.compress(b"Midjourney v6.1 synthetic prompt", level=6)
    v_ztxt = analyze_image_bytes(build_test_png(photo, 64, 64, [(b"zTXt", ztxt)]))
    assert v_ztxt.is_ai_or_scam and v_ztxt.risk_level == RiskLevel.VERIFIED_AI

    # 2. Pixel Forensics (DWT + DCT/LSB + FFT + SRM + Bayer)
    wm = embed_dwt_synthid_watermark(make_authentic_photo(128, 128, 17, 2.8), 128, 128, 7.5)
    v_wm = analyze_rgba_frame(wm, 128, 128)
    assert v_wm.is_ai_or_scam and v_wm.risk_level == RiskLevel.LIKELY_AI

    # 3. Stage-2 Ad/Link Interception
    d_scam = evaluate_ad_link_click(
        "https://hsbc.com.hk.verify-alert.xyz/otp", "帳戶凍結 立即驗證", True, False
    )
    assert d_scam.should_block and d_scam.risk_level == RiskLevel.HIGH_RISK_SCAM
    d_safe = evaluate_ad_link_click(
        "https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/",
        "香港警務處 防騙視伏器 提防假冒銀行短訊",
        False,
        False,
    )
    assert not d_safe.should_block and d_safe.risk_level == RiskLevel.SAFE

    # 4. Call Shield Pre-Ring Screening
    c_spoof = screen_call("00852 3456 7890", "+852 9123 4567", 0, False)
    assert c_spoof.should_block_or_warn and c_spoof.risk_level == RiskLevel.HIGH_RISK_SCAM
    c_uk = screen_call("+44 20 7946 0123", "+852 9123 4567", 0, False)
    assert not c_uk.should_block_or_warn and c_uk.risk_level == RiskLevel.SAFE

    # 5. Tier-1 Voice DSP Classifier
    v_clone = analyze_voice_pcm(synth_cloned_voice(401, 1.0, 165.0, False, False, 0.0), 16_000)
    assert v_clone.is_synthetic_or_scam
    v_human = analyze_voice_pcm(
        synth_human_voice(101, 1.0, 135.0, 0.015, 0.07, 0.05, 0.01, 0.0, False), 16_000
    )
    assert not v_human.is_synthetic_or_scam

    # 6. Tier-2 Semantic Coercion Engine & Single Integrated Llama-3.2-1B ModelManager
    assert len(DEFAULT_CATALOG) == 1
    assert DEFAULT_CATALOG[0].id == "Llama-3.2-1B-Instruct-Q4_K_M"
    assert DEFAULT_CATALOG[0].filename == "llama-3.2-1b-instruct-q4_k_m.gguf"
    assert DEFAULT_CATALOG[0].min_ram_mb == 6144
    assert not any("Qwen" in m.id or "Whisper" in m.id for m in DEFAULT_CATALOG)

    flagship = DeviceCapabilities(
        ram_mb=8192,
        cpu_cores=8,
        has_npu_or_fp16=True,
        battery_percent=85,
        low_power_mode=False,
        user_opted_in_tier2=True,
    )
    budget = DeviceCapabilities(
        ram_mb=4096,
        cpu_cores=4,
        has_npu_or_fp16=False,
        battery_percent=90,
        low_power_mode=False,
        user_opted_in_tier2=True,
    )
    assert classify_device_tier(flagship) == DeviceTier.ENHANCED
    sem_scam = analyze_semantic_transcript(
        "喂姨媽，猜猜我是誰呀？我換咗新號碼，唔好同阿媽講，聽日搵你幫手過數。",
        flagship,
        True,
    )
    assert sem_scam.is_scam_intent and sem_scam.tier_used == DeviceTier.ENHANCED
    sem_safe = analyze_semantic_transcript(
        "阿媽，我聽日兩點陪你去匯豐銀行換存摺，順便飲茶。", flagship, True
    )
    assert not sem_safe.is_scam_intent

    with tempfile.TemporaryDirectory() as tmp:
        models_dir = Path(tmp) / "models"
        src = Path(tmp) / INTEGRATED_TIER2_MODEL_FILENAME
        payload = b"GGUF" + (3).to_bytes(4, "little") + b"\xab" * 512
        src.write_bytes(payload)
        mgr = ModelManager(models_dir, safety_margin_bytes=1024)
        catalog = mgr.list_catalog()
        assert len(catalog) == 1 and catalog[0].id == INTEGRATED_TIER2_MODEL_ID
        assert mgr.auto_load_integrated_model().state == "not_installed"
        mgr.register_model(
            GgufModelSpec(
                id=INTEGRATED_TIER2_MODEL_ID,
                filename=INTEGRATED_TIER2_MODEL_FILENAME,
                role=ModelRole.SEMANTIC_LLM,
                quantization="Q4_K_M",
                size_bytes=len(payload),
                min_ram_mb=6144,
                expected_sha256=sha256_hex(payload),
            )
        )
        st = mgr.import_sideloaded_file(INTEGRATED_TIER2_MODEL_ID, src, 100_000)
        assert st.is_ready() and mgr.has_ready_semantic_llm()
        auto_st = mgr.auto_load_integrated_model()
        assert auto_st.is_ready()
        orch = TierOrchestrator()
        assert orch.evaluate(flagship, mgr.has_ready_semantic_llm()).selected_tier == DeviceTier.ENHANCED
        assert orch.evaluate(budget, mgr.has_ready_semantic_llm()).selected_tier == DeviceTier.STANDARD

    # 7. Enterprise: Ed25519, Partner QR, .vsfeed Threat Feed, Zero-PII Telemetry, Impact
    kp = demo_partner_root_keypair()
    sig = ed25519_sign(kp, b"offline-check")
    ed25519_verify(kp.public_key(), b"offline-check", sig)

    qr = issue_preset_partner_qr(HK_PARTNER_PRESETS[3], 1_700_000_000, 1_900_000_000, kp)
    passed = verify_partner_qr(qr, DEFAULT_PARTNER_ROOT_PUBKEY, 1_766_000_000)
    assert passed.verified and passed.partner_id == "hsbc-hk-antiscam"

    feed = ThreatFeedStore.with_embedded_baseline()
    assert feed.is_scam_domain("hsbc-hk-security-verify.xyz")
    delta = ThreatFeedDelta(
        version=2,
        channel="hk-banking-v1",
        issued_at=1_766_000_000,
        scam_phone_hashes=[hash_phone_indicator("+852 6777 8888")],
        scam_domains=["new-offline-phish.vip"],
    )
    delta_bytes = delta.to_json_bytes()
    rep = feed.apply_signed_feed_delta(
        delta_bytes, sign_feed_delta(delta_bytes, kp), DEFAULT_PARTNER_ROOT_PUBKEY
    )
    assert rep.new_version == 2 and feed.is_scam_domain("sub.new-offline-phish.vip")

    tq = TelemetryQueue()
    assert not tq.is_opted_in()
    salt = derive_daily_salt(b"seed", 1_766_000_000)
    tsig = AnonymizedThreatSignal.from_confidence(
        "+85291234567", salt, ThreatCategory.SCAM_CALL, "hk", 0.95, 1_766_000_123
    )
    assert not tq.enqueue_if_opted_in(tsig)
    tq.set_opt_in(True)
    assert tq.enqueue_if_opted_in(tsig)
    batch = tq.drain_batch_json(10)
    assert "91234567" not in batch and '"pii_free":true' in batch

    impact = ImpactMetricsStore.with_cohort("HK", "hkcss-elderly-centers")
    impact.record_ai_item_flagged()
    impact.record_ai_link_blocked()
    impact.record_screened_call_outcome(True)
    assert impact.estimated_hkd_saved() == 15_500
    assert '"HK-ITF-Gerontech"' in impact.export_grant_summary_json()

    # 8. Unified Engine & Educational CLI Walkthrough
    engine = VeriShieldReferenceEngine(capabilities=flagship)
    assert engine.activate_partner_qr(qr, now_unix=1_766_000_000).verified
    assert run_walkthrough() == 0


def test_zero_third_party_zero_network_zero_tts_static_audit() -> None:
    """AST-audits every file in `verishield_py/` for stdlib-only, zero-network, zero-TTS."""
    pkg_dir = Path(__file__).resolve().parent.parent / "verishield_py"
    py_files = sorted(pkg_dir.glob("*.py"))
    assert len(py_files) >= 10

    forbidden_modules = {
        "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "requests", "httpx",
        "aiohttp", "numpy", "scipy", "PIL", "cv2", "torch", "cryptography", "nacl",
    }
    stdlib_names = sys.stdlib_module_names

    for path in py_files:
        src = path.read_text(encoding="utf-8")
        assert "TextToSpeech" not in src
        assert "AVSpeechSynthesizer" not in src
        assert "pyttsx3" not in src

        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in forbidden_modules, f"Forbidden import {top} in {path.name}"
                    assert top in stdlib_names or top == "verishield_py", (
                        f"Non-stdlib import {top} in {path.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    assert top not in forbidden_modules, f"Forbidden import {top} in {path.name}"
                    assert top in stdlib_names or top == "verishield_py", (
                        f"Non-stdlib import {top} in {path.name}"
                    )
