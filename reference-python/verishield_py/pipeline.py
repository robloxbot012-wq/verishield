"""End-to-end VeriShield Reference Pipeline & Unified Engine.

1-to-1 educational Python 3.12 stdlib mirror of
`core-rust/crates/verishield-media/src/pipeline.rs` plus a unified
`VeriShieldReferenceEngine` facade combining all 5 VeriShield subsystems:
  1. Media Forensics (`provenance`, `watermark`, `forensics`)
  2. Stage-2 Ad/Link Interception (`ad_link`)
  3. Call Shield & Voice Guard (`voice_dsp`)
  4. Tier-2 Semantic Coercion Engine (`llm_tier`)
  5. Enterprise Partner QR, `.vsfeed` Threat Feed, Zero-PII Telemetry, & Gerontech Impact (`enterprise`)
"""

from __future__ import annotations

import time
from typing import Sequence

from .ad_link import analyze_url_and_ad_text
from .core import (
    MODAL_AI_WARNING_BODY_KEY,
    MODAL_AI_WARNING_TITLE_KEY,
    MODAL_PHISHING_WARNING_BODY_KEY,
    MODAL_PHISHING_WARNING_TITLE_KEY,
    CallScreenVerdict,
    DetectionSignal,
    DeviceCapabilities,
    InterventionAction,
    LinkInterceptDecision,
    MediaVerdict,
    RiskLevel,
    SemanticVerdict,
    VoiceVerdict,
    clamp,
    fuse_signals,
)
from .enterprise import (
    DEFAULT_PARTNER_ROOT_PUBKEY,
    AnonymizedThreatSignal,
    ImpactMetricsStore,
    PartnerPass,
    TelemetryQueue,
    ThreatCategory,
    ThreatFeedStore,
    derive_daily_salt,
    verify_partner_qr,
)
from .forensics import analyze_chromatic_bayer, analyze_fft_psd, analyze_srm_patches
from .llm_tier import (
    DEFAULT_INFERENCE_TIMEOUT_MS,
    LocalLlmBackend,
    RuntimeHealth,
    analyze_semantic_transcript,
    analyze_semantic_with_health_and_backend,
)
from .provenance import analyze_provenance, decode_png_to_rgba
from .voice_dsp import ThreatPhoneDb, analyze_voice_pcm, screen_incoming_call
from .watermark import (
    MAX_WORK_DIM,
    analyze_dct_and_lsb,
    analyze_haar_dwt,
    extract_native_center_luma,
    extract_working_luma,
)

# ---------------------------------------------------------------------------
# Canonical Fusion Constants (exact mirror of `verishield-media/src/pipeline.rs`)
# ---------------------------------------------------------------------------

MEDIA_FLAG_THRESHOLD: float = 0.55
MEDIA_CAUTION_THRESHOLD: float = 0.35
PRIMARY_DETECTOR_STRONG_THRESHOLD: float = 0.72
MULTI_DETECTOR_TOP_THRESHOLD: float = 0.50
MULTI_DETECTOR_SECOND_THRESHOLD: float = 0.45
AUTHENTIC_C2PA_ATTENUATION: float = 0.45
LINK_BLOCK_THRESHOLD: float = 0.55


# ---------------------------------------------------------------------------
# Media & Ad/Link Entry Points (exact 1-to-1 mirror of `pipeline.rs`)
# ---------------------------------------------------------------------------


def analyze_image_bytes(data: bytes) -> MediaVerdict:
    """Analyzes encoded image container bytes (PNG, JPEG, WebP, ISO-BMFF/JUMBF) 100% offline.

    1. Parses C2PA/JUMBF manifests and container metadata (`tEXt`/`iTXt`/`zTXt`,
       `APP1`/`APP11`/`COM`, `EXIF`/`XMP `).
    2. For decodable PNG images, extracts RGBA pixels and runs the full DWT/DCT/LSB/
       FFT/SRM/Chromatic pipeline.
    3. Authentic C2PA hardware camera captures (`digitalCapture`) attenuate false pixel
       suspicion by `AUTHENTIC_C2PA_ATTENUATION = 0.45`; explicit AI C2PA/generator
       claims immediately elevate to `RiskLevel.VERIFIED_AI`.
    """
    t0 = time.perf_counter()
    if not data:
        return MediaVerdict(
            is_ai_or_scam=False,
            risk_level=RiskLevel.SAFE,
            action=InterventionAction.NONE,
            confidence=0.0,
            signals=[],
            plain_reason="Empty image buffer",
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    prov = analyze_provenance(data)
    signals: list[DetectionSignal] = [prov.signal]

    if prov.has_ai_c2pa_assertion or prov.has_ai_metadata:
        confidence = 0.99 if prov.has_ai_c2pa_assertion else 0.96
        if prov.has_ai_c2pa_assertion:
            reason = f"Verified C2PA AI-generated provenance ({', '.join(prov.matched_ai_markers)})"
        else:
            reason = f"AI generator metadata found ({', '.join(prov.matched_ai_markers)})"
        return MediaVerdict(
            is_ai_or_scam=True,
            risk_level=RiskLevel.VERIFIED_AI,
            action=InterventionAction.NOTIFY_AI_DETECTED,
            confidence=confidence,
            signals=signals,
            plain_reason=reason,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    decoded = decode_png_to_rgba(data)
    if decoded is not None:
        pixel_score, pixel_signals, pixel_reason = _evaluate_rgba_signals(
            decoded.rgba, decoded.width, decoded.height
        )
        signals.extend(pixel_signals)

        if prov.has_authentic_c2pa_camera:
            pixel_score *= AUTHENTIC_C2PA_ATTENUATION
        confidence = clamp(pixel_score, 0.0, 1.0)

        if confidence >= MEDIA_FLAG_THRESHOLD:
            return MediaVerdict(
                is_ai_or_scam=True,
                risk_level=RiskLevel.LIKELY_AI,
                action=InterventionAction.NOTIFY_AI_DETECTED,
                confidence=confidence,
                signals=signals,
                plain_reason=pixel_reason,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
        if confidence >= MEDIA_CAUTION_THRESHOLD:
            return MediaVerdict(
                is_ai_or_scam=False,
                risk_level=RiskLevel.CAUTION,
                action=InterventionAction.NONE,
                confidence=confidence,
                signals=signals,
                plain_reason=f"Borderline visual artifact ({pixel_reason})",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )
        if prov.has_authentic_c2pa_camera:
            plain_reason = "Authentic C2PA hardware camera capture verified"
        else:
            plain_reason = "No AI provenance or synthetic visual artifacts detected"
        return MediaVerdict(
            is_ai_or_scam=False,
            risk_level=RiskLevel.SAFE,
            action=InterventionAction.NONE,
            confidence=confidence,
            signals=signals,
            plain_reason=plain_reason,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    if prov.has_authentic_c2pa_camera:
        reason = "Authentic C2PA hardware camera capture verified"
    elif prov.has_authentic_camera_exif:
        reason = "Authentic camera EXIF metadata present; no AI indicators"
    else:
        reason = "No AI provenance or generator metadata detected in container"

    return MediaVerdict(
        is_ai_or_scam=False,
        risk_level=RiskLevel.SAFE,
        action=InterventionAction.NONE,
        confidence=0.0,
        signals=signals,
        plain_reason=reason,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


def analyze_rgba_frame(rgba: bytes | bytearray, width: int, height: int) -> MediaVerdict:
    """Analyzes raw RGBA8888 pixels 100% offline using all 5 pixel forensic detectors."""
    t0 = time.perf_counter()
    confidence, signals, top_reason = _evaluate_rgba_signals(rgba, width, height)

    if confidence >= MEDIA_FLAG_THRESHOLD:
        is_ai_or_scam = True
        risk_level = RiskLevel.LIKELY_AI
        action = InterventionAction.NOTIFY_AI_DETECTED
        plain_reason = top_reason
    elif confidence >= MEDIA_CAUTION_THRESHOLD:
        is_ai_or_scam = False
        risk_level = RiskLevel.CAUTION
        action = InterventionAction.NONE
        plain_reason = f"Mild forensic anomaly ({top_reason})"
    else:
        is_ai_or_scam = False
        risk_level = RiskLevel.SAFE
        action = InterventionAction.NONE
        plain_reason = "Natural visual characteristics; no AI artifacts detected"

    return MediaVerdict(
        is_ai_or_scam=is_ai_or_scam,
        risk_level=risk_level,
        action=action,
        confidence=confidence,
        signals=signals,
        plain_reason=plain_reason,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


def evaluate_ad_link_click(
    url: str,
    text: str,
    is_ad_container: bool = False,
    image_flagged: bool = False,
) -> LinkInterceptDecision:
    """Stage-2 ad/link tap interception decision (exact mirror of `pipeline.rs`)."""
    t0 = time.perf_counter()
    report = analyze_url_and_ad_text(url, text)
    signals = [report.url_signal, report.text_signal, report.zero_width.signal]

    if image_flagged and is_ad_container:
        visual_score = 0.92
    elif image_flagged and not report.is_official_trusted and not report.has_educational_advisory:
        visual_score = 0.78
    elif image_flagged:
        visual_score = 0.20
    else:
        visual_score = 0.0
    visual_weight = 0.40 if image_flagged else 0.0
    signals.append(
        DetectionSignal.new(
            "upstream_ai_media_context",
            "ad_link",
            visual_score,
            visual_weight,
            f"is_ad_container={str(is_ad_container).lower()}, image_flagged={str(image_flagged).lower()}",
        )
    )

    url_s = report.url_signal.score
    text_s = report.text_signal.score
    zw_s = report.zero_width.signal.score
    weighted = fuse_signals(signals)

    if report.has_explicit_url_spoof:
        should_block = True
        is_phishing_modal = True
        risk_level = RiskLevel.HIGH_RISK_SCAM
        confidence = clamp(max(url_s, 0.92, weighted), 0.0, 1.0)
        plain_reason = (
            f"Phishing or spoofed website link blocked ({', '.join(report.matched_url_indicators)})"
        )
    elif report.has_email_spoof:
        should_block = True
        is_phishing_modal = True
        risk_level = RiskLevel.HIGH_RISK_SCAM
        confidence = clamp(max(text_s, 0.92, weighted), 0.0, 1.0)
        plain_reason = (
            f"Spoofed email sender or reply-to phishing blocked ({', '.join(report.matched_text_indicators)})"
        )
    elif image_flagged and is_ad_container:
        should_block = True
        confidence = clamp(max(0.85, url_s, text_s, zw_s), 0.0, 1.0)
        is_phishing_modal = report.is_phishing_scam and url_s >= 0.85
        risk_level = (
            RiskLevel.HIGH_RISK_SCAM
            if (is_phishing_modal or url_s >= 0.70 or text_s >= 0.70)
            else RiskLevel.LIKELY_AI
        )
        plain_reason = (
            f"Phishing website link blocked ({report.url_signal.detail})"
            if is_phishing_modal
            else "Flagged AI-generated advertisement link blocked"
        )
    elif report.is_official_trusted and zw_s < 0.60:
        should_block = False
        is_phishing_modal = False
        risk_level = RiskLevel.SAFE
        confidence = 0.0
        plain_reason = f"Verified official domain ({report.normalized_host}); allowed without blocking"
    elif report.has_educational_advisory and url_s < 0.65 and zw_s < 0.60 and not image_flagged:
        should_block = False
        is_phishing_modal = False
        risk_level = RiskLevel.SAFE
        confidence = clamp(weighted * 0.25, 0.0, 0.25)
        plain_reason = "Anti-scam advisory or educational warning; allowed"
    else:
        combined = weighted
        max_s = max(url_s, text_s, zw_s, visual_score)
        if url_s >= 0.72 or text_s >= 0.75 or zw_s >= 0.65 or visual_score >= 0.75:
            combined = clamp(0.75 * max_s + 0.25 * weighted, 0.0, 1.0)
        elif is_ad_container and (text_s >= 0.55 or url_s >= 0.40) and (text_s + url_s >= 0.85):
            combined = clamp(0.65 * max_s + 0.35 * weighted, 0.0, 1.0)

        if combined >= LINK_BLOCK_THRESHOLD:
            should_block = True
            ai_dominates = (
                (image_flagged and visual_score >= url_s and not report.is_phishing_scam)
                or (image_flagged and url_s < 0.72 and text_s < 0.75)
                or (zw_s >= 0.65 and not report.is_phishing_scam and url_s < 0.50 and text_s < 0.55)
            )
            is_phishing_modal = not ai_dominates
            risk_level = (
                RiskLevel.HIGH_RISK_SCAM
                if (
                    is_phishing_modal
                    or url_s >= 0.72
                    or text_s >= 0.75
                    or (image_flagged and text_s >= 0.50)
                )
                else RiskLevel.LIKELY_AI
            )
            if url_s >= text_s and url_s >= zw_s and url_s >= visual_score:
                plain_reason = report.url_signal.detail
            elif zw_s >= text_s and zw_s >= visual_score:
                plain_reason = f"Zero-width Unicode obfuscation detected ({report.zero_width.signal.detail})"
            elif visual_score >= text_s:
                plain_reason = "Link attached to flagged AI-generated media"
            else:
                plain_reason = report.text_signal.detail
            confidence = combined
        elif combined >= 0.32:
            should_block = False
            is_phishing_modal = False
            risk_level = RiskLevel.CAUTION
            confidence = combined
            plain_reason = "Unverified link with mild caution indicator"
        else:
            should_block = False
            is_phishing_modal = False
            risk_level = RiskLevel.SAFE
            confidence = combined
            plain_reason = "Link and ad context appear safe"

    if should_block:
        if is_phishing_modal:
            action = InterventionAction.BLOCK_PHISHING_WITH_MODAL
            modal_title_key = MODAL_PHISHING_WARNING_TITLE_KEY
            modal_body_key = MODAL_PHISHING_WARNING_BODY_KEY
        else:
            action = InterventionAction.BLOCK_LINK_WITH_MODAL
            modal_title_key = MODAL_AI_WARNING_TITLE_KEY
            modal_body_key = MODAL_AI_WARNING_BODY_KEY
    else:
        action = InterventionAction.NONE
        modal_title_key = ""
        modal_body_key = ""

    return LinkInterceptDecision(
        should_block=should_block,
        risk_level=risk_level,
        action=action,
        confidence=confidence,
        signals=signals,
        modal_title_key=modal_title_key,
        modal_body_key=modal_body_key,
        plain_reason=plain_reason,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


def evaluate_ad_link(
    url: str,
    text: str,
    is_ad_container: bool = False,
    image_flagged: bool = False,
) -> LinkInterceptDecision:
    """Alias matching `docs/CONTRACT.md` / FFI naming."""
    return evaluate_ad_link_click(url, text, is_ad_container, image_flagged)


def _evaluate_rgba_signals(
    rgba: bytes | bytearray, width: int, height: int
) -> tuple[float, list[DetectionSignal], str]:
    work = extract_working_luma(rgba, width, height)
    if work is None:
        return (0.0, [], "Frame too small or malformed RGBA buffer")

    dwt = analyze_haar_dwt(work.luma, work.width, work.height)
    dct_lsb = analyze_dct_and_lsb(rgba, width, height, work.luma, work.width, work.height)
    fft = analyze_fft_psd(rgba, width, height)
    srm_full = analyze_srm_patches(work.luma, work.width, work.height)

    if width > MAX_WORK_DIM or height > MAX_WORK_DIM:
        native = extract_native_center_luma(rgba, width, height)
        if native is not None:
            srm_native = analyze_srm_patches(native.luma, native.width, native.height)
            oversmooth = 0.0 if srm_full.bokeh_suppressed else srm_native.oversmooth_score
            srm_score = clamp(max(oversmooth, srm_full.splice_inconsistency_score), 0.0, 1.0)
            srm_signal = DetectionSignal.new(
                "srm_patch_consistency",
                "forensics",
                srm_score,
                0.26,
                f"native_oversmooth={oversmooth:.2f}, full_splice={srm_full.splice_inconsistency_score:.2f}, bokeh_guard={str(srm_full.bokeh_suppressed).lower()}",
            )
        else:
            srm_signal = srm_full.signal
    else:
        srm_signal = srm_full.signal

    chroma = analyze_chromatic_bayer(rgba, width, height)
    signals = [dwt.signal, dct_lsb.signal, fft.signal, srm_signal, chroma.signal]

    weighted_mean = fuse_signals(signals)
    primary = sorted(
        (dwt.signal.score, dct_lsb.signal.score, fft.signal.score, srm_signal.score),
        reverse=True,
    )
    max_primary, second_primary = primary[0], primary[1]

    if max_primary >= PRIMARY_DETECTOR_STRONG_THRESHOLD:
        fused = clamp(0.75 * max_primary + 0.25 * weighted_mean, 0.0, 1.0)
    elif (
        max_primary >= MULTI_DETECTOR_TOP_THRESHOLD
        and second_primary >= MULTI_DETECTOR_SECOND_THRESHOLD
    ):
        fused = clamp(
            0.55 * max_primary + 0.30 * second_primary + 0.15 * weighted_mean, 0.0, 1.0
        )
    else:
        fused = weighted_mean

    top_sig = max(signals, key=lambda s: s.score) if signals else None
    top_reason = (
        f"{top_sig.name}: {top_sig.detail}" if top_sig is not None else "Forensic analysis complete"
    )
    return (fused, signals, top_reason)


# ---------------------------------------------------------------------------
# Unified End-to-End Facade (`VeriShieldReferenceEngine`)
# ---------------------------------------------------------------------------


class VeriShieldReferenceEngine:
    """Unified 100% offline facade over all VeriShield reference detection & enterprise engines.

    Convenient for auditors, researchers, and CLI walkthroughs who want a single
    stateful object tracking ThreatFeedStore, ThreatPhoneDb, TelemetryQueue, and
    ImpactMetricsStore across media, links, calls, voice, semantic, and partner QR flows.
    """

    def __init__(
        self,
        capabilities: DeviceCapabilities | None = None,
        region: str = "HK",
        partner_id: str | None = None,
        trusted_root_pubkey: bytes = DEFAULT_PARTNER_ROOT_PUBKEY,
    ) -> None:
        self.capabilities = capabilities or DeviceCapabilities()
        self.trusted_root_pubkey = trusted_root_pubkey
        self.phone_db = ThreatPhoneDb.baseline()
        self.threat_feed = ThreatFeedStore.with_embedded_baseline()
        self.telemetry = TelemetryQueue()
        self.impact = ImpactMetricsStore.with_cohort(region=region, partner_id=partner_id)
        self.active_partner: PartnerPass | None = None

    def analyze_image(self, data: bytes) -> MediaVerdict:
        verdict = analyze_image_bytes(data)
        if verdict.is_ai_or_scam:
            self.impact.record_ai_item_flagged()
        return verdict

    def analyze_frame(self, rgba: bytes | bytearray, width: int, height: int) -> MediaVerdict:
        verdict = analyze_rgba_frame(rgba, width, height)
        if verdict.is_ai_or_scam:
            self.impact.record_ai_item_flagged()
        return verdict

    def evaluate_link(
        self,
        url: str,
        text: str,
        is_ad_container: bool = False,
        image_flagged: bool = False,
    ) -> LinkInterceptDecision:
        decision = evaluate_ad_link_click(url, text, is_ad_container, image_flagged)
        if decision.should_block:
            self.impact.record_ai_link_blocked()
            if self.telemetry.is_opted_in():
                salt = derive_daily_salt(b"verishield-local-epoch", int(time.time()))
                self.telemetry.enqueue_if_opted_in(
                    AnonymizedThreatSignal.from_confidence(
                        url,
                        salt,
                        ThreatCategory.AI_SCAM_AD_LINK,
                        self.impact.cohort_region(),
                        decision.confidence,
                        int(time.time()),
                    )
                )
        return decision

    def screen_call(
        self,
        caller: str,
        user_number: str,
        recent_burst_count: int = 0,
        is_in_contacts: bool = False,
    ) -> CallScreenVerdict:
        verdict = screen_incoming_call(
            caller, user_number, recent_burst_count, is_in_contacts, self.phone_db
        )
        self.impact.record_screened_call_outcome(verdict.should_block_or_warn)
        return verdict

    def analyze_voice(self, samples: Sequence[float], sample_rate: int = 16_000) -> VoiceVerdict:
        verdict = analyze_voice_pcm(samples, sample_rate)
        if verdict.is_synthetic_or_scam:
            self.impact.record_scam_call_blocked()
        return verdict

    def analyze_semantic(
        self,
        transcript: str,
        model_ready: bool = True,
        health: RuntimeHealth | None = None,
        backend: LocalLlmBackend | None = None,
        timeout_ms: int = DEFAULT_INFERENCE_TIMEOUT_MS,
    ) -> SemanticVerdict:
        if health is None and backend is None and timeout_ms == DEFAULT_INFERENCE_TIMEOUT_MS:
            return analyze_semantic_transcript(transcript, self.capabilities, model_ready)
        eff_health = health or RuntimeHealth.from_capabilities(self.capabilities)
        return analyze_semantic_with_health_and_backend(
            transcript, self.capabilities, eff_health, model_ready, backend, timeout_ms
        )

    def activate_partner_qr(self, qr: str, now_unix: int | None = None) -> PartnerPass:
        ts = int(time.time()) if now_unix is None else now_unix
        partner = verify_partner_qr(qr, self.trusted_root_pubkey, ts)
        self.active_partner = partner
        return partner
