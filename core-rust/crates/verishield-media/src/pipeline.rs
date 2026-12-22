//! Unified deterministic VeriShield media & ad/link analysis pipelines.
//!
//! Designed for exact numeric parity (`|rust - py| <= 1e-3`) with `reference-python/`.

use std::time::Instant;

use verishield_core::{
    fuse_signals, DetectionSignal, InterventionAction, LinkInterceptDecision, MediaVerdict,
    RiskLevel, MODAL_AI_WARNING_BODY_KEY, MODAL_AI_WARNING_TITLE_KEY,
    MODAL_PHISHING_WARNING_BODY_KEY, MODAL_PHISHING_WARNING_TITLE_KEY,
};

use crate::ad_link::analyze_url_and_ad_text;
use crate::forensics::{analyze_chromatic_bayer, analyze_fft_psd, analyze_srm_patches};
use crate::provenance::{analyze_provenance, decode_png_to_rgba};
use crate::watermark::{
    analyze_dct_and_lsb, analyze_haar_dwt, extract_native_center_luma, extract_working_luma,
    MAX_WORK_DIM,
};

/// Primary pixel-level forensic flagging threshold (`RiskLevel::LikelyAi`).
pub const MEDIA_FLAG_THRESHOLD: f64 = 0.55;
/// Caution band threshold (`RiskLevel::Caution`, not flagged).
pub const MEDIA_CAUTION_THRESHOLD: f64 = 0.35;
/// Single orthogonal detector high-confidence trigger threshold.
pub const PRIMARY_DETECTOR_STRONG_THRESHOLD: f64 = 0.72;
/// Multi-detector convergence thresholds.
pub const MULTI_DETECTOR_TOP_THRESHOLD: f64 = 0.50;
pub const MULTI_DETECTOR_SECOND_THRESHOLD: f64 = 0.45;
/// Authentic C2PA hardware camera suspicion attenuation factor.
pub const AUTHENTIC_C2PA_ATTENUATION: f64 = 0.45;
/// Stage-2 ad/link blocking threshold.
pub const LINK_BLOCK_THRESHOLD: f64 = 0.55;

/// Analyzes encoded image container bytes (PNG, JPEG, WebP, ISO-BMFF/JUMBF) 100% offline.
///
/// 1. Parses C2PA/JUMBF manifests and container metadata (`tEXt`/`iTXt`/`zTXt`, `APP1`/`APP11`/`COM`, `EXIF`/`XMP `).
/// 2. For decodable PNG images, also extracts RGBA pixels and runs the full DWT/DCT/LSB/FFT/SRM/Chromatic pipeline.
/// 3. Authentic C2PA hardware camera captures (`digitalCapture`) attenuate false pixel suspicion;
///    explicit AI C2PA/generator claims immediately elevate to [`RiskLevel::VerifiedAi`].
///
/// Never panics on empty, truncated, corrupt, or adversarial inputs.
pub fn analyze_image_bytes(bytes: &[u8]) -> MediaVerdict {
    let start = Instant::now();
    if bytes.is_empty() {
        return MediaVerdict {
            is_ai_or_scam: false,
            risk_level: RiskLevel::Safe,
            action: InterventionAction::None,
            confidence: 0.0,
            signals: Vec::new(),
            plain_reason: "Empty image buffer".to_string(),
            elapsed_ms: elapsed_ms(start),
        };
    }

    let prov = analyze_provenance(bytes);
    let mut signals = vec![prov.signal.clone()];

    // Hard verified AI provenance -> immediately VerifiedAi (Stage 1 visual + haptic notification).
    if prov.has_ai_c2pa_assertion || prov.has_ai_metadata {
        let confidence = if prov.has_ai_c2pa_assertion { 0.99 } else { 0.96 };
        let reason = if prov.has_ai_c2pa_assertion {
            format!(
                "Verified C2PA AI-generated provenance ({})",
                prov.matched_ai_markers.join(", ")
            )
        } else {
            format!(
                "AI generator metadata found ({})",
                prov.matched_ai_markers.join(", ")
            )
        };
        return MediaVerdict {
            is_ai_or_scam: true,
            risk_level: RiskLevel::VerifiedAi,
            action: InterventionAction::NotifyAiDetected,
            confidence,
            signals,
            plain_reason: reason,
            elapsed_ms: elapsed_ms(start),
        };
    }

    // If PNG pixels can be decoded cleanly, run full pixel-level forensic pipeline as well!
    if let Some(decoded) = decode_png_to_rgba(bytes) {
        let (mut pixel_score, pixel_signals, pixel_reason) =
            evaluate_rgba_signals(&decoded.rgba, decoded.width, decoded.height);
        signals.extend(pixel_signals);

        // Authentic C2PA camera capture (`digitalCapture`) reduces false-positive pixel suspicion.
        if prov.has_authentic_c2pa_camera {
            pixel_score *= AUTHENTIC_C2PA_ATTENUATION;
        }
        let confidence = pixel_score.clamp(0.0, 1.0);
        let (is_ai_or_scam, risk_level, action, plain_reason) = if confidence >= MEDIA_FLAG_THRESHOLD
        {
            (
                true,
                RiskLevel::LikelyAi,
                InterventionAction::NotifyAiDetected,
                pixel_reason,
            )
        } else if confidence >= MEDIA_CAUTION_THRESHOLD {
            (
                false,
                RiskLevel::Caution,
                InterventionAction::None,
                format!("Borderline visual artifact ({pixel_reason})"),
            )
        } else if prov.has_authentic_c2pa_camera {
            (
                false,
                RiskLevel::Safe,
                InterventionAction::None,
                "Authentic C2PA hardware camera capture verified".to_string(),
            )
        } else {
            (
                false,
                RiskLevel::Safe,
                InterventionAction::None,
                "No AI provenance or synthetic visual artifacts detected".to_string(),
            )
        };

        return MediaVerdict {
            is_ai_or_scam,
            risk_level,
            action,
            confidence,
            signals,
            plain_reason,
            elapsed_ms: elapsed_ms(start),
        };
    }

    // Non-PNG containers (JPEG / WebP / ISO-BMFF) without AI provenance metadata:
    // return clean Safe provenance verdict.
    let reason = if prov.has_authentic_c2pa_camera {
        "Authentic C2PA hardware camera capture verified".to_string()
    } else if prov.has_authentic_camera_exif {
        "Authentic camera EXIF metadata present; no AI indicators".to_string()
    } else {
        "No AI provenance or generator metadata detected in container".to_string()
    };

    MediaVerdict {
        is_ai_or_scam: false,
        risk_level: RiskLevel::Safe,
        action: InterventionAction::None,
        confidence: 0.0,
        signals,
        plain_reason: reason,
        elapsed_ms: elapsed_ms(start),
    }
}

/// Analyzes raw RGBA8888 pixels 100% offline using 2-level Haar DWT, 8x8 DCT-II + LSB,
/// 2D Radix-2 FFT Radial PSD (JPEG-harmonic masked), SRM 3x3 patch consistency (with flat-UI
/// and optical-bokeh guards), and Chromatic Bayer residual correlation.
pub fn analyze_rgba_frame(rgba: &[u8], width: u32, height: u32) -> MediaVerdict {
    let start = Instant::now();
    let (confidence, signals, top_reason) = evaluate_rgba_signals(rgba, width, height);

    let (is_ai_or_scam, risk_level, action, plain_reason) = if confidence >= MEDIA_FLAG_THRESHOLD {
        (
            true,
            RiskLevel::LikelyAi,
            InterventionAction::NotifyAiDetected,
            top_reason,
        )
    } else if confidence >= MEDIA_CAUTION_THRESHOLD {
        (
            false,
            RiskLevel::Caution,
            InterventionAction::None,
            format!("Mild forensic anomaly ({top_reason})"),
        )
    } else {
        (
            false,
            RiskLevel::Safe,
            InterventionAction::None,
            "Natural visual characteristics; no AI artifacts detected".to_string(),
        )
    };

    MediaVerdict {
        is_ai_or_scam,
        risk_level,
        action,
        confidence,
        signals,
        plain_reason,
        elapsed_ms: elapsed_ms(start),
    }
}

/// Stage-2 ad/link tap interception decision.
///
/// Combines upstream visual AI detection (`image_flagged`, `is_ad_container`), zero-width
/// Unicode steganography detection, RFC 3492 punycode / mixed-script homograph & brand-spoof
/// URL analysis, and multilingual HK + global scam-ad detection — with strict hard-negative
/// awareness for official domains and anti-scam advisories.
pub fn evaluate_ad_link_click(
    url: &str,
    text: &str,
    is_ad_container: bool,
    image_flagged: bool,
) -> LinkInterceptDecision {
    let start = Instant::now();
    let report = analyze_url_and_ad_text(url, text);

    let mut signals = vec![
        report.url_signal.clone(),
        report.text_signal.clone(),
        report.zero_width.signal.clone(),
    ];

    // Upstream visual context signal (Stage 1 -> Stage 2 escalation).
    let visual_score = if image_flagged && is_ad_container {
        0.92
    } else if image_flagged && !report.is_official_trusted && !report.has_educational_advisory {
        0.78
    } else if image_flagged {
        0.20
    } else {
        0.0
    };
    let visual_weight = if image_flagged { 0.40 } else { 0.0 };
    signals.push(DetectionSignal::new(
        "upstream_ai_media_context",
        "ad_link",
        visual_score,
        visual_weight,
        format!("is_ad_container={is_ad_container}, image_flagged={image_flagged}"),
    ));

    let url_s = report.url_signal.score;
    let text_s = report.text_signal.score;
    let zw_s = report.zero_width.signal.score;
    let weighted = fuse_signals(&signals);

    // Deterministic Stage-2 fusion with hard-negative awareness & separate AI vs Phishing modals:
    // 1. Explicit URL spoof (homograph / punycode brand spoof / deep subdomain / fake OAuth / @ / raw IP)
    //    ALWAYS blocks as Phishing/Scam website (`BlockPhishingWithModal`).
    // 2. Email header / display-name / reply-to spoofing ALWAYS blocks as Phishing (`BlockPhishingWithModal`).
    // 3. Tapping a flagged AI ad (`image_flagged && is_ad_container`) ALWAYS triggers Stage-2 modal
    //    (`BlockLinkWithModal` unless strong URL/credential phishing dominates).
    // 4. Official trusted ASCII domain without explicit spoof or email spoof NEVER blocks.
    // 5. Educational anti-scam advisories without explicit spoof / email spoof / flagged AI NEVER block.
    // 6. General phishing/scam website vs AI-media/zero-width watermark routing.
    let (should_block, is_phishing_modal, risk_level, confidence, plain_reason) =
        if report.has_explicit_url_spoof {
            let conf = url_s.max(0.92).max(weighted).clamp(0.0, 1.0);
            (
                true,
                true,
                RiskLevel::HighRiskScam,
                conf,
                format!(
                    "Phishing or spoofed website link blocked ({})",
                    report.matched_url_indicators.join(", ")
                ),
            )
        } else if report.has_email_spoof {
            let conf = text_s.max(0.92).max(weighted).clamp(0.0, 1.0);
            (
                true,
                true,
                RiskLevel::HighRiskScam,
                conf,
                format!(
                    "Spoofed email sender or reply-to phishing blocked ({})",
                    report.matched_text_indicators.join(", ")
                ),
            )
        } else if image_flagged && is_ad_container {
            let conf = (0.85_f64).max(url_s).max(text_s).max(zw_s).clamp(0.0, 1.0);
            let phishing_dominates = report.is_phishing_scam && url_s >= 0.85;
            let level = if phishing_dominates || url_s >= 0.70 || text_s >= 0.70 {
                RiskLevel::HighRiskScam
            } else {
                RiskLevel::LikelyAi
            };
            let reason = if phishing_dominates {
                format!(
                    "Phishing website link blocked ({})",
                    report.url_signal.detail
                )
            } else {
                "Flagged AI-generated advertisement link blocked".to_string()
            };
            (true, phishing_dominates, level, conf, reason)
        } else if report.is_official_trusted && zw_s < 0.60 {
            (
                false,
                false,
                RiskLevel::Safe,
                0.0,
                format!(
                    "Verified official domain ({}); allowed without blocking",
                    report.normalized_host
                ),
            )
        } else if report.has_educational_advisory && url_s < 0.65 && zw_s < 0.60 && !image_flagged {
            (
                false,
                false,
                RiskLevel::Safe,
                (weighted * 0.25).clamp(0.0, 0.25),
                "Anti-scam advisory or educational warning; allowed".to_string(),
            )
        } else {
            // General link/ad scoring: combine strongest orthogonal channel with weighted mean.
            let mut combined = weighted;
            let max_s = url_s.max(text_s).max(zw_s).max(visual_score);

            // Shortener + credential/coercion/financial text, or strong phishing/scam copy, or ZW stego, or flagged image.
            if url_s >= 0.72 || text_s >= 0.75 || zw_s >= 0.65 || visual_score >= 0.75 {
                combined = (0.75 * max_s + 0.25 * weighted).clamp(0.0, 1.0);
            } else if is_ad_container
                && (text_s >= 0.55 || url_s >= 0.40)
                && (text_s + url_s >= 0.85)
            {
                combined = (0.65 * max_s + 0.35 * weighted).clamp(0.0, 1.0);
            }

            if combined >= LINK_BLOCK_THRESHOLD {
                let ai_dominates = (image_flagged && visual_score >= url_s && !report.is_phishing_scam)
                    || (image_flagged && url_s < 0.72 && text_s < 0.75)
                    || (zw_s >= 0.65 && !report.is_phishing_scam && url_s < 0.50 && text_s < 0.55);
                let use_phishing_modal = !ai_dominates;
                let level = if use_phishing_modal
                    || url_s >= 0.72
                    || text_s >= 0.75
                    || (image_flagged && text_s >= 0.50)
                {
                    RiskLevel::HighRiskScam
                } else {
                    RiskLevel::LikelyAi
                };
                let reason = if url_s >= text_s && url_s >= zw_s && url_s >= visual_score {
                    report.url_signal.detail.clone()
                } else if zw_s >= text_s && zw_s >= visual_score {
                    format!(
                        "Zero-width Unicode obfuscation detected ({})",
                        report.zero_width.signal.detail
                    )
                } else if visual_score >= text_s {
                    "Link attached to flagged AI-generated media".to_string()
                } else {
                    report.text_signal.detail.clone()
                };
                (true, use_phishing_modal, level, combined, reason)
            } else if combined >= 0.32 {
                (
                    false,
                    false,
                    RiskLevel::Caution,
                    combined,
                    "Unverified link with mild caution indicator".to_string(),
                )
            } else {
                (
                    false,
                    false,
                    RiskLevel::Safe,
                    combined,
                    "Link and ad context appear safe".to_string(),
                )
            }
        };

    let (action, modal_title_key, modal_body_key) = if should_block {
        if is_phishing_modal {
            (
                InterventionAction::BlockPhishingWithModal,
                MODAL_PHISHING_WARNING_TITLE_KEY.to_string(),
                MODAL_PHISHING_WARNING_BODY_KEY.to_string(),
            )
        } else {
            (
                InterventionAction::BlockLinkWithModal,
                MODAL_AI_WARNING_TITLE_KEY.to_string(),
                MODAL_AI_WARNING_BODY_KEY.to_string(),
            )
        }
    } else {
        (InterventionAction::None, String::new(), String::new())
    };

    LinkInterceptDecision {
        should_block,
        risk_level,
        action,
        confidence,
        signals,
        modal_title_key,
        modal_body_key,
        plain_reason,
        elapsed_ms: elapsed_ms(start),
    }
}

/// Alias matching `docs/ALGORITHMS.md` / FFI naming (`evaluate_ad_link`).
pub fn evaluate_ad_link(
    url: &str,
    text: &str,
    is_ad_container: bool,
    image_flagged: bool,
) -> LinkInterceptDecision {
    evaluate_ad_link_click(url, text, is_ad_container, image_flagged)
}

/// Deterministic core pixel forensic fusion shared between `analyze_rgba_frame` and PNG `analyze_image_bytes`.
fn evaluate_rgba_signals(rgba: &[u8], width: u32, height: u32) -> (f64, Vec<DetectionSignal>, String) {
    let Some(work) = extract_working_luma(rgba, width, height) else {
        return (
            0.0,
            Vec::new(),
            "Frame too small or malformed RGBA buffer".to_string(),
        );
    };

    let dwt = analyze_haar_dwt(&work.luma, work.width, work.height);
    let dct_lsb = analyze_dct_and_lsb(rgba, width, height, &work.luma, work.width, work.height);
    let fft = analyze_fft_psd(rgba, width, height);
    let srm_full = analyze_srm_patches(&work.luma, work.width, work.height);
    let srm_signal = if (width as usize) > MAX_WORK_DIM || (height as usize) > MAX_WORK_DIM {
        if let Some(native) = extract_native_center_luma(rgba, width, height) {
            let srm_native = analyze_srm_patches(&native.luma, native.width, native.height);
            let oversmooth = if srm_full.bokeh_suppressed {
                0.0
            } else {
                srm_native.oversmooth_score
            };
            let score = oversmooth
                .max(srm_full.splice_inconsistency_score)
                .clamp(0.0, 1.0);
            DetectionSignal::new(
                "srm_patch_consistency",
                "forensics",
                score,
                0.26,
                format!(
                    "native_oversmooth={oversmooth:.2}, full_splice={:.2}, bokeh_guard={}",
                    srm_full.splice_inconsistency_score, srm_full.bokeh_suppressed
                ),
            )
        } else {
            srm_full.signal.clone()
        }
    } else {
        srm_full.signal.clone()
    };
    let chroma = analyze_chromatic_bayer(rgba, width, height);

    let signals = vec![
        dwt.signal.clone(),
        dct_lsb.signal.clone(),
        fft.signal.clone(),
        srm_signal.clone(),
        chroma.signal.clone(),
    ];

    let weighted_mean = fuse_signals(&signals);
    let mut primary = [
        dwt.signal.score,
        dct_lsb.signal.score,
        fft.signal.score,
        srm_signal.score,
    ];
    primary.sort_by(|a, b| b.total_cmp(a));
    let max_primary = primary[0];
    let second_primary = primary[1];

    // Orthogonal peak-preserving fusion:
    // - Strong single forensic channel (e.g. SynthID DWT watermark OR localized face-swap OR GAN checkerboard)
    // - Or convergent dual-channel anomaly (e.g. diffusion over-smoothing + spectral roll-off)
    // - Otherwise falls back cleanly to weighted mean across all signals.
    let fused = if max_primary >= PRIMARY_DETECTOR_STRONG_THRESHOLD {
        (0.75 * max_primary + 0.25 * weighted_mean).clamp(0.0, 1.0)
    } else if max_primary >= MULTI_DETECTOR_TOP_THRESHOLD
        && second_primary >= MULTI_DETECTOR_SECOND_THRESHOLD
    {
        (0.55 * max_primary + 0.30 * second_primary + 0.15 * weighted_mean).clamp(0.0, 1.0)
    } else {
        weighted_mean
    };

    let top_reason = signals
        .iter()
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .map(|s| format!("{}: {}", s.name, s.detail))
        .unwrap_or_else(|| "Forensic analysis complete".to_string());

    (fused, signals, top_reason)
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}
