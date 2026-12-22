//! Deterministic lightweight linear/logistic voice deepfake classifier (`< 1 KB` weights,
//! `< 15 ms` per 1 s audio) for `verishield-voice` (Tier 1 Universal).
//!
//! All feature scoring functions, weights, bias, and thresholds are explicitly documented
//! constants so `reference-python/` can reproduce identical outputs within `<= 1e-3`.

use std::time::Instant;

use verishield_core::{DetectionSignal, DeviceTier, InterventionAction, RiskLevel, VoiceVerdict};

use crate::dsp::{extract_voice_features, VoiceFeatures, FRAME_LEN};

/// Decision threshold on fused logistic probability for flagging synthetic/scam speech.
pub const VOICE_DECISION_THRESHOLD: f64 = 0.50;
/// High-risk scam escalation threshold for strong multi-signal deepfake convergence.
pub const VOICE_HIGH_RISK_THRESHOLD: f64 = 0.80;
/// Mild caution threshold (unflagged, `is_synthetic_or_scam == false`).
pub const VOICE_CAUTION_THRESHOLD: f64 = 0.35;

/// Minimum overall RMS required to classify audio (below this is treated as silence).
pub const MIN_SPEECH_RMS: f64 = 1e-4;
/// Minimum active speech frames required for forensic classification.
pub const MIN_ACTIVE_FRAMES: usize = 4;
/// Minimum voiced-to-active frame ratio required before declaring synthetic voice
/// (prevents false positives on pure background fan/street/static noise).
pub const MIN_VOICED_RATIO: f64 = 0.08;

/// Compact deterministic logistic fusion parameters (`< 128 bytes` total).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VoiceClassifierWeights {
    /// Logistic intercept (negative bias requires clear multi-signal forensic convergence).
    pub bias: f64,
    /// Weight for `lfcc_temporal_dynamics` (`[0, 1]`).
    pub w_lfcc: f64,
    /// Weight for `telephony_aware_spectral_cutoff` (`[0, 1]`).
    pub w_cutoff: f64,
    /// Weight for `micro_prosody_jitter_shimmer` (`[0, 1]`).
    pub w_prosody: f64,
    /// Weight for `harmonic_to_noise_ratio` (`[0, 1]`).
    pub w_hnr: f64,
    /// Weight for `digital_silence_gate` (`[0, 1]`).
    pub w_silence: f64,
    /// Weight for `splice_discontinuity` (`[0, 1]`).
    pub w_splice: f64,
    /// Hinged non-linear boost when `s_splice > 0.55` (catches half-real/half-cloned splices).
    pub w_splice_hinge: f64,
    /// Hinged non-linear boost when `s_silence > 0.65` (catches `-90 dBFS` digital-zero gates).
    pub w_silence_hinge: f64,
    /// Weight for `neural_codec_periodicity` (`[0, 1]`: ElevenLabs/RVQ/HiFi-GAN hop-grid & tilt).
    pub w_codec: f64,
    /// Hinged non-linear boost when `s_codec > 0.62` (catches breathy hyper-realistic neural clones).
    pub w_codec_hinge: f64,
}

/// Canonical Tier-1 voice classifier weights (mirrored verbatim in `reference-python/`).
pub const DEFAULT_VOICE_WEIGHTS: VoiceClassifierWeights = VoiceClassifierWeights {
    bias: -3.05,
    w_lfcc: 1.85,
    w_cutoff: 1.25,
    w_prosody: 3.35,
    w_hnr: 1.50,
    w_silence: 1.45,
    w_splice: 1.80,
    w_splice_hinge: 6.20,
    w_silence_hinge: 4.80,
    w_codec: 3.10,
    w_codec_hinge: 3.80,
};

/// Normalized report weights stored on emitted [`DetectionSignal`] entries (sum = `1.0`).
const SIGNAL_DISPLAY_WEIGHTS: [f64; 7] = [0.18, 0.12, 0.24, 0.14, 0.09, 0.09, 0.14];

/// Logistic sigmoid `1 / (1 + exp(-z))` with overflow-safe clamping.
#[inline]
pub fn sigmoid(z: f64) -> f64 {
    if !z.is_finite() {
        return 0.0;
    }
    let clamped = z.clamp(-40.0, 40.0);
    1.0 / (1.0 + (-clamped).exp())
}

/// Computes an organic human micro-prosody confidence score (`[0.0, 1.0]`).
///
/// High values indicate authentic biological vocal-fold behavior (organic jitter/shimmer,
/// natural glottal breathiness/HNR), including elderly, hoarse, or tremulous voices.
fn compute_organic_prosody_evidence(f: &VoiceFeatures) -> f64 {
    // Organic RAP jitter (>= 0.22% healthy, higher for elderly/hoarse).
    let jitter_ok = ((f.rap_jitter_pct - 0.16) / 0.20).clamp(0.0, 1.0);
    // Organic cycle-to-cycle amplitude shimmer (>= 1.8% healthy, higher for elderly/hoarse).
    let shimmer_ok = ((f.shimmer_pct - 1.35) / 1.40).clamp(0.0, 1.0);
    // Natural HNR (<= 21.5 dB, including lower HNR for hoarse/breathy/noisy voices).
    let hnr_ok = ((23.5 - f.hnr_mean_db) / 4.5).clamp(0.0, 1.0);
    // Gate shimmer/HNR organic credit by jitter_ok so breathy neural clones with robotic
    // micro-jitter (< 0.15% RAP) cannot spoof high organic prosody via injected breath noise.
    let breath_gate = 0.30 + 0.70 * jitter_ok;
    (0.45 * jitter_ok + (0.35 * shimmer_ok + 0.20 * hnr_ok) * breath_gate).clamp(0.0, 1.0)
}

/// Computes the 7 normalized forensic signal scores (`[0.0, 1.0]`) and details from [`VoiceFeatures`].
pub fn compute_voice_signals(f: &VoiceFeatures) -> Vec<DetectionSignal> {
    let organic_evidence = compute_organic_prosody_evidence(f);

    // 1. LFCC temporal dynamics: neural vocoders exhibit collapsed delta-LFCC & static-LFCC variance.
    let low_delta_score = ((0.11 - f.delta_lfcc_var) / 0.095).clamp(0.0, 1.0);
    let low_static_score = ((0.45 - f.static_lfcc_var) / 0.38).clamp(0.0, 1.0);
    let low_hi_delta_score = ((0.06 - f.high_order_delta_lfcc_var) / 0.05).clamp(0.0, 1.0);
    // On narrowband telephony speech, high-order LFCC (4-8 kHz) is naturally quiet, so focus on core bands.
    let s_lfcc = if f.is_narrowband_telephony {
        (0.65 * low_delta_score + 0.35 * low_static_score).clamp(0.0, 1.0)
    } else {
        (0.55 * low_delta_score + 0.25 * low_static_score + 0.20 * low_hi_delta_score)
            .clamp(0.0, 1.0)
    };

    // 2. Telephony-aware spectral cutoff & flatness:
    //    Distinguishes genuine 300-3400 Hz cellular human speech from bandlimited synthetic vocoders.
    let raw_cutoff_score = if f.is_narrowband_telephony {
        // Sharp 3.4 kHz cutoff: suppress strongly when organic human micro-prosody is present!
        let synth_telephony_factor = (1.0 - organic_evidence).clamp(0.0, 1.0);
        let flatness_rigidity = ((0.035 - f.spectral_flatness_std) / 0.03).clamp(0.0, 1.0);
        (synth_telephony_factor * (0.75 + 0.25 * flatness_rigidity)).clamp(0.0, 1.0)
    } else {
        // Wideband audio: look for brickwall upper-band vocoder cutoff (6-8 kHz missing while 4-5.5 kHz active)
        // or abnormal metallic low spectral flatness variance paired with depressed high band.
        let brickwall_6k = if f.high_band_ratio >= 0.015 {
            ((0.08 - f.upper_cutoff_ratio) / 0.075).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let rigid_sfm = ((0.03 - f.spectral_flatness_std) / 0.025).clamp(0.0, 1.0);
        let tonal_buzz = ((0.04 - f.spectral_flatness_tele) / 0.035).clamp(0.0, 1.0);
        let combined = (0.45 * brickwall_6k + 0.35 * rigid_sfm + 0.20 * tonal_buzz).clamp(0.0, 1.0);
        // Attenuate if strongly organic human prosody is present.
        (combined * (1.0 - 0.55 * organic_evidence)).clamp(0.0, 1.0)
    };
    let s_cutoff = raw_cutoff_score;

    // 3. Micro-prosody F0 jitter & cycle shimmer:
    //    Flags ONLY abnormally smooth/robotic micro-prosody; NEVER penalizes elderly/hoarse/tremulous higher jitter/shimmer!
    let low_rap_score = ((0.235 - f.rap_jitter_pct) / 0.175).clamp(0.0, 1.0);
    let low_jitter_score = ((0.30 - f.jitter_pct) / 0.22).clamp(0.0, 1.0);
    let low_shimmer_score = ((1.75 - f.shimmer_pct) / 1.25).clamp(0.0, 1.0);
    let locked_f0_score = if f.rap_jitter_pct < 0.24 {
        ((0.014 - f.f0_cv) / 0.012).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let base_prosody = (0.38 * low_rap_score
        + 0.12 * low_jitter_score
        + 0.38 * low_shimmer_score
        + 0.12 * locked_f0_score)
        .clamp(0.0, 1.0);
    // Preserve robotic RAP micro-jitter signal even when synthetic breath noise inflates shimmer.
    let s_prosody = base_prosody.max(0.90 * low_rap_score).clamp(0.0, 1.0);

    // 4. Harmonic-to-Noise Ratio (HNR):
    //    Flags hyper-clean synthetic periodicity (> 21.5 dB) & abnormally steady HNR;
    //    low HNR (elderly/hoarse/noisy human) scores 0.0.
    let high_hnr_score = ((f.hnr_mean_db - 20.8) / 7.5).clamp(0.0, 1.0);
    let uniform_hnr_score = if f.hnr_mean_db > 19.0 {
        ((1.8 - f.hnr_std_db) / 1.4).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let s_hnr = (0.75 * high_hnr_score + 0.25 * uniform_hnr_score).clamp(0.0, 1.0);

    // 5. Synthetic -90 dBFS Digital-Zero Silence Gate vs Natural Room-Tone Pauses:
    let digital_zero_evidence = if f.interior_digital_zero_frames >= 2 {
        let count_term = ((f.interior_digital_zero_frames as f64) / 4.0).clamp(0.5, 1.0);
        let cliff_term = if f.abrupt_gate_transitions >= 1 {
            1.0
        } else {
            0.72
        };
        let room_tone_ratio = (f.natural_room_tone_frames as f64)
            / ((f.natural_room_tone_frames + f.interior_digital_zero_frames) as f64 + 1e-6);
        let purity_factor = (1.0 - 0.35 * room_tone_ratio).clamp(0.65, 1.0);
        (count_term * cliff_term * purity_factor).clamp(0.0, 1.0)
    } else if f.abrupt_gate_transitions >= 2 && f.natural_room_tone_frames == 0 {
        0.80
    } else {
        0.0
    };
    let s_silence = digital_zero_evidence;

    // 6. Splice / Noise-Floor Discontinuity & Half-Authentic/Half-Cloned Detection:
    let floor_jump_score = ((f.noise_floor_jump_db - 11.5) / 14.0).clamp(0.0, 1.0);
    let flux_spike_score = ((f.max_spectral_flux_zscore - 4.2) / 4.0).clamp(0.0, 1.0);
    let waveform_tear_score = ((f.max_waveform_jump_ratio - 4.5) / 3.5).clamp(0.0, 1.0);

    // Half-authentic / half-cloned splice indicator: strong acoustic regime jump AND one half looks synthetic.
    let half_splice_score = if f.worst_half_synthetic_score >= 0.52 && f.half_regime_shift >= 0.35 {
        let gap = (f.worst_half_synthetic_score - f.best_half_synthetic_score).max(0.0);
        let gap_boost = ((gap - 0.25) / 0.35).clamp(0.0, 1.0);
        (0.35 * f.half_regime_shift + 0.40 * f.worst_half_synthetic_score + 0.25 * gap_boost)
            .clamp(0.0, 1.0)
    } else {
        0.0
    };

    // High-sigma broadband spectral-flux seam co-occurring with cross-half acoustic regime shift.
    let seam_plus_regime = if flux_spike_score >= 0.65 && f.half_regime_shift >= 0.65 {
        (0.45 * flux_spike_score + 0.55 * f.half_regime_shift).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let raw_seam = (0.45 * floor_jump_score + 0.30 * flux_spike_score + 0.25 * waveform_tear_score)
        .clamp(0.0, 1.0);
    let s_splice = half_splice_score
        .max(seam_plus_regime)
        .max(raw_seam)
        .max(if floor_jump_score >= 0.70 && (flux_spike_score >= 0.40 || waveform_tear_score >= 0.40) {
            0.88
        } else {
            0.0
        })
        .clamp(0.0, 1.0);

    vec![
        DetectionSignal::new(
            "lfcc_temporal_dynamics",
            "spectral_cepstral",
            s_lfcc,
            SIGNAL_DISPLAY_WEIGHTS[0],
            format!(
                "delta_lfcc_var={:.4}, static_lfcc_var={:.4}, hi_delta_var={:.4}",
                f.delta_lfcc_var, f.static_lfcc_var, f.high_order_delta_lfcc_var
            ),
        ),
        DetectionSignal::new(
            "telephony_aware_spectral_cutoff",
            "spectral_band",
            s_cutoff,
            SIGNAL_DISPLAY_WEIGHTS[1],
            format!(
                "narrowband={}, high_band_ratio={:.4}, upper_cut={:.4}, organic_prosody={:.2}",
                f.is_narrowband_telephony, f.high_band_ratio, f.upper_cutoff_ratio, organic_evidence
            ),
        ),
        DetectionSignal::new(
            "micro_prosody_jitter_shimmer",
            "prosody",
            s_prosody,
            SIGNAL_DISPLAY_WEIGHTS[2],
            format!(
                "f0={:.1}Hz(cv={:.3}), jitter={:.3}%, rap={:.3}%, shimmer={:.2}%",
                f.f0_mean_hz, f.f0_cv, f.jitter_pct, f.rap_jitter_pct, f.shimmer_pct
            ),
        ),
        DetectionSignal::new(
            "harmonic_to_noise_ratio",
            "harmonicity",
            s_hnr,
            SIGNAL_DISPLAY_WEIGHTS[3],
            format!(
                "hnr_mean={:.2}dB, hnr_std={:.2}dB",
                f.hnr_mean_db, f.hnr_std_db
            ),
        ),
        DetectionSignal::new(
            "digital_silence_gate",
            "silence_forensics",
            s_silence,
            SIGNAL_DISPLAY_WEIGHTS[4],
            format!(
                "digital_zero_frames={}, abrupt_gates={}, room_tone_frames={}",
                f.interior_digital_zero_frames,
                f.abrupt_gate_transitions,
                f.natural_room_tone_frames
            ),
        ),
        DetectionSignal::new(
            "splice_discontinuity",
            "tampering",
            s_splice,
            SIGNAL_DISPLAY_WEIGHTS[5],
            format!(
                "floor_jump={:.1}dB, flux_z={:.2}, tear={:.2}, half_shift={:.2}, worst_half={:.2}",
                f.noise_floor_jump_db,
                f.max_spectral_flux_zscore,
                f.max_waveform_jump_ratio,
                f.half_regime_shift,
                f.worst_half_synthetic_score
            ),
        ),
        DetectionSignal::new(
            "neural_codec_periodicity",
            "vocoder_forensics",
            (f.codec_periodicity_score * (1.0 - 0.55 * organic_evidence)).clamp(0.0, 1.0),
            SIGNAL_DISPLAY_WEIGHTS[6],
            format!(
                "codec_score={:.3}, frame_prom={:.2}, brilliance_tilt_std={:.2}dB/kHz",
                f.codec_periodicity_score, f.vocoder_frame_periodicity, f.brilliance_tilt_std
            ),
        ),
    ]
}

/// Classifies extracted [`VoiceFeatures`] using [`DEFAULT_VOICE_WEIGHTS`] (or custom weights).
pub fn classify_voice_features_with_weights(
    features: &VoiceFeatures,
    weights: &VoiceClassifierWeights,
    elapsed_ms: f64,
) -> VoiceVerdict {
    // Insufficient duration or silence -> Safe (never false-positive on silence/empty audio).
    if features.sample_count < FRAME_LEN * 2
        || features.overall_rms < MIN_SPEECH_RMS
        || features.active_frames < MIN_ACTIVE_FRAMES
    {
        return VoiceVerdict {
            is_synthetic_or_scam: false,
            risk_level: RiskLevel::Safe,
            action: InterventionAction::None,
            confidence: 0.0,
            tier_used: DeviceTier::Standard,
            signals: Vec::new(),
            plain_reason: String::from("Insufficient speech energy or duration for voice forensics"),
            elapsed_ms,
        };
    }

    let voiced_ratio = (features.voiced_frames as f64) / (features.active_frames as f64);
    if features.voiced_frames < 3 || voiced_ratio < MIN_VOICED_RATIO {
        return VoiceVerdict {
            is_synthetic_or_scam: false,
            risk_level: RiskLevel::Safe,
            action: InterventionAction::None,
            confidence: 0.02,
            tier_used: DeviceTier::Standard,
            signals: Vec::new(),
            plain_reason: String::from("No sustained voiced speech detected (ambient noise only)"),
            elapsed_ms,
        };
    }

    let signals = compute_voice_signals(features);
    let s_lfcc = signals[0].score;
    let s_cutoff = signals[1].score;
    let s_prosody = signals[2].score;
    let s_hnr = signals[3].score;
    let s_silence = signals[4].score;
    let s_splice = signals[5].score;
    let s_codec = signals[6].score;

    let splice_hinge = (s_splice - 0.55).max(0.0);
    let silence_hinge = (s_silence - 0.65).max(0.0);
    let codec_hinge = (s_codec - 0.62).max(0.0);

    let logit = weights.bias
        + weights.w_lfcc * s_lfcc
        + weights.w_cutoff * s_cutoff
        + weights.w_prosody * s_prosody
        + weights.w_hnr * s_hnr
        + weights.w_silence * s_silence
        + weights.w_splice * s_splice
        + weights.w_splice_hinge * splice_hinge
        + weights.w_silence_hinge * silence_hinge
        + weights.w_codec * s_codec
        + weights.w_codec_hinge * codec_hinge;

    let confidence = sigmoid(logit).clamp(0.0, 1.0);
    let is_synthetic_or_scam = confidence >= VOICE_DECISION_THRESHOLD;

    let risk_level = if confidence >= VOICE_HIGH_RISK_THRESHOLD {
        RiskLevel::HighRiskScam
    } else if is_synthetic_or_scam {
        RiskLevel::LikelyAi
    } else if confidence >= VOICE_CAUTION_THRESHOLD {
        RiskLevel::Caution
    } else {
        RiskLevel::Safe
    };

    let action = if is_synthetic_or_scam {
        InterventionAction::NotifyAiDetected
    } else {
        InterventionAction::None
    };

    let plain_reason = build_plain_reason(is_synthetic_or_scam, features, &signals);

    VoiceVerdict {
        is_synthetic_or_scam,
        risk_level,
        action,
        confidence,
        tier_used: DeviceTier::Standard,
        signals,
        plain_reason,
        elapsed_ms,
    }
}

/// Classifies extracted [`VoiceFeatures`] using canonical [`DEFAULT_VOICE_WEIGHTS`].
pub fn classify_voice_features(features: &VoiceFeatures) -> VoiceVerdict {
    classify_voice_features_with_weights(features, &DEFAULT_VOICE_WEIGHTS, 0.0)
}

fn build_plain_reason(
    flagged: bool,
    features: &VoiceFeatures,
    signals: &[DetectionSignal],
) -> String {
    if !flagged {
        if features.is_narrowband_telephony {
            return String::from(
                "Authentic narrowband cellular voice with natural organic micro-prosody",
            );
        }
        return String::from(
            "Natural human voice characteristics detected (organic pitch, shimmer, and room tone)",
        );
    }

    let mut top: Vec<(&str, f64)> = signals
        .iter()
        .filter(|s| s.score >= 0.45)
        .map(|s| (s.name.as_str(), s.score))
        .collect();
    top.sort_by(|a, b| b.1.total_cmp(&a.1));

    if top.is_empty() {
        return String::from("Combined acoustic anomalies consistent with synthetic or cloned voice");
    }

    let labels: Vec<&str> = top
        .into_iter()
        .take(2)
        .map(|(name, _)| match name {
            "micro_prosody_jitter_shimmer" => "unnaturally smooth vocal micro-prosody",
            "lfcc_temporal_dynamics" => "over-smoothed cepstral dynamics",
            "harmonic_to_noise_ratio" => "hyper-periodic synthetic harmonicity",
            "telephony_aware_spectral_cutoff" => "synthetic vocoder band-cutoff artifact",
            "digital_silence_gate" => "synthetic digital-zero silence gating",
            "splice_discontinuity" => "audio splice / noise-floor discontinuity",
            "neural_codec_periodicity" => "neural codec frame-periodicity and spectral-tilt uniformity",
            other => other,
        })
        .collect();

    format!(
        "Suspicious AI or spliced voice detected: {}",
        labels.join(" and ")
    )
}

/// Primary Tier-1 Universal voice deepfake detection entry point.
///
/// Runs 100% offline in pure Rust (`std` + `verishield-core` only, zero network sockets,
/// zero LLM), targeting `< 15 ms` per 1 s of 16 kHz audio.
pub fn analyze_voice_pcm(samples: &[f32], sample_rate: u32) -> VoiceVerdict {
    let start = Instant::now();
    let features = extract_voice_features(samples, sample_rate);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    classify_voice_features_with_weights(&features, &DEFAULT_VOICE_WEIGHTS, elapsed_ms)
}
