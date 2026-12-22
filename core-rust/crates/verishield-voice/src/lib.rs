//! `verishield-voice` — Tier-1 Universal (zero-LLM, 100% offline) Call Shield &
//! Deepfake Voice Forensics crate for VeriShield.
//!
//! Zero external crates.io dependencies (`std` + `verishield-core` only), `#![forbid(unsafe_code)]`,
//! zero network sockets, zero TTS.

#![forbid(unsafe_code)]

pub mod classifier;
pub mod dsp;
pub mod pre_ring;

pub use classifier::{
    analyze_voice_pcm, classify_voice_features, classify_voice_features_with_weights,
    compute_voice_signals, sigmoid, VoiceClassifierWeights, DEFAULT_VOICE_WEIGHTS,
    VOICE_CAUTION_THRESHOLD, VOICE_DECISION_THRESHOLD, VOICE_HIGH_RISK_THRESHOLD,
};
pub use dsp::{
    compute_codec_periodicity_score, extract_voice_features, fft_radix2_in_place, hann_window,
    sanitize_and_resample_to_16k, VoiceFeatures, AUTOCORR_FFT_SIZE, DIGITAL_ZERO_RMS_THRESHOLD,
    FFT_SIZE, FRAME_LEN, HOP_LEN, MAX_ANALYZED_SAMPLES, MOD_FFT_SIZE, MOD_HOP_SAMPLES,
    NUM_LFCC_COEFFS, PITCH_LAG_MAX, PITCH_LAG_MIN, PITCH_WIN_LEN, SPECTRUM_BINS,
    TARGET_SAMPLE_RATE,
};
pub use pre_ring::{
    parse_phone_number, screen_call, screen_incoming_call, ParsedPhone, ThreatPhoneDb,
    BURST_WARN_THRESHOLD, CALL_HIGH_RISK_THRESHOLD, CALL_WARN_THRESHOLD,
    NEIGHBOR_SPOOF_MIN_SHARED_DIGITS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::{FRAC_1_SQRT_2, PI};
    use std::time::Instant;
    use verishield_core::sha256::sha256_hex;
    use verishield_core::{DeviceTier, InterventionAction, RiskLevel};

    // Deterministic Xorshift64 PRNG for reproducible adversarial acoustic synthesis.
    struct Rng64(u64);
    impl Rng64 {
        fn new(seed: u64) -> Self {
            Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        /// Uniform in `[-1.0, 1.0]`.
        fn uniform(&mut self) -> f64 {
            let u = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
            u * 2.0 - 1.0
        }
        /// Approximate unit-variance Gaussian via Irwin-Hall sum of 6 uniforms.
        fn gaussian(&mut self) -> f64 {
            let mut s = 0.0;
            for _ in 0..6 {
                s += self.uniform();
            }
            s * FRAC_1_SQRT_2
        }
    }

    /// One-pole low-pass + high-pass filter simulating 300-3,400 Hz narrowband cellular telephony.
    fn apply_telephony_bandpass(pcm: &mut [f32], sr: f64) {
        // 3rd-order cascaded RC low-pass around 3.2 kHz to produce steep 3.4-4 kHz telephony rolloff.
        let rc_lp = 1.0 / (2.0 * PI * 3100.0);
        let dt = 1.0 / sr;
        let alpha_lp = dt / (rc_lp + dt);
        for _pass in 0..4 {
            let mut y = 0.0_f64;
            for s in pcm.iter_mut() {
                y += alpha_lp * (f64::from(*s) - y);
                *s = y as f32;
            }
        }
        // 1st-order high-pass at 300 Hz.
        let rc_hp = 1.0 / (2.0 * PI * 300.0);
        let alpha_hp = rc_hp / (rc_hp + dt);
        let mut prev_x = 0.0_f64;
        let mut prev_y = 0.0_f64;
        for s in pcm.iter_mut() {
            let x = f64::from(*s);
            let y = alpha_hp * (prev_y + x - prev_x);
            prev_x = x;
            prev_y = y;
            *s = y as f32;
        }
    }

    /// Synthesizes a realistic human voice waveform (glottal pulse train with organic
    /// cycle-to-cycle stochastic jitter, amplitude shimmer, moving vocal-tract formants,
    /// aspiration breathiness, and natural ambient room-tone pauses).
    #[allow(clippy::too_many_arguments)]
    fn synth_human_voice(
        seed: u64,
        duration_sec: f64,
        base_f0: f64,
        jitter_rel: f64,
        shimmer_rel: f64,
        breath_noise: f64,
        room_noise: f64,
        tremor_hz: f64,
        telephony: bool,
    ) -> Vec<f32> {
        let sr = 16_000.0;
        let n = (duration_sec * sr) as usize;
        let mut rng = Rng64::new(seed);
        let mut out = vec![0.0_f32; n];

        let mut phase = 0.0_f64;
        let mut cycle_f0 = base_f0;
        let mut cycle_amp = 1.0_f64;
        let mut prev_phase = 0.0_f64;

        // Place a natural speech pause in the middle (0.42..0.52 of clip) with steady room tone.
        let pause_start = (n as f64 * 0.42) as usize;
        let pause_end = (n as f64 * 0.52) as usize;

        for (i, slot) in out.iter_mut().enumerate() {
            let t = (i as f64) / sr;
            // Smooth speech envelope with syllable articulation + natural pause.
            let in_pause = i >= pause_start && i < pause_end;
            let env = if in_pause {
                0.0
            } else {
                // Soft syllable amplitude modulation + gentle ramp around pause.
                let ramp = if i < 240 {
                    (i as f64) / 240.0
                } else if i + 240 > n {
                    ((n - i) as f64) / 240.0
                } else if i < pause_start && pause_start - i < 160 {
                    ((pause_start - i) as f64) / 160.0
                } else if i >= pause_end && i - pause_end < 160 {
                    ((i - pause_end) as f64) / 160.0
                } else {
                    1.0
                };
                let syllable = 0.65 + 0.35 * (2.0 * PI * 3.6 * t).sin();
                ramp * syllable
            };

            // Slow prosodic intonation + optional elderly vocal tremor.
            let intonation = 1.0
                + 0.09 * (2.0 * PI * 1.4 * t + (seed as f64)).sin()
                + if tremor_hz > 0.0 {
                    0.035 * (2.0 * PI * tremor_hz * t).sin()
                } else {
                    0.0
                };

            phase += 2.0 * PI * (cycle_f0 * intonation) / sr;
            if phase >= 2.0 * PI {
                phase -= 2.0 * PI;
                // Update stochastic cycle-to-cycle jitter & shimmer on each glottal cycle.
                let j = (rng.gaussian() * jitter_rel).clamp(-0.12, 0.12);
                cycle_f0 = (base_f0 * (1.0 + j)).clamp(75.0, 380.0);
                let sh = (rng.gaussian() * shimmer_rel).clamp(-0.35, 0.35);
                cycle_amp = (1.0 + sh).clamp(0.45, 1.65);
            }
            let _ = prev_phase;
            prev_phase = phase;

            // Time-varying vocal-tract formant resonances (articulatory motion across phonemes).
            let f1_shift = 1.0 + 0.35 * (2.0 * PI * 2.3 * t).sin();
            let f2_shift = 1.0 + 0.45 * (2.0 * PI * 3.1 * t + 0.7).cos();

            let mut voiced = 0.0;
            for h in 1..=14 {
                let hf = (h as f64) * cycle_f0 * intonation;
                if hf > 7600.0 {
                    break;
                }
                // Two moving formant peaks + high-frequency fricative/harmonic tail.
                let g1 = (-((hf - 620.0 * f1_shift) / 280.0).powi(2)).exp();
                let g2 = (-((hf - 1850.0 * f2_shift) / 520.0).powi(2)).exp();
                let g3 = (-((hf - 3200.0) / 850.0).powi(2)).exp() * 0.45;
                let base_decay = 1.0 / (h as f64).powf(0.85);
                let weight = base_decay * (0.25 + 0.9 * g1 + 0.7 * g2 + g3);
                voiced += weight * ((h as f64) * phase + 0.15 * (h as f64)).sin();
            }

            // Natural glottal aspiration turbulence + fricative bursts + ambient room tone.
            let aspiration = rng.gaussian() * breath_noise;
            let room = rng.gaussian() * room_noise;
            let sample = env * (0.19 * cycle_amp * voiced + aspiration) + room;
            *slot = sample.clamp(-0.98, 0.98) as f32;
        }

        if telephony {
            apply_telephony_bandpass(&mut out, sr);
            // Add subtle cellular comfort noise so narrowband line stays realistic.
            for s in &mut out {
                *s = (*s + (rng.gaussian() * 0.004) as f32).clamp(-0.98, 0.98);
            }
        }
        out
    }

    /// Synthesizes a neural TTS / cloned voice waveform (hyper-smooth pitch & cycle amplitude,
    /// high HNR harmonicity, over-smoothed spectral envelope, optional telephony bandlimit,
    /// optional `-90 dBFS` digital-zero silence gates).
    fn synth_cloned_voice(
        seed: u64,
        duration_sec: f64,
        base_f0: f64,
        telephony: bool,
        digital_zero_gate: bool,
        subtle_jitter: f64,
    ) -> Vec<f32> {
        let sr = 16_000.0;
        let n = (duration_sec * sr) as usize;
        let mut rng = Rng64::new(seed);
        let mut out = vec![0.0_f32; n];

        let mut phase = 0.0_f64;
        let pause_start = (n as f64 * 0.44) as usize;
        let pause_end = (n as f64 * 0.54) as usize;

        for (i, slot) in out.iter_mut().enumerate() {
            let t = (i as f64) / sr;
            if digital_zero_gate && i >= pause_start && i < pause_end {
                // Absolute digital-zero TTS silence gate (< -90 dBFS).
                *slot = 0.0;
                continue;
            }
            // Over-smoothed neural pitch contour (almost zero micro-jitter).
            let smooth_intonation = 1.0 + 0.05 * (2.0 * PI * 0.9 * t).sin();
            let micro = if subtle_jitter > 0.0 {
                rng.gaussian() * subtle_jitter
            } else {
                0.0
            };
            let inst_f0 = base_f0 * (smooth_intonation + micro);
            phase += 2.0 * PI * inst_f0 / sr;

            // Static over-smoothed neural vocoder harmonic envelope.
            let mut voiced = 0.0;
            for h in 1..=12 {
                let hf = (h as f64) * inst_f0;
                if hf > 5200.0 {
                    // Classic neural vocoder high-band rolloff / brickwall above ~5.2 kHz.
                    break;
                }
                let weight = 1.0 / (h as f64).powf(0.95);
                voiced += weight * ((h as f64) * phase).sin();
            }

            let env = 0.85 + 0.12 * (2.0 * PI * 2.0 * t).sin();
            let tiny_noise = rng.gaussian() * 0.0025;
            *slot = (env * 0.24 * voiced + tiny_noise).clamp(-0.98, 0.98) as f32;
        }

        if telephony {
            apply_telephony_bandpass(&mut out, sr);
            // Re-apply digital gate after filtering if requested.
            if digital_zero_gate {
                for slot in &mut out[pause_start..pause_end] {
                    *slot = 0.0;
                }
            }
        }
        out
    }

    /// Synthesizes a hyper-realistic modern neural voice clone (ElevenLabs v2/v3/Flash,
    /// OpenAI Realtime/TTS, Cartesia, Fish Audio, Coqui/XTTS):
    /// - Wideband harmonics up to 7.2 kHz (no 5.2 kHz brickwall cutoff)
    /// - Injected synthetic breathiness/aspiration & continuous room tone (no `-90 dBFS` gate)
    /// - Moderate prosodic pitch variation & subtle micro-jitter
    /// - Fixed neural codec/vocoder hop-grid frame-envelope modulation (50-100 Hz)
    /// - Over-regularized 2.5-4.0 kHz brilliance-band spectral tilt
    #[allow(clippy::too_many_arguments)]
    fn synth_elevenlabs_breathy_clone(
        seed: u64,
        duration_sec: f64,
        base_f0: f64,
        hop_rate_hz: f64,
        mod_depth: f64,
        breath_noise: f64,
        subtle_jitter: f64,
        telephony: bool,
    ) -> Vec<f32> {
        let sr = 16_000.0;
        let n = (duration_sec * sr) as usize;
        let mut rng = Rng64::new(seed);
        let mut out = vec![0.0_f32; n];

        let mut phase = 0.0_f64;
        let mut cycle_f0 = base_f0;
        let pause_start = (n as f64 * 0.44) as usize;
        let pause_end = (n as f64 * 0.52) as usize;

        for (i, slot) in out.iter_mut().enumerate() {
            let t = (i as f64) / sr;
            let in_pause = i >= pause_start && i < pause_end;
            let env = if in_pause {
                0.0
            } else {
                let ramp = if i < 200 {
                    (i as f64) / 200.0
                } else if i + 200 > n {
                    ((n - i) as f64) / 200.0
                } else if i < pause_start && pause_start - i < 160 {
                    ((pause_start - i) as f64) / 160.0
                } else if i >= pause_end && i - pause_end < 160 {
                    ((i - pause_end) as f64) / 160.0
                } else {
                    1.0
                };
                ramp * (0.72 + 0.28 * (2.0 * PI * 3.2 * t).sin())
            };

            // Moderate prosodic intonation + subtle synthetic micro-pitch perturbation.
            let intonation = 1.0 + 0.07 * (2.0 * PI * 1.3 * t + (seed as f64) * 0.3).sin();
            phase += 2.0 * PI * (cycle_f0 * intonation) / sr;
            if phase >= 2.0 * PI {
                phase -= 2.0 * PI;
                let j = (rng.gaussian() * subtle_jitter).clamp(-0.04, 0.04);
                cycle_f0 = (base_f0 * (1.0 + j)).clamp(75.0, 380.0);
            }

            // Fixed neural codec/vocoder hop-grid frame-envelope ripple (e.g., 50/62.5/75/80/100 Hz).
            let codec_ripple = 1.0 + mod_depth * (2.0 * PI * hop_rate_hz * t).sin();

            // Gentle low-band F1 movement, but over-regularized 2.5-4.0 kHz brilliance spectral tilt.
            let f1_shift = 1.0 + 0.18 * (2.0 * PI * 2.1 * t).sin();
            let mut voiced = 0.0;
            for h in 1..=18 {
                let hf = (h as f64) * cycle_f0 * intonation;
                if hf > 7200.0 {
                    break;
                }
                let g1 = (-((hf - 580.0 * f1_shift) / 260.0).powi(2)).exp();
                let g2 = (-((hf - 1650.0) / 480.0).powi(2)).exp();
                // Stable brilliance envelope across 2.5-4.0 kHz characteristic of mel/RVQ vocoders.
                let g_brill = (-((hf - 3250.0) / 950.0).powi(2)).exp() * 0.38;
                let base_decay = 1.0 / (h as f64).powf(0.90);
                let weight = base_decay * (0.22 + 0.85 * g1 + 0.55 * g2 + g_brill);
                voiced += weight * ((h as f64) * phase + 0.1 * (h as f64)).sin();
            }

            // Neural vocoder hop-grid ripple applies across the synthesized frame output
            // (both voiced harmonics and injected synthetic breathiness) + continuous room tone.
            let synth_breath = rng.gaussian() * breath_noise;
            let synth_room = rng.gaussian() * 0.006;
            let sample = env * codec_ripple * (0.21 * voiced + synth_breath) + synth_room;
            *slot = sample.clamp(-0.98, 0.98) as f32;
        }

        if telephony {
            apply_telephony_bandpass(&mut out, sr);
            for s in &mut out {
                *s = (*s + (rng.gaussian() * 0.004) as f32).clamp(-0.98, 0.98);
            }
        }
        out
    }

    // -------------------------------------------------------------------------
    // 1. Pre-Ring Call Shield Unit & Hard-Positive / Hard-Negative Tests
    // -------------------------------------------------------------------------

    #[test]
    fn call_shield_flags_threat_db_ofca_neighbor_and_burst() {
        let mut db = ThreatPhoneDb::baseline();
        assert!(db.hash_count() >= 10);
        assert!(db.prefix_count() >= 5);

        // 1. Baseline threat DB exact hash match
        let v_db = screen_incoming_call("+852 3008 8123", "+852 9123 4567", 0, false, &db);
        assert!(v_db.should_block_or_warn);
        assert_eq!(v_db.risk_level, RiskLevel::HighRiskScam);
        assert_eq!(v_db.action, InterventionAction::NotifyAiDetected);
        assert!(v_db.reasons.iter().any(|r| r == "threat_db_hash_match"));

        // Runtime delta update via signed feed SHA-256 hash
        let custom_hash = sha256_hex(b"+85261112222");
        db.apply_delta(&[custom_hash], &[], &[], &[]);
        let v_delta = screen_incoming_call("+852 6111 2222", "+852 9123 4567", 0, false, &db);
        assert!(v_delta.should_block_or_warn);
        assert_eq!(v_delta.risk_level, RiskLevel::HighRiskScam);

        // 2. OFCA HK international-origin spoofing: 00852 & +852 3xxx & [INTL]+852 & ++852
        let v_00852 = screen_incoming_call("00852 2888 1234", "9123 4567", 0, false, &db);
        assert!(v_00852.should_block_or_warn);
        assert_eq!(v_00852.risk_level, RiskLevel::HighRiskScam);

        let v_plus3 = screen_incoming_call("+852 3456 7890", "9123 4567", 0, false, &db);
        assert!(v_plus3.should_block_or_warn);
        assert_eq!(v_plus3.risk_level, RiskLevel::HighRiskScam);

        let v_intl_tag = screen_incoming_call("[INTL] +852 9876 5432", "9123 4567", 0, false, &db);
        assert!(v_intl_tag.should_block_or_warn);
        assert_eq!(v_intl_tag.risk_level, RiskLevel::HighRiskScam);

        let v_malformed = screen_incoming_call("+00852 9876 5432", "9123 4567", 0, false, &db);
        assert!(v_malformed.should_block_or_warn);
        assert_eq!(v_malformed.risk_level, RiskLevel::HighRiskScam);

        // 3. Neighbor-spoofing (matching first >= 5 digits of user_number, not in contacts)
        let v_neigh_hk = screen_incoming_call("9123 4888", "9123 4567", 0, false, &db);
        assert!(v_neigh_hk.should_block_or_warn);
        assert!(v_neigh_hk
            .reasons
            .iter()
            .any(|r| r.starts_with("neighbor_spoof:")));

        let v_neigh_us = screen_incoming_call("+1 415 555 0199", "+1 415 555 0123", 0, false, &db);
        assert!(v_neigh_us.should_block_or_warn);
        assert_eq!(v_neigh_us.risk_level, RiskLevel::HighRiskScam);

        // 4. Rapid repeat-call burst cadence (>= 4 from unknown caller)
        let v_burst = screen_incoming_call("6543 2109", "9123 4567", 4, false, &db);
        assert!(v_burst.should_block_or_warn);
        assert_eq!(v_burst.risk_level, RiskLevel::HighRiskScam);

        // 3 calls alone without other cues should NOT trip the >= 4 threshold
        let v_burst_3 = screen_incoming_call("6543 2109", "9123 4567", 3, false, &db);
        assert!(!v_burst_3.should_block_or_warn);
    }

    #[test]
    fn call_shield_hard_negatives_legitimate_international_and_local_calls_pass() {
        let db = ThreatPhoneDb::baseline();
        let legit_international = [
            "+44 20 7946 0123", // UK
            "+1 415 890 1234",  // US
            "+61 2 9374 4000",  // Australia
            "+86 138 0013 8000",// Mainland China
            "+81 3 5555 0199",  // Japan
            "+65 6555 0123",    // Singapore
            "+49 30 901820",    // Germany
        ];

        for caller in legit_international {
            // Non-contact normal international family call MUST NOT false-positive.
            let v_non_contact = screen_incoming_call(caller, "+852 9123 4567", 1, false, &db);
            assert!(
                !v_non_contact.should_block_or_warn,
                "False positive on legitimate international call {caller}: {v_non_contact:?}"
            );
            assert_eq!(v_non_contact.risk_level, RiskLevel::Safe);

            // Contact international call MUST NOT false-positive even on burst.
            let v_contact = screen_incoming_call(caller, "+852 9123 4567", 6, true, &db);
            assert!(!v_contact.should_block_or_warn);
            assert_eq!(v_contact.risk_level, RiskLevel::Safe);
        }

        // Normal local HK hospital / clinic / friend call (non-contact, < 5 shared digits)
        let v_local = screen_call("2522 1234", "9123 4567", 0, false);
        assert!(!v_local.should_block_or_warn);
        assert_eq!(v_local.risk_level, RiskLevel::Safe);

        // Saved HK contact with +852 3xxx or neighbor digits MUST NOT false-positive
        let v_saved_3xxx = screen_call("+852 3456 7890", "+852 9123 4567", 5, true);
        assert!(!v_saved_3xxx.should_block_or_warn);
        assert_eq!(v_saved_3xxx.risk_level, RiskLevel::Safe);

        let v_saved_neighbor = screen_call("+852 9123 4888", "+852 9123 4567", 5, true);
        assert!(!v_saved_neighbor.should_block_or_warn);

        // Same area code (+1 415) with only 3 shared digits MUST NOT trigger neighbor spoofing
        let v_same_area = screen_call("+1 415 888 1234", "+1 415 555 0123", 0, false);
        assert!(!v_same_area.should_block_or_warn);
    }

    // -------------------------------------------------------------------------
    // 2. DSP & Voice Classifier Core & Adversarial Corpus Tests (>=99% Gate)
    // -------------------------------------------------------------------------

    #[test]
    fn dsp_resampling_and_fft_primitives_are_accurate() {
        // 48 kHz -> 16 kHz linear resampling preserves 1 s duration exactly.
        let sr_48k: Vec<f32> = (0..48_000)
            .map(|i| (2.0 * PI * 200.0 * (i as f64) / 48_000.0).sin() as f32)
            .collect();
        let resampled = sanitize_and_resample_to_16k(&sr_48k, 48_000);
        assert_eq!(resampled.len(), 16_000);

        // Verify radix-2 FFT roundtrip (FFT -> IFFT == identity).
        let mut re = [0.0_f64; 64];
        let mut im = [0.0_f64; 64];
        for (i, slot) in re.iter_mut().enumerate() {
            *slot = ((i as f64) * 0.37).sin() + 0.5 * ((i as f64) * 1.13).cos();
        }
        let orig = re;
        fft_radix2_in_place(&mut re, &mut im, false);
        fft_radix2_in_place(&mut re, &mut im, true);
        for i in 0..64 {
            assert!((re[i] - orig[i]).abs() < 1e-12);
            assert!(im[i].abs() < 1e-12);
        }
    }

    #[test]
    fn voice_classifier_passes_hard_negatives_elderly_and_narrowband_telephony() {
        // Healthy wideband adult voice
        let adult = synth_human_voice(101, 1.5, 135.0, 0.012, 0.06, 0.045, 0.008, 0.0, false);
        let v_adult = analyze_voice_pcm(&adult, 16_000);
        assert!(
            !v_adult.is_synthetic_or_scam,
            "False positive on adult human voice: {v_adult:?}"
        );
        assert_eq!(v_adult.tier_used, DeviceTier::Standard);

        // Elderly, hoarse, tremulous voice (high jitter, high shimmer, breathiness, 5.5 Hz tremor)
        let elderly = synth_human_voice(202, 1.5, 118.0, 0.032, 0.14, 0.085, 0.010, 5.5, false);
        let v_elderly = analyze_voice_pcm(&elderly, 16_000);
        assert!(
            !v_elderly.is_synthetic_or_scam,
            "False positive on elderly/hoarse/tremulous human voice: {v_elderly:?}"
        );

        // Genuine narrowband cellular telephony speech (300-3,400 Hz)
        let tele_human = synth_human_voice(303, 1.5, 195.0, 0.015, 0.075, 0.050, 0.010, 0.0, true);
        let v_tele = analyze_voice_pcm(&tele_human, 16_000);
        assert!(
            !v_tele.is_synthetic_or_scam,
            "False positive on narrowband telephony human voice: {v_tele:?}"
        );
    }

    #[test]
    fn voice_classifier_catches_wideband_telephony_spliced_and_gated_clones() {
        // 1. Wideband neural TTS clone
        let clone_wb = synth_cloned_voice(401, 1.5, 165.0, false, false, 0.0);
        let v_wb = analyze_voice_pcm(&clone_wb, 16_000);
        assert!(
            v_wb.is_synthetic_or_scam,
            "Missed wideband neural clone: {v_wb:?}"
        );
        assert_eq!(v_wb.action, InterventionAction::NotifyAiDetected);

        // 2. Telephony-bandlimited synthetic vocoder (300-3,400 Hz clone)
        let clone_tele = synth_cloned_voice(402, 1.5, 145.0, true, false, 0.0);
        let v_tele_clone = analyze_voice_pcm(&clone_tele, 16_000);
        assert!(
            v_tele_clone.is_synthetic_or_scam,
            "Missed telephony-bandlimited synthetic clone: {v_tele_clone:?}"
        );

        // 3. Synthetic -90 dBFS digital-zero silence-gated clone
        let clone_gated = synth_cloned_voice(403, 1.5, 185.0, false, true, 0.002);
        let v_gated = analyze_voice_pcm(&clone_gated, 16_000);
        assert!(
            v_gated.is_synthetic_or_scam,
            "Missed -90 dBFS digital-zero gated clone: {v_gated:?}"
        );
        assert!(
            v_gated
                .signals
                .iter()
                .any(|s| s.name == "digital_silence_gate" && s.score >= 0.7),
            "Expected digital_silence_gate signal >= 0.7: {:?}",
            v_gated.signals
        );

        // 4. Half-authentic human / half-cloned spliced speech
        let real_half = synth_human_voice(501, 1.0, 150.0, 0.016, 0.08, 0.06, 0.015, 0.0, false);
        let fake_half = synth_cloned_voice(502, 1.0, 152.0, false, false, 0.0);
        let mut spliced = Vec::with_capacity(real_half.len() + fake_half.len());
        spliced.extend_from_slice(&real_half);
        spliced.extend_from_slice(&fake_half);
        let v_spliced = analyze_voice_pcm(&spliced, 16_000);
        assert!(
            v_spliced.is_synthetic_or_scam,
            "Missed half-authentic/half-cloned spliced speech: {v_spliced:?}"
        );
    }

    #[test]
    fn voice_adversarial_corpus_exceeds_99_percent_accuracy_precision_recall_and_15ms_latency() {
        let mut tp = 0usize;
        let mut tn = 0usize;
        let mut fp = 0usize;
        let mut fn_count = 0usize;
        let mut max_1s_ms = 0.0_f64;
        let mut total_1s_ms = 0.0_f64;
        let mut count_1s = 0usize;

        // 160 Hard Negatives: healthy adult (male/female), elderly/hoarse/tremulous,
        // narrowband telephony, noisy real-world room tone.
        for i in 0..160u64 {
            let seed = 10_000 + i;
            let f0 = 95.0 + ((i * 19) % 165) as f64;
            let clip = match i % 4 {
                // Healthy wideband adult
                0 => synth_human_voice(seed, 1.0, f0, 0.012 + (i % 5) as f64 * 0.002, 0.06 + (i % 4) as f64 * 0.01, 0.045, 0.008, 0.0, false),
                // Elderly / hoarse / tremulous human
                1 => synth_human_voice(seed, 1.0, f0.min(185.0), 0.024 + (i % 5) as f64 * 0.004, 0.11 + (i % 4) as f64 * 0.015, 0.075, 0.010, 4.5 + (i % 3) as f64, false),
                // Narrowband 300-3,400 Hz cellular telephony human
                2 => synth_human_voice(seed, 1.0, f0, 0.014 + (i % 4) as f64 * 0.002, 0.07 + (i % 4) as f64 * 0.01, 0.050, 0.010, 0.0, true),
                // Noisy cafe/street human speech
                _ => synth_human_voice(seed, 1.0, f0, 0.015, 0.08, 0.065, 0.022, 0.0, false),
            };
            let t0 = Instant::now();
            let v = analyze_voice_pcm(&clip, 16_000);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            max_1s_ms = max_1s_ms.max(ms);
            total_1s_ms += ms;
            count_1s += 1;
            if v.is_synthetic_or_scam {
                fp += 1;
            } else {
                tn += 1;
            }
        }

        // 160 Hard Positives: wideband neural TTS, telephony-bandlimited vocoders,
        // -90 dBFS digital-zero gated clones, half-authentic/half-cloned splices.
        for i in 0..160u64 {
            let seed = 20_000 + i;
            let f0 = 100.0 + ((i * 23) % 160) as f64;
            let clip = match i % 4 {
                // Wideband neural TTS
                0 => synth_cloned_voice(seed, 1.0, f0, false, false, 0.0),
                // Telephony-bandlimited synthetic vocoder
                1 => synth_cloned_voice(seed, 1.0, f0, true, false, 0.0),
                // Digital-zero -90 dBFS gated clone
                2 => synth_cloned_voice(seed, 1.0, f0, (i % 8) == 2, true, 0.0015),
                // Half-authentic / half-cloned spliced speech
                _ => {
                    let h1 = synth_human_voice(seed, 0.6, f0, 0.016, 0.08, 0.06, 0.014, 0.0, false);
                    let h2 = synth_cloned_voice(seed + 999, 0.6, f0 + 2.0, false, false, 0.0);
                    let mut c = Vec::with_capacity(h1.len() + h2.len());
                    c.extend_from_slice(&h1);
                    c.extend_from_slice(&h2);
                    c
                }
            };
            let v = analyze_voice_pcm(&clip, 16_000);
            if v.is_synthetic_or_scam {
                tp += 1;
            } else {
                eprintln!(
                    "VOICE FN i={i} kind={} f0={f0:.1} conf={:.4} signals={:?}",
                    i % 4,
                    v.confidence,
                    v.signals
                        .iter()
                        .map(|s| format!("{}={:.3}({})", s.name, s.score, s.detail))
                        .collect::<Vec<_>>()
                );
                fn_count += 1;
            }
        }

        let total = (tp + tn + fp + fn_count) as f64;
        let accuracy = ((tp + tn) as f64) / total;
        let precision = (tp as f64) / ((tp + fp) as f64);
        let recall = (tp as f64) / ((tp + fn_count) as f64);
        let mean_1s_ms = total_1s_ms / (count_1s as f64);

        assert!(
            accuracy >= 0.99,
            "Voice accuracy {accuracy:.4} < 0.99 (tp={tp}, tn={tn}, fp={fp}, fn={fn_count})"
        );
        assert!(
            precision >= 0.99,
            "Voice precision {precision:.4} < 0.99 (tp={tp}, fp={fp})"
        );
        assert!(
            recall >= 0.99,
            "Voice recall {recall:.4} < 0.99 (tp={tp}, fn={fn_count})"
        );
        // Debug builds can be slower than release, so enforce < 15 ms in release and < 120 ms in debug.
        let latency_cap = if cfg!(debug_assertions) { 120.0 } else { 15.0 };
        assert!(
            mean_1s_ms < latency_cap,
            "Mean 1s voice latency {mean_1s_ms:.2}ms exceeded {latency_cap}ms (max={max_1s_ms:.2}ms)"
        );
    }

    #[test]
    fn telephony_low_f0_male_and_quiet_cellular_voices_detected_as_narrowband_without_fp() {
        // Low-pitched male telephony voices (85-120 Hz) with ~21 dB SNR cellular noise
        // MUST be recognized as narrowband telephony (telephony_band_ratio includes 100..=3400 Hz)
        // and MUST NOT false-positive.
        for (idx, f0) in [88.0, 96.0, 105.0, 115.0].iter().enumerate() {
            let mut clip = synth_human_voice(
                31_000 + idx as u64,
                1.2,
                *f0,
                0.014,
                0.075,
                0.045,
                0.008,
                0.0,
                true,
            );
            // Add realistic ~21 dB SNR bandlimited cellular line noise.
            let mut rng = Rng64::new(32_000 + idx as u64);
            let rms = (clip.iter().map(|&s| f64::from(s) * f64::from(s)).sum::<f64>()
                / (clip.len() as f64))
                .sqrt();
            let noise_std = rms / 11.2; // ~21 dB SNR
            let mut noise_buf: Vec<f32> = (0..clip.len())
                .map(|_| (rng.gaussian() * noise_std) as f32)
                .collect();
            apply_telephony_bandpass(&mut noise_buf, 16_000.0);
            for (s, n) in clip.iter_mut().zip(noise_buf.iter()) {
                *s = (*s + *n).clamp(-0.98, 0.98);
            }

            let feats = extract_voice_features(&clip, 16_000);
            assert!(
                feats.is_narrowband_telephony,
                "Low-F0 ({f0} Hz) male telephony voice not recognized as narrowband: tele_ratio={:.4}, high_ratio={:.4}",
                feats.telephony_band_ratio,
                feats.high_band_ratio
            );
            let verdict = classify_voice_features(&feats);
            assert!(
                !verdict.is_synthetic_or_scam,
                "False positive on low-F0 ({f0} Hz) male narrowband telephony voice: conf={:.4}, signals={:?}",
                verdict.confidence,
                verdict.signals
            );
        }

        // Quiet narrowband cellular human speech (attenuated 0.25x) must also stay 0% FP.
        for idx in 0..10u64 {
            let f0 = 95.0 + (idx as f64) * 16.0;
            let mut clip = synth_human_voice(
                33_000 + idx,
                1.0,
                f0,
                0.015,
                0.08,
                0.05,
                0.009,
                0.0,
                true,
            );
            for s in &mut clip {
                *s *= 0.25;
            }
            let verdict = analyze_voice_pcm(&clip, 16_000);
            assert!(
                !verdict.is_synthetic_or_scam,
                "False positive on quiet narrowband human cellular speech idx={idx}: conf={:.4}, signals={:?}",
                verdict.confidence,
                verdict.signals
            );
        }
    }

    #[test]
    fn elevenlabs_breathy_clones_vs_elderly_narrowband_humans_100pct_precision_and_99pct_recall() {
        let mut tp = 0usize;
        let mut tn = 0usize;
        let mut fp = 0usize;
        let mut fn_count = 0usize;
        let mut total_1s_ms = 0.0_f64;
        let mut count_1s = 0usize;

        // 120 Hard Negatives:
        // - 80 elderly hoarse/tremulous narrowband human voices (4-7 Hz organic tremor,
        //   irregular high jitter/shimmer, breathiness, 3.4 kHz telephony)
        // - 40 quiet narrowband human cellular voices (wide F0 range 88-255 Hz)
        for i in 0..120u64 {
            let seed = 40_000 + i;
            let f0 = 88.0 + ((i * 17) % 168) as f64;
            let mut clip = if i < 80 {
                let tremor_hz = 4.2 + (i % 7) as f64 * 0.45; // 4.2..6.9 Hz elderly vocal tremor
                synth_human_voice(
                    seed,
                    1.0,
                    f0.min(200.0),
                    0.024 + (i % 5) as f64 * 0.005,
                    0.11 + (i % 5) as f64 * 0.015,
                    0.070 + (i % 4) as f64 * 0.008,
                    0.010,
                    tremor_hz,
                    true,
                )
            } else {
                let mut c = synth_human_voice(
                    seed,
                    1.0,
                    f0,
                    0.014 + (i % 4) as f64 * 0.003,
                    0.075 + (i % 4) as f64 * 0.012,
                    0.050,
                    0.010,
                    0.0,
                    true,
                );
                for s in &mut c {
                    *s *= 0.30;
                }
                c
            };
            let _ = &mut clip;
            let t0 = Instant::now();
            let v = analyze_voice_pcm(&clip, 16_000);
            total_1s_ms += t0.elapsed().as_secs_f64() * 1000.0;
            count_1s += 1;

            if v.is_synthetic_or_scam {
                eprintln!(
                    "ELDERLY/NARROWBAND FP i={i} f0={f0:.1} conf={:.4} signals={:?}",
                    v.confidence,
                    v.signals
                        .iter()
                        .map(|s| format!("{}={:.3}({})", s.name, s.score, s.detail))
                        .collect::<Vec<_>>()
                );
                fp += 1;
            } else {
                tn += 1;
            }
        }

        // 120 Hard Positives: ElevenLabs / OpenAI Realtime / Cartesia / Fish Audio / XTTS
        // realistic breathy neural clones (60 wideband + 60 3.4 kHz telephony-bandlimited),
        // with injected synthetic breathiness, moderate pitch variation, wideband up to 7.2 kHz,
        // and fixed neural vocoder hop grids (50, 62.5, 75, 80, 100 Hz).
        const HOP_RATES: [f64; 5] = [50.0, 62.5, 75.0, 80.0, 100.0];
        for i in 0..120u64 {
            let seed = 50_000 + i;
            let f0 = 96.0 + ((i * 21) % 155) as f64;
            let hop_rate = HOP_RATES[(i as usize) % HOP_RATES.len()];
            let mod_depth = 0.075 + ((i % 4) as f64) * 0.012;
            let breath_noise = 0.012 + ((i % 4) as f64) * 0.003;
            let subtle_jitter = 0.004 + ((i % 3) as f64) * 0.0015;
            let telephony = i >= 60;

            let clip = synth_elevenlabs_breathy_clone(
                seed,
                1.0,
                f0,
                hop_rate,
                mod_depth,
                breath_noise,
                subtle_jitter,
                telephony,
            );
            let t0 = Instant::now();
            let v = analyze_voice_pcm(&clip, 16_000);
            total_1s_ms += t0.elapsed().as_secs_f64() * 1000.0;
            count_1s += 1;

            if v.is_synthetic_or_scam {
                tp += 1;
            } else {
                eprintln!(
                    "ELEVENLABS FN i={i} tele={telephony} f0={f0:.1} hop={hop_rate} conf={:.4} signals={:?}",
                    v.confidence,
                    v.signals
                        .iter()
                        .map(|s| format!("{}={:.3}({})", s.name, s.score, s.detail))
                        .collect::<Vec<_>>()
                );
                fn_count += 1;
            }
        }

        let precision = (tp as f64) / ((tp + fp) as f64);
        let recall = (tp as f64) / ((tp + fn_count) as f64);
        let mean_1s_ms = total_1s_ms / (count_1s as f64);

        assert_eq!(
            fp, 0,
            "Expected 0 false positives (100% precision) on elderly/narrowband humans; got fp={fp} (tn={tn})"
        );
        assert!(
            precision >= 1.0 - 1e-12,
            "Expected 100% precision; got {precision:.4} (tp={tp}, fp={fp})"
        );
        assert!(
            recall >= 0.99,
            "Expected >=99% recall on ElevenLabs breathy clones; got {recall:.4} (tp={tp}, fn={fn_count})"
        );
        let latency_cap = if cfg!(debug_assertions) { 120.0 } else { 15.0 };
        assert!(
            mean_1s_ms < latency_cap,
            "Mean 1s ElevenLabs/elderly latency {mean_1s_ms:.2}ms exceeded {latency_cap}ms"
        );
    }

    // -------------------------------------------------------------------------
    // 3. Fuzz Crash-Safety Tests
    // -------------------------------------------------------------------------

    #[test]
    fn voice_and_call_shield_fuzz_crash_safety() {
        // Empty / zero sample rate / tiny slices
        assert!(!analyze_voice_pcm(&[], 16_000).is_synthetic_or_scam);
        assert!(!analyze_voice_pcm(&[0.5; 1000], 0).is_synthetic_or_scam);
        assert!(!analyze_voice_pcm(&[0.5], 16_000).is_synthetic_or_scam);
        assert!(!analyze_voice_pcm(&[0.1; 100], 16_000).is_synthetic_or_scam);

        // NaN, Inf, -Inf, extreme f32 values
        let nan_inf = [
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::MAX,
            f32::MIN,
            -0.0,
        ]
        .repeat(3000);
        let v_nan = analyze_voice_pcm(&nan_inf, 16_000);
        assert!(v_nan.confidence.is_finite());
        assert!((0.0..=1.0).contains(&v_nan.confidence));
        assert!(verishield_core::json::parse_json(&v_nan.to_json()).is_ok());

        // Pure silence & pure ambient noise must NOT false-positive
        let silence = vec![0.0_f32; 16_000];
        assert!(!analyze_voice_pcm(&silence, 16_000).is_synthetic_or_scam);

        let mut rng = Rng64::new(777);
        let static_noise: Vec<f32> = (0..16_000).map(|_| (rng.gaussian() * 0.05) as f32).collect();
        assert!(!analyze_voice_pcm(&static_noise, 16_000).is_synthetic_or_scam);

        // Extreme sample rates (8 kHz, 44.1 kHz, 96 kHz, 1 Hz)
        let short_tone = synth_human_voice(99, 0.5, 140.0, 0.015, 0.07, 0.05, 0.01, 0.0, false);
        let v_8k = analyze_voice_pcm(&short_tone, 8_000);
        let v_44k = analyze_voice_pcm(&short_tone, 44_100);
        let v_96k = analyze_voice_pcm(&short_tone, 96_000);
        let v_1hz = analyze_voice_pcm(&short_tone, 1);
        for v in [&v_8k, &v_44k, &v_96k, &v_1hz] {
            assert!(v.confidence.is_finite());
            assert!(verishield_core::json::parse_json(&v.to_json()).is_ok());
        }

        // Huge buffer capped safely without OOM or hang
        let huge = vec![0.01_f32; 400_000];
        let v_huge = analyze_voice_pcm(&huge, 16_000);
        assert!(v_huge.confidence.is_finite());

        // Fuzz call screening inputs
        let long_garbage = "+852".repeat(50_000);
        for bad in [
            "",
            "   ",
            "unknown",
            "Private",
            "+++---()()",
            "🛡️香港📞+852",
            long_garbage.as_str(),
        ] {
            let v = screen_call(bad, "+852 9123 4567", 0, false);
            assert!(v.confidence.is_finite());
            let _ = v.to_json();
        }
    }

    // -------------------------------------------------------------------------
    // 4. Zero External Dependencies, Zero Network Sockets, Zero TTS Invariants
    // -------------------------------------------------------------------------

    #[test]
    fn offline_zero_dep_zero_network_zero_tts_invariants() {
        const MANIFEST: &str = include_str!("../Cargo.toml");
        let mut in_dep = false;
        for raw in MANIFEST.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = &line[1..line.len() - 1].trim();
                in_dep = *sec == "dependencies" || *sec == "dev-dependencies" || *sec == "build-dependencies";
                continue;
            }
            if in_dep {
                assert!(
                    line.starts_with("verishield-core") && line.contains("path ="),
                    "verishield-voice must depend ONLY on verishield-core; found: {line}"
                );
            }
        }

        const SOURCES: &[(&str, &str)] = &[
            ("pre_ring.rs", include_str!("pre_ring.rs")),
            ("dsp.rs", include_str!("dsp.rs")),
            ("classifier.rs", include_str!("classifier.rs")),
        ];
        for (name, src) in SOURCES {
            assert!(
                !src.contains("std::net") && !src.contains("TcpStream") && !src.contains("UdpSocket"),
                "verishield-voice/{name} must contain zero network sockets"
            );
            assert!(
                !src.contains("TextToSpeech") && !src.contains("AVSpeechSynthesizer"),
                "verishield-voice/{name} must contain zero TTS"
            );
        }
    }
}
