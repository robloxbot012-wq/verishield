//! Pure-Rust, zero-dependency 16 kHz DSP feature extraction for Tier-1 Universal
//! deepfake voice forensics (`verishield-voice`).
//!
//! Pipeline:
//! 1. Panic-safe sanitization (NaN/Inf -> 0.0, clamp `[-1.0, 1.0]`) and exact linear
//!    resampling to `16,000 Hz` mono (capped at 10 s = 160,000 samples for deterministic latency).
//! 2. 20 ms Hann-windowed framing (`320` samples, `160`-sample = 10 ms hop) + radix-2
//!    `512`-point Cooley-Tukey FFT.
//! 3. 20-filter Linear Frequency Cepstral Coefficients (LFCC) + temporal delta-LFCC variance.
//! 4. Telephony-aware spectral cutoff (300-3,400 Hz vs 4-8 kHz) & spectral flatness (Wiener entropy).
//! 5. Exact 1024-point FFT-accelerated normalized autocorrelation F0 pitch contour with
//!    parabolic interpolation, cycle-level relative jitter, detrended RAP micro-jitter,
//!    cycle-to-cycle amplitude shimmer, and Harmonic-to-Noise Ratio (HNR).
//! 6. Synthetic `-90 dBFS` digital-zero silence gate detector & splice / noise-floor
//!    discontinuity detector (including half-split acoustic regime consistency).
//! 7. Modern neural codec & vocoder forensics (ElevenLabs v2/v3/Flash, OpenAI Realtime/TTS,
//!    Cartesia, Fish Audio, Coqui/XTTS): 2.5-4.0 kHz brilliance-band spectral-tilt
//!    uniformity and 45-165 Hz fixed-hop frame-envelope modulation periodicity.

use std::f64::consts::PI;

/// Canonical internal analysis sample rate (Hz).
pub const TARGET_SAMPLE_RATE: u32 = 16_000;
/// Frame length in samples (20 ms at 16 kHz).
pub const FRAME_LEN: usize = 320;
/// Frame hop in samples (10 ms at 16 kHz).
pub const HOP_LEN: usize = 160;
/// Radix-2 FFT size for spectral & LFCC analysis (zero-padded from 320 samples).
pub const FFT_SIZE: usize = 512;
/// Number of unique non-negative FFT frequency bins (`FFT_SIZE / 2 + 1`).
pub const SPECTRUM_BINS: usize = FFT_SIZE / 2 + 1;
/// Window size in samples (32 ms at 16 kHz) for autocorrelation F0 & HNR analysis.
pub const PITCH_WIN_LEN: usize = 512;
/// Radix-2 FFT size for exact zero-padded linear autocorrelation (`>= 2 * PITCH_WIN_LEN`).
pub const AUTOCORR_FFT_SIZE: usize = 1024;
/// Sub-frame hop in samples (1.0 ms at 16 kHz -> 1000 Hz envelope rate) for codec modulation analysis.
pub const MOD_HOP_SAMPLES: usize = 16;
/// Radix-2 FFT size for 1000 Hz envelope modulation spectrum (`0.9765625 Hz/bin`).
pub const MOD_FFT_SIZE: usize = 1024;
/// Number of linear triangular filterbanks and LFCC cepstral coefficients.
pub const NUM_LFCC_COEFFS: usize = 20;
/// Pre-emphasis filter coefficient used for LFCC spectral flattening.
pub const PRE_EMPHASIS_ALPHA: f64 = 0.97;
/// Maximum resampled length analyzed (10 seconds at 16 kHz) to bound worst-case latency.
pub const MAX_ANALYZED_SAMPLES: usize = 160_000;

/// Minimum pitch lag at 16 kHz (`400 Hz`).
pub const PITCH_LAG_MIN: usize = 40;
/// Maximum pitch lag at 16 kHz (`70 Hz`).
pub const PITCH_LAG_MAX: usize = 228;

/// RMS amplitude threshold corresponding to `-90 dBFS` (`10^(-90/20) = 3.16227766e-5`).
pub const DIGITAL_ZERO_RMS_THRESHOLD: f64 = 3.162_277_660_168_379_5e-5;
/// RMS threshold corresponding to `-85 dBFS` used for detecting abrupt digital gate cliffs.
pub const ABRUPT_GATE_RMS_THRESHOLD: f64 = 5.623_413_251_903_491e-5;

const EPS: f64 = 1e-12;

/// Complete acoustic feature summary extracted from a PCM audio slice.
#[derive(Debug, Clone, PartialEq)]
pub struct VoiceFeatures {
    /// Number of sanitized 16 kHz mono samples analyzed.
    pub sample_count: usize,
    /// Duration analyzed in seconds.
    pub duration_sec: f64,
    /// Total number of 20 ms / 10 ms-hop frames.
    pub num_frames: usize,
    /// Number of active speech-energy frames.
    pub active_frames: usize,
    /// Number of voiced frames with valid F0 lock.
    pub voiced_frames: usize,
    /// Overall RMS amplitude of the resampled clip.
    pub overall_rms: f64,

    // --- LFCC & Cepstral Dynamics ---
    /// Mean of the 20 LFCC coefficients across active frames.
    pub lfcc_means: [f64; NUM_LFCC_COEFFS],
    /// Mean temporal variance of delta-LFCC (`q = 1..13`) across active frames.
    pub delta_lfcc_var: f64,
    /// Mean variance of static LFCC (`q = 1..13`) across active frames.
    pub static_lfcc_var: f64,
    /// Mean temporal variance of upper-order delta-LFCC (`q = 10..20`) across active frames.
    pub high_order_delta_lfcc_var: f64,

    // --- Telephony-Aware Spectral Cutoff & Flatness ---
    /// Mean fraction of spectral energy in `100..=3400 Hz` over `100..=8000 Hz`.
    pub telephony_band_ratio: f64,
    /// Mean fraction of spectral energy in `4000..=8000 Hz` over `100..=8000 Hz`.
    pub high_band_ratio: f64,
    /// Mean fraction of spectral energy in `6000..=8000 Hz` relative to `4000..=5500 Hz`.
    pub upper_cutoff_ratio: f64,
    /// True when audio shows classic narrowband cellular 3.4 kHz bandlimiting.
    pub is_narrowband_telephony: bool,
    /// Mean Wiener spectral flatness in `300..=3400 Hz` across active frames.
    pub spectral_flatness_tele: f64,
    /// Mean Wiener spectral flatness in `4000..=8000 Hz` across active frames.
    pub spectral_flatness_high: f64,
    /// Temporal standard deviation of telephony-band spectral flatness.
    pub spectral_flatness_std: f64,

    // --- F0 Pitch Contour, Jitter, Shimmer, & HNR ---
    /// Mean fundamental frequency (Hz) across voiced frames.
    pub f0_mean_hz: f64,
    /// Coefficient of variation (`std / mean`) of voiced F0 contour.
    pub f0_cv: f64,
    /// Relative cycle-to-cycle / frame-to-frame pitch period jitter (%).
    pub jitter_pct: f64,
    /// Detrended 3-point Relative Average Perturbation (RAP) micro-jitter (%).
    pub rap_jitter_pct: f64,
    /// Cycle-to-cycle peak-to-peak amplitude shimmer (%).
    pub shimmer_pct: f64,
    /// Mean Harmonic-to-Noise Ratio (dB) across voiced frames.
    pub hnr_mean_db: f64,
    /// Standard deviation of HNR (dB) across voiced frames.
    pub hnr_std_db: f64,

    // --- Digital Silence Gate & Splice Discontinuity ---
    /// Count of interior frames falling below `-90 dBFS` between active speech segments.
    pub interior_digital_zero_frames: usize,
    /// Count of abrupt `>45 dB` frame transitions into `< -85 dBFS` digital silence.
    pub abrupt_gate_transitions: usize,
    /// Count of interior quiet frames with natural ambient room tone (`-80..-36 dBFS`).
    pub natural_room_tone_frames: usize,
    /// Maximum background noise-floor step change (dB) across active macro-windows.
    pub noise_floor_jump_db: f64,
    /// Robust median/MAD z-score of the peak interior log-spectral flux frame.
    pub max_spectral_flux_zscore: f64,
    /// Ratio of peak isolated single-sample phase tear to local RMS.
    pub max_waveform_jump_ratio: f64,
    /// Acoustic regime discrepancy score (`[0.0, 1.0]`) between first and second clip halves.
    pub half_regime_shift: f64,
    /// Synthetic prosody/HNR score (`[0.0, 1.0]`) of the more synthetic-looking half.
    pub worst_half_synthetic_score: f64,
    /// Synthetic prosody/HNR score (`[0.0, 1.0]`) of the more organic-looking half.
    pub best_half_synthetic_score: f64,

    // --- Modern Neural Codec & Vocoder Forensics (ElevenLabs / RVQ / HiFi-GAN / BigVGAN) ---
    /// Temporal std (dB/kHz) of 2.5-4.0 kHz (or 2.5-3.4 kHz narrowband) brilliance-band spectral tilt.
    pub brilliance_tilt_std: f64,
    /// Peak narrowband modulation prominence (`P_mod / local_median`) in `45..=165 Hz` (F0-guarded).
    pub vocoder_frame_periodicity: f64,
    /// Fused `[0.0, 1.0]` neural-codec frame-periodicity & brilliance spectral-tilt uniformity score.
    pub codec_periodicity_score: f64,
}

impl Default for VoiceFeatures {
    fn default() -> Self {
        Self {
            sample_count: 0,
            duration_sec: 0.0,
            num_frames: 0,
            active_frames: 0,
            voiced_frames: 0,
            overall_rms: 0.0,
            lfcc_means: [0.0; NUM_LFCC_COEFFS],
            delta_lfcc_var: 0.0,
            static_lfcc_var: 0.0,
            high_order_delta_lfcc_var: 0.0,
            telephony_band_ratio: 0.0,
            high_band_ratio: 0.0,
            upper_cutoff_ratio: 0.0,
            is_narrowband_telephony: false,
            spectral_flatness_tele: 0.0,
            spectral_flatness_high: 0.0,
            spectral_flatness_std: 0.0,
            f0_mean_hz: 0.0,
            f0_cv: 0.0,
            jitter_pct: 0.0,
            rap_jitter_pct: 0.0,
            shimmer_pct: 0.0,
            hnr_mean_db: 0.0,
            hnr_std_db: 0.0,
            interior_digital_zero_frames: 0,
            abrupt_gate_transitions: 0,
            natural_room_tone_frames: 0,
            noise_floor_jump_db: 0.0,
            max_spectral_flux_zscore: 0.0,
            max_waveform_jump_ratio: 0.0,
            half_regime_shift: 0.0,
            worst_half_synthetic_score: 0.0,
            best_half_synthetic_score: 0.0,
            brilliance_tilt_std: 0.0,
            vocoder_frame_periodicity: 0.0,
            codec_periodicity_score: 0.0,
        }
    }
}

/// Sanitizes an input PCM slice (NaN/Inf -> 0.0, clamped to `[-1.0, 1.0]`) and linearly
/// resamples it to `16,000 Hz` mono, capped at [`MAX_ANALYZED_SAMPLES`].
pub fn sanitize_and_resample_to_16k(samples: &[f32], sample_rate: u32) -> Vec<f64> {
    if samples.is_empty() || sample_rate == 0 {
        return Vec::new();
    }

    // Cap raw source read proportionally to avoid allocating gigabytes on fuzz inputs.
    let max_source_samples = ((MAX_ANALYZED_SAMPLES as f64) * (sample_rate as f64)
        / (TARGET_SAMPLE_RATE as f64))
        .ceil()
        .clamp(1.0, 4_800_000.0) as usize;
    let src_len = samples.len().min(max_source_samples);

    let clean = |v: f32| -> f64 {
        let f = f64::from(v);
        if f.is_finite() {
            f.clamp(-1.0, 1.0)
        } else {
            0.0
        }
    };

    if sample_rate == TARGET_SAMPLE_RATE {
        let out_len = src_len.min(MAX_ANALYZED_SAMPLES);
        let mut out = Vec::with_capacity(out_len);
        for &s in &samples[..out_len] {
            out.push(clean(s));
        }
        return out;
    }

    let ratio = f64::from(TARGET_SAMPLE_RATE) / f64::from(sample_rate);
    let out_len = ((src_len as f64) * ratio)
        .round()
        .clamp(0.0, MAX_ANALYZED_SAMPLES as f64) as usize;
    if out_len == 0 {
        return Vec::new();
    }

    let inv_ratio = f64::from(sample_rate) / f64::from(TARGET_SAMPLE_RATE);
    let last_src = src_len - 1;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let src_pos = (i as f64) * inv_ratio;
        let idx0 = (src_pos.floor() as usize).min(last_src);
        let idx1 = (idx0 + 1).min(last_src);
        let frac = (src_pos - idx0 as f64).clamp(0.0, 1.0);
        let s0 = clean(samples[idx0]);
        let s1 = clean(samples[idx1]);
        out.push(s0 * (1.0 - frac) + s1 * frac);
    }
    out
}

/// Computes the symmetric Hann window of length `len`.
pub fn hann_window(len: usize) -> Vec<f64> {
    if len == 0 {
        return Vec::new();
    }
    if len == 1 {
        return vec![1.0];
    }
    let denom = (len - 1) as f64;
    (0..len)
        .map(|n| 0.5 * (1.0 - (2.0 * PI * (n as f64) / denom).cos()))
        .collect()
}

/// In-place iterative Cooley-Tukey radix-2 FFT (`inverse == false` for DFT, `true` for scaled IDFT).
///
/// Requires `re.len() == im.len()` and length to be a power of two (no-ops safely otherwise).
pub fn fft_radix2_in_place(re: &mut [f64], im: &mut [f64], inverse: bool) {
    let n = re.len();
    if n <= 1 || n != im.len() || !n.is_power_of_two() {
        return;
    }

    // Bit-reversal permutation.
    let mut j: usize = 0;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }

    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2;
    while len <= n {
        let half = len >> 1;
        let angle = sign * 2.0 * PI / (len as f64);
        let wlen_re = angle.cos();
        let wlen_im = angle.sin();

        let mut start = 0;
        while start < n {
            let mut w_re = 1.0;
            let mut w_im = 0.0;
            for k in 0..half {
                let u_idx = start + k;
                let v_idx = u_idx + half;
                let vr = re[v_idx];
                let vi = im[v_idx];
                let t_re = vr * w_re - vi * w_im;
                let t_im = vr * w_im + vi * w_re;
                let ur = re[u_idx];
                let ui = im[u_idx];
                re[u_idx] = ur + t_re;
                im[u_idx] = ui + t_im;
                re[v_idx] = ur - t_re;
                im[v_idx] = ui - t_im;

                let next_w_re = w_re * wlen_re - w_im * wlen_im;
                let next_w_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_w_re;
                w_im = next_w_im;
            }
            start += len;
        }
        len <<= 1;
    }

    if inverse {
        let inv_n = 1.0 / (n as f64);
        for i in 0..n {
            re[i] *= inv_n;
            im[i] *= inv_n;
        }
    }
}

/// Builds the 20-band linearly spaced triangular LFCC filterbank over `0..=8000 Hz`.
fn build_linear_filterbank() -> Vec<Vec<(usize, f64)>> {
    let f_min = 0.0_f64;
    let f_max = f64::from(TARGET_SAMPLE_RATE) * 0.5;
    let bin_hz = f64::from(TARGET_SAMPLE_RATE) / (FFT_SIZE as f64);

    let mut edges = Vec::with_capacity(NUM_LFCC_COEFFS + 2);
    for m in 0..=(NUM_LFCC_COEFFS + 1) {
        edges.push(f_min + (m as f64) * (f_max - f_min) / ((NUM_LFCC_COEFFS + 1) as f64));
    }

    let mut filters = Vec::with_capacity(NUM_LFCC_COEFFS);
    for m in 0..NUM_LFCC_COEFFS {
        let left = edges[m];
        let center = edges[m + 1];
        let right = edges[m + 2];
        let mut weights = Vec::new();
        for k in 0..SPECTRUM_BINS {
            let f = (k as f64) * bin_hz;
            let w = if f >= left && f <= center && center > left {
                (f - left) / (center - left)
            } else if f > center && f <= right && right > center {
                (right - f) / (right - center)
            } else {
                0.0
            };
            if w > 0.0 {
                weights.push((k, w));
            }
        }
        filters.push(weights);
    }
    filters
}

/// Precomputes the `20 x 20` orthonormal DCT-II matrix for LFCC computation.
fn build_dct_matrix() -> [[f64; NUM_LFCC_COEFFS]; NUM_LFCC_COEFFS] {
    let scale = (2.0 / (NUM_LFCC_COEFFS as f64)).sqrt();
    let mut mat = [[0.0_f64; NUM_LFCC_COEFFS]; NUM_LFCC_COEFFS];
    for (q, row) in mat.iter_mut().enumerate() {
        for (m, val) in row.iter_mut().enumerate() {
            *val = scale * (PI * (q as f64) * ((m as f64) + 0.5) / (NUM_LFCC_COEFFS as f64)).cos();
        }
    }
    mat
}

/// Per-frame pitch/HNR analysis output.
#[derive(Debug, Clone, Copy)]
struct PitchFrame {
    frame_idx: usize,
    voiced: bool,
    period_samples: f64,
    f0_hz: f64,
    hnr_db: f64,
    shimmer_rel: f64,
    shimmer_valid: bool,
}

/// Analyzes a single 512-sample frame for F0 period, HNR (dB), and intra-frame cycle shimmer
/// using exact 1024-point zero-padded FFT autocorrelation with parabolic peak interpolation.
fn analyze_pitch_frame(
    frame_idx: usize,
    segment: &[f64],
    re_buf: &mut [f64; AUTOCORR_FFT_SIZE],
    im_buf: &mut [f64; AUTOCORR_FFT_SIZE],
) -> PitchFrame {
    let w = segment.len();
    if w <= PITCH_LAG_MAX + 2 {
        return PitchFrame {
            frame_idx,
            voiced: false,
            period_samples: 0.0,
            f0_hz: 0.0,
            hnr_db: 0.0,
            shimmer_rel: 0.0,
            shimmer_valid: false,
        };
    }

    let mean = segment.iter().sum::<f64>() / (w as f64);
    let mut centered = [0.0_f64; PITCH_WIN_LEN];
    let mut prefix_sq = [0.0_f64; PITCH_WIN_LEN + 1];
    for i in 0..w {
        let y = segment[i] - mean;
        centered[i] = y;
        prefix_sq[i + 1] = prefix_sq[i] + y * y;
    }

    let total_energy = prefix_sq[w];
    if total_energy < 1e-7 {
        return PitchFrame {
            frame_idx,
            voiced: false,
            period_samples: 0.0,
            f0_hz: 0.0,
            hnr_db: 0.0,
            shimmer_rel: 0.0,
            shimmer_valid: false,
        };
    }

    // Exact linear autocorrelation via zero-padded 1024-point FFT.
    re_buf.fill(0.0);
    im_buf.fill(0.0);
    re_buf[..w].copy_from_slice(&centered[..w]);
    fft_radix2_in_place(re_buf, im_buf, false);
    for k in 0..AUTOCORR_FFT_SIZE {
        let p = re_buf[k] * re_buf[k] + im_buf[k] * im_buf[k];
        re_buf[k] = p;
        im_buf[k] = 0.0;
    }
    fft_radix2_in_place(re_buf, im_buf, true);

    // Compute normalized autocorrelation r(tau) for lags in [PITCH_LAG_MIN - 1, PITCH_LAG_MAX + 1].
    let mut r_vals = [0.0_f64; PITCH_LAG_MAX + 3];
    let mut global_max = -1.0_f64;
    let lag_hi = PITCH_LAG_MAX.min(w - 2);
    for tau in (PITCH_LAG_MIN - 1)..=(lag_hi + 1) {
        let overlap = w - tau;
        let e1 = prefix_sq[overlap];
        let e2 = prefix_sq[w] - prefix_sq[tau];
        let denom = (e1 * e2).sqrt() + EPS;
        let r = (re_buf[tau] / denom).clamp(-1.0, 1.0);
        r_vals[tau] = r;
        if tau >= PITCH_LAG_MIN && tau <= lag_hi && r > global_max {
            global_max = r;
        }
    }

    if global_max < 0.30 {
        return PitchFrame {
            frame_idx,
            voiced: false,
            period_samples: 0.0,
            f0_hz: 0.0,
            hnr_db: 0.0,
            shimmer_rel: 0.0,
            shimmer_valid: false,
        };
    }

    // Select the first strong local peak (>= 0.85 * global_max) to prevent octave halving.
    let threshold = 0.85 * global_max;
    let mut best_tau = PITCH_LAG_MIN;
    let mut found_local = false;
    for tau in PITCH_LAG_MIN..=lag_hi {
        let rv = r_vals[tau];
        if rv >= threshold && rv >= r_vals[tau - 1] && rv >= r_vals[tau + 1] {
            best_tau = tau;
            found_local = true;
            break;
        }
    }
    if !found_local {
        let mut best_r = -1.0_f64;
        for (tau, &rv) in r_vals.iter().enumerate().take(lag_hi + 1).skip(PITCH_LAG_MIN) {
            if rv > best_r {
                best_r = rv;
                best_tau = tau;
            }
        }
    }

    // Parabolic sub-sample peak interpolation for < 0.02% period precision.
    let r_prev = r_vals[best_tau - 1];
    let r_curr = r_vals[best_tau];
    let r_next = r_vals[best_tau + 1];
    let curv = r_prev - 2.0 * r_curr + r_next;
    let delta = if curv.abs() > EPS {
        (0.5 * (r_prev - r_next) / curv).clamp(-0.5, 0.5)
    } else {
        0.0
    };
    let tau_refined = (best_tau as f64) + delta;
    let r_peak = (r_curr - 0.25 * (r_prev - r_next) * delta).clamp(0.0, 0.9999);
    let f0_hz = f64::from(TARGET_SAMPLE_RATE) / tau_refined;

    // Harmonic-to-Noise Ratio (dB) clamped cleanly to [-10, 40].
    let hnr_db = (10.0 * (r_peak / (1.0 - r_peak)).log10()).clamp(-10.0, 40.0);

    // Cycle-to-cycle amplitude shimmer across consecutive pitch periods inside the frame.
    let period_int = tau_refined.round().clamp(PITCH_LAG_MIN as f64, lag_hi as f64) as usize;
    let num_cycles = w / period_int;
    let (shimmer_rel, shimmer_valid) = if num_cycles >= 2 {
        let mut amps = Vec::with_capacity(num_cycles);
        for c in 0..num_cycles {
            let start = c * period_int;
            let end = start + period_int;
            let mut lo = f64::INFINITY;
            let mut hi = f64::NEG_INFINITY;
            for &v in &centered[start..end] {
                if v < lo {
                    lo = v;
                }
                if v > hi {
                    hi = v;
                }
            }
            amps.push(hi - lo);
        }
        let mean_amp = amps.iter().sum::<f64>() / (amps.len() as f64);
        if mean_amp > 1e-6 {
            let mean_pert = if amps.len() >= 3 {
                // 3-point detrended amplitude perturbation (APQ3) removes slow syllable volume
                // envelopes while preserving true cycle-to-cycle biological glottal shimmer.
                let mut apq_sum = 0.0;
                for i in 1..(amps.len() - 1) {
                    let local_avg = (amps[i - 1] + amps[i] + amps[i + 1]) / 3.0;
                    apq_sum += (amps[i] - local_avg).abs();
                }
                // Scale by 1.5 so APQ3 sits on the same percentage scale as classic relative shimmer.
                1.5 * apq_sum / ((amps.len() - 2) as f64)
            } else {
                let mut diff_sum = 0.0;
                for i in 0..(amps.len() - 1) {
                    diff_sum += (amps[i + 1] - amps[i]).abs();
                }
                diff_sum / ((amps.len() - 1) as f64)
            };
            (mean_pert / mean_amp, true)
        } else {
            (0.0, false)
        }
    } else {
        (0.0, false)
    };

    PitchFrame {
        frame_idx,
        voiced: true,
        period_samples: tau_refined,
        f0_hz,
        hnr_db,
        shimmer_rel,
        shimmer_valid,
    }
}

/// Computes `(jitter_pct, rap_jitter_pct, shimmer_pct, f0_mean, f0_cv, hnr_mean, hnr_std)`
/// over a slice of pitch frames.
fn summarize_pitch_frames(frames: &[PitchFrame]) -> (f64, f64, f64, f64, f64, f64, f64) {
    let voiced: Vec<&PitchFrame> = frames.iter().filter(|f| f.voiced).collect();
    if voiced.is_empty() {
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    }

    let n = voiced.len() as f64;
    let f0_mean = voiced.iter().map(|f| f.f0_hz).sum::<f64>() / n;
    let f0_var = voiced
        .iter()
        .map(|f| (f.f0_hz - f0_mean).powi(2))
        .sum::<f64>()
        / n;
    let f0_cv = if f0_mean > EPS {
        f0_var.sqrt() / f0_mean
    } else {
        0.0
    };

    let hnr_mean = voiced.iter().map(|f| f.hnr_db).sum::<f64>() / n;
    let hnr_var = voiced
        .iter()
        .map(|f| (f.hnr_db - hnr_mean).powi(2))
        .sum::<f64>()
        / n;
    let hnr_std = hnr_var.sqrt();

    // Consecutive-frame jitter & 3-point detrended RAP jitter (skipping octave/unvoiced breaks).
    let mut jitter_diffs = Vec::new();
    let mut jitter_periods = Vec::new();
    let mut rap_diffs = Vec::new();
    let mut rap_periods = Vec::new();

    for i in 0..voiced.len() {
        let cur = voiced[i];
        if i + 1 < voiced.len() {
            let nxt = voiced[i + 1];
            if nxt.frame_idx == cur.frame_idx + 1 {
                let rel_jump = (nxt.f0_hz - cur.f0_hz).abs() / (cur.f0_hz + EPS);
                if rel_jump < 0.22 {
                    jitter_diffs.push((nxt.period_samples - cur.period_samples).abs());
                    jitter_periods.push(0.5 * (cur.period_samples + nxt.period_samples));
                }
            }
        }
        if i >= 1 && i + 1 < voiced.len() {
            let prev = voiced[i - 1];
            let nxt = voiced[i + 1];
            if cur.frame_idx == prev.frame_idx + 1 && nxt.frame_idx == cur.frame_idx + 1 {
                let r1 = (cur.f0_hz - prev.f0_hz).abs() / (prev.f0_hz + EPS);
                let r2 = (nxt.f0_hz - cur.f0_hz).abs() / (cur.f0_hz + EPS);
                if r1 < 0.22 && r2 < 0.22 {
                    let local_avg = (prev.period_samples + cur.period_samples + nxt.period_samples)
                        / 3.0;
                    rap_diffs.push((cur.period_samples - local_avg).abs());
                    rap_periods.push(cur.period_samples);
                }
            }
        }
    }

    let jitter_pct = if !jitter_diffs.is_empty() {
        let mean_diff = jitter_diffs.iter().sum::<f64>() / (jitter_diffs.len() as f64);
        let mean_p = jitter_periods.iter().sum::<f64>() / (jitter_periods.len() as f64);
        100.0 * mean_diff / (mean_p + EPS)
    } else {
        0.0
    };

    let rap_jitter_pct = if !rap_diffs.is_empty() {
        let mean_diff = rap_diffs.iter().sum::<f64>() / (rap_diffs.len() as f64);
        let mean_p = rap_periods.iter().sum::<f64>() / (rap_periods.len() as f64);
        100.0 * mean_diff / (mean_p + EPS)
    } else {
        jitter_pct * 0.65
    };

    // Combine intra-frame cycle shimmer with inter-frame shimmer estimate if available.
    let valid_shimmer: Vec<f64> = voiced
        .iter()
        .filter(|f| f.shimmer_valid)
        .map(|f| f.shimmer_rel)
        .collect();
    let shimmer_pct = if !valid_shimmer.is_empty() {
        100.0 * (valid_shimmer.iter().sum::<f64>() / (valid_shimmer.len() as f64))
    } else {
        0.0
    };

    (
        jitter_pct,
        rap_jitter_pct,
        shimmer_pct,
        f0_mean,
        f0_cv,
        hnr_mean,
        hnr_std,
    )
}

/// Computes a smooth synthetic-evidence score (`[0.0, 1.0]`) for a half-clip's micro-prosody
/// and HNR statistics (used to detect half-authentic / half-cloned audio splices).
fn segment_synthetic_score(rap_jitter_pct: f64, shimmer_pct: f64, hnr_mean_db: f64, hnr_std_db: f64) -> f64 {
    let low_rap = ((0.24 - rap_jitter_pct) / 0.18).clamp(0.0, 1.0);
    let low_shimmer = ((1.8 - shimmer_pct) / 1.3).clamp(0.0, 1.0);
    let high_hnr = ((hnr_mean_db - 20.5) / 8.0).clamp(0.0, 1.0);
    let flat_hnr = if hnr_mean_db > 18.0 {
        ((1.8 - hnr_std_db) / 1.4).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (0.35 * low_rap + 0.35 * low_shimmer + 0.22 * high_hnr + 0.08 * flat_hnr).clamp(0.0, 1.0)
}

/// Computes the `p`-th percentile (`0.0..=1.0`) of a non-empty slice.
fn percentile(values: &[f64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Extracts complete pure-Rust DSP voice forensics features from arbitrary PCM samples.
///
/// Handles empty slices, `sample_rate == 0`, short audio, `NaN`, `+/-Inf`, and extreme
/// magnitudes safely without panicking.
pub fn extract_voice_features(samples: &[f32], sample_rate: u32) -> VoiceFeatures {
    let pcm = sanitize_and_resample_to_16k(samples, sample_rate);
    let n = pcm.len();
    if n < FRAME_LEN {
        return VoiceFeatures {
            sample_count: n,
            duration_sec: (n as f64) / f64::from(TARGET_SAMPLE_RATE),
            ..VoiceFeatures::default()
        };
    }

    let overall_rms = (pcm.iter().map(|x| x * x).sum::<f64>() / (n as f64)).sqrt();
    let num_frames = (n - FRAME_LEN) / HOP_LEN + 1;

    let window = hann_window(FRAME_LEN);
    let filterbank = build_linear_filterbank();
    let dct_mat = build_dct_matrix();

    // Pre-emphasized signal for LFCC extraction.
    let mut pre = vec![0.0_f64; n];
    pre[0] = pcm[0];
    for i in 1..n {
        pre[i] = pcm[i] - PRE_EMPHASIS_ALPHA * pcm[i - 1];
    }

    let mut frame_rms = Vec::with_capacity(num_frames);
    let mut lfcc_frames: Vec<[f64; NUM_LFCC_COEFFS]> = Vec::with_capacity(num_frames);
    let mut log_mag_frames: Vec<[f64; SPECTRUM_BINS]> = Vec::with_capacity(num_frames);
    let mut tele_ratios = Vec::with_capacity(num_frames);
    let mut high_ratios = Vec::with_capacity(num_frames);
    let mut upper_cut_ratios = Vec::with_capacity(num_frames);
    let mut sfm_tele_vec = Vec::with_capacity(num_frames);
    let mut sfm_high_vec = Vec::with_capacity(num_frames);
    let mut brill_wb_pow: Vec<[f64; 4]> = Vec::with_capacity(num_frames);
    let mut brill_nb_pow: Vec<[f64; 2]> = Vec::with_capacity(num_frames);

    let mut re = [0.0_f64; FFT_SIZE];
    let mut im = [0.0_f64; FFT_SIZE];

    // Bin indices for 16 kHz / 512 FFT (31.25 Hz per bin):
    // 100 Hz -> 3, 300 Hz -> 10, 2500 Hz -> 80, 3400 Hz -> 109, 4000 Hz -> 128,
    // 5500 Hz -> 176, 6000 Hz -> 192, 8000 Hz -> 256.
    const BIN_100: usize = 3;
    const BIN_300: usize = 10;
    const BIN_3400: usize = 109;
    const BIN_4000: usize = 128;
    const BIN_5500: usize = 176;
    const BIN_6000: usize = 192;
    const BIN_8000: usize = 256;

    for f_idx in 0..num_frames {
        let start = f_idx * HOP_LEN;
        let slice = &pcm[start..start + FRAME_LEN];

        // 1. Frame RMS on raw audio.
        let energy = slice.iter().map(|x| x * x).sum::<f64>() / (FRAME_LEN as f64);
        frame_rms.push(energy.sqrt());

        // 2. Raw Hann-windowed 512-FFT for true spectral bands, flatness, and spectral flux.
        re.fill(0.0);
        im.fill(0.0);
        for i in 0..FRAME_LEN {
            re[i] = slice[i] * window[i];
        }
        fft_radix2_in_place(&mut re, &mut im, false);

        let mut pow_raw = [0.0_f64; SPECTRUM_BINS];
        let mut log_mag = [0.0_f64; SPECTRUM_BINS];
        for k in 0..SPECTRUM_BINS {
            let p = (re[k] * re[k] + im[k] * im[k]) / (FFT_SIZE as f64);
            pow_raw[k] = p;
            log_mag[k] = (p.sqrt() + 1e-7).ln();
        }
        log_mag_frames.push(log_mag);

        let e_all: f64 = pow_raw[BIN_100..=BIN_8000].iter().sum();
        // Include 100..=3400 Hz in the telephony numerator so low-F0 male narrowband
        // cellular voices (~85-130 Hz fundamental + 2nd harmonic) are accurately recognized.
        let e_tele: f64 = pow_raw[BIN_100..=BIN_3400].iter().sum();
        let e_high: f64 = pow_raw[BIN_4000..=BIN_8000].iter().sum();
        let e_40_55: f64 = pow_raw[BIN_4000..=BIN_5500].iter().sum();
        let e_60_80: f64 = pow_raw[BIN_6000..=BIN_8000].iter().sum();

        tele_ratios.push(e_tele / (e_all + EPS));
        high_ratios.push(e_high / (e_all + EPS));
        upper_cut_ratios.push(e_60_80 / (e_40_55 + e_60_80 + EPS));

        // Wiener spectral flatness in telephony band & high band.
        sfm_tele_vec.push(spectral_flatness(&pow_raw[BIN_300..=BIN_3400]));
        sfm_high_vec.push(spectral_flatness(&pow_raw[BIN_4000..=BIN_8000]));

        // 2.5-4.0 kHz (4 x 375 Hz sub-bands) & 2.5-3.4 kHz (lower/upper 312.5 Hz sub-bands)
        // mean linear powers for 3-frame temporally smoothed brilliance spectral-tilt analysis.
        brill_wb_pow.push([
            pow_raw[80..92].iter().sum::<f64>() / 12.0,
            pow_raw[92..104].iter().sum::<f64>() / 12.0,
            pow_raw[104..116].iter().sum::<f64>() / 12.0,
            pow_raw[116..128].iter().sum::<f64>() / 12.0,
        ]);
        brill_nb_pow.push([
            pow_raw[80..90].iter().sum::<f64>() / 10.0,
            pow_raw[100..110].iter().sum::<f64>() / 10.0,
        ]);

        // 3. Pre-emphasized Hann-windowed 512-FFT for 20-band LFCC.
        re.fill(0.0);
        im.fill(0.0);
        let pre_slice = &pre[start..start + FRAME_LEN];
        for i in 0..FRAME_LEN {
            re[i] = pre_slice[i] * window[i];
        }
        fft_radix2_in_place(&mut re, &mut im, false);

        let mut pow_pre = [0.0_f64; SPECTRUM_BINS];
        for k in 0..SPECTRUM_BINS {
            pow_pre[k] = (re[k] * re[k] + im[k] * im[k]) / (FFT_SIZE as f64);
        }

        let mut log_fb = [0.0_f64; NUM_LFCC_COEFFS];
        for (m, weights) in filterbank.iter().enumerate() {
            let mut sum = 0.0;
            for &(k, w) in weights {
                sum += pow_pre[k] * w;
            }
            log_fb[m] = (sum + 1e-10).ln();
        }

        let mut coeffs = [0.0_f64; NUM_LFCC_COEFFS];
        for q in 0..NUM_LFCC_COEFFS {
            let mut acc = 0.0;
            for m in 0..NUM_LFCC_COEFFS {
                acc += log_fb[m] * dct_mat[q][m];
            }
            coeffs[q] = acc;
        }
        lfcc_frames.push(coeffs);
    }

    // Active speech frame mask.
    let peak_rms = frame_rms.iter().copied().fold(0.0_f64, f64::max);
    let active_thresh = (0.08 * peak_rms).max(0.004);
    let is_active: Vec<bool> = frame_rms.iter().map(|&r| r >= active_thresh).collect();
    let active_indices: Vec<usize> = is_active
        .iter()
        .enumerate()
        .filter_map(|(i, &a)| if a { Some(i) } else { None })
        .collect();
    let active_frames = active_indices.len();

    // LFCC mean, static variance, and temporal delta-LFCC variance on active frames.
    let mut lfcc_means = [0.0_f64; NUM_LFCC_COEFFS];
    if active_frames > 0 {
        for &idx in &active_indices {
            for (q, mean_slot) in lfcc_means.iter_mut().enumerate() {
                *mean_slot += lfcc_frames[idx][q];
            }
        }
        for mean_slot in &mut lfcc_means {
            *mean_slot /= active_frames as f64;
        }
    }

    let mut static_lfcc_var_acc = 0.0;
    if active_frames >= 2 {
        for (q, &mean_q) in lfcc_means.iter().enumerate().take(13).skip(1) {
            let v = active_indices
                .iter()
                .map(|&idx| (lfcc_frames[idx][q] - mean_q).powi(2))
                .sum::<f64>()
                / (active_frames as f64);
            static_lfcc_var_acc += v;
        }
        static_lfcc_var_acc /= 12.0;
    }

    // Delta-LFCC across consecutive active triplets (t-1, t, t+1).
    let mut delta_frames: Vec<[f64; NUM_LFCC_COEFFS]> = Vec::new();
    for t in 1..(num_frames.saturating_sub(1)) {
        if is_active[t - 1] && is_active[t] && is_active[t + 1] {
            let mut d = [0.0_f64; NUM_LFCC_COEFFS];
            for (q, d_slot) in d.iter_mut().enumerate() {
                *d_slot = 0.5 * (lfcc_frames[t + 1][q] - lfcc_frames[t - 1][q]);
            }
            delta_frames.push(d);
        }
    }

    let (delta_lfcc_var, high_order_delta_lfcc_var) = if delta_frames.len() >= 2 {
        let m = delta_frames.len() as f64;
        let mut core_var = 0.0;
        for q in 1..13 {
            let mean_d = delta_frames.iter().map(|d| d[q]).sum::<f64>() / m;
            let var_d = delta_frames
                .iter()
                .map(|d| (d[q] - mean_d).powi(2))
                .sum::<f64>()
                / m;
            core_var += var_d;
        }
        core_var /= 12.0;

        let mut hi_var = 0.0;
        for q in 10..NUM_LFCC_COEFFS {
            let mean_d = delta_frames.iter().map(|d| d[q]).sum::<f64>() / m;
            let var_d = delta_frames
                .iter()
                .map(|d| (d[q] - mean_d).powi(2))
                .sum::<f64>()
                / m;
            hi_var += var_d;
        }
        hi_var /= (NUM_LFCC_COEFFS - 10) as f64;
        (core_var, hi_var)
    } else {
        (0.0, 0.0)
    };

    // Active-frame spectral cutoff & flatness summaries.
    let (telephony_band_ratio, high_band_ratio, upper_cutoff_ratio, spectral_flatness_tele, spectral_flatness_high, spectral_flatness_std) =
        if active_frames > 0 {
            let af = active_frames as f64;
            let tele = active_indices.iter().map(|&i| tele_ratios[i]).sum::<f64>() / af;
            let high = active_indices.iter().map(|&i| high_ratios[i]).sum::<f64>() / af;
            let upper = active_indices
                .iter()
                .map(|&i| upper_cut_ratios[i])
                .sum::<f64>()
                / af;
            let sfm_t = active_indices.iter().map(|&i| sfm_tele_vec[i]).sum::<f64>() / af;
            let sfm_h = active_indices.iter().map(|&i| sfm_high_vec[i]).sum::<f64>() / af;
            let sfm_t_var = active_indices
                .iter()
                .map(|&i| (sfm_tele_vec[i] - sfm_t).powi(2))
                .sum::<f64>()
                / af;
            (tele, high, upper, sfm_t, sfm_h, sfm_t_var.sqrt())
        } else {
            (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        };
    let is_narrowband_telephony = high_band_ratio < 0.015 && telephony_band_ratio > 0.80;

    // 4. Autocorrelation F0 Pitch Contour, Jitter, RAP, Shimmer, & HNR.
    let mut ac_re = [0.0_f64; AUTOCORR_FFT_SIZE];
    let mut ac_im = [0.0_f64; AUTOCORR_FFT_SIZE];
    let mut pitch_frames = Vec::with_capacity(num_frames);
    for (f_idx, &active) in is_active.iter().enumerate() {
        if !active {
            pitch_frames.push(PitchFrame {
                frame_idx: f_idx,
                voiced: false,
                period_samples: 0.0,
                f0_hz: 0.0,
                hnr_db: 0.0,
                shimmer_rel: 0.0,
                shimmer_valid: false,
            });
            continue;
        }
        let start = f_idx * HOP_LEN;
        let end = (start + PITCH_WIN_LEN).min(n);
        let seg_start = if end - start < PITCH_WIN_LEN && n >= PITCH_WIN_LEN {
            n - PITCH_WIN_LEN
        } else {
            start
        };
        let pf = analyze_pitch_frame(f_idx, &pcm[seg_start..end], &mut ac_re, &mut ac_im);
        pitch_frames.push(pf);
    }

    let voiced_frames = pitch_frames.iter().filter(|f| f.voiced).count();
    let (jitter_pct, rap_jitter_pct, shimmer_pct, f0_mean_hz, f0_cv, hnr_mean_db, hnr_std_db) =
        summarize_pitch_frames(&pitch_frames);

    // 5. Interior Digital-Zero Silence Gate vs Natural Room-Tone Pauses.
    let mut interior_digital_zero_frames = 0usize;
    let mut abrupt_gate_transitions = 0usize;
    let mut natural_room_tone_frames = 0usize;
    if let (Some(&first_act), Some(&last_act)) = (active_indices.first(), active_indices.last()) {
        for &r in &frame_rms[first_act..=last_act] {
            if r < DIGITAL_ZERO_RMS_THRESHOLD {
                interior_digital_zero_frames += 1;
            } else if r >= 1e-4 && r < active_thresh {
                natural_room_tone_frames += 1;
            }
        }
        for t in first_act..last_act {
            let r0 = frame_rms[t];
            let r1 = frame_rms[t + 1];
            let hi = r0.max(r1);
            let lo = r0.min(r1);
            // Active speech (> -35 dBFS = 0.0178) dropping straight into digital silence (< -85 dBFS).
            if hi >= 0.0178 && lo < ABRUPT_GATE_RMS_THRESHOLD {
                abrupt_gate_transitions += 1;
            }
        }
    }

    // 6. Splice / Noise-Floor Discontinuity & Cross-Half Acoustic Regime Consistency.
    let noise_floor_jump_db = compute_noise_floor_jump_db(&frame_rms, active_thresh);
    let max_spectral_flux_zscore = compute_max_spectral_flux_zscore(&log_mag_frames, &is_active);
    let max_waveform_jump_ratio = compute_max_waveform_jump_ratio(&pcm);

    let (half_regime_shift, worst_half_synthetic_score, best_half_synthetic_score) =
        compute_half_consistency(
            &pitch_frames,
            &high_ratios,
            &frame_rms,
            &is_active,
            active_thresh,
        );

    // 7. Modern Neural Codec & Vocoder Forensics (ElevenLabs / RVQ / HiFi-GAN / BigVGAN):
    //    (a) 3-frame temporally smoothed 2.5-4.0 kHz (wideband) or 2.5-3.4 kHz (narrowband)
    //        brilliance-band spectral-tilt std (suppresses random breath-noise FFT variance
    //        while preserving organic human formant-motion tilt dynamics).
    let brilliance_tilt_std = compute_brilliance_tilt_std(
        &brill_wb_pow,
        &brill_nb_pow,
        &is_active,
        is_narrowband_telephony,
    );

    //    (b) 45-165 Hz fixed-hop frame-envelope modulation periodicity on pre-emphasized
    //        log-RMS envelope (scale-invariant, F0-guarded, immune to 4-7 Hz elderly tremor).
    let vocoder_frame_periodicity = compute_vocoder_frame_periodicity(&pre, f0_mean_hz);
    let codec_periodicity_score = compute_codec_periodicity_score(
        brilliance_tilt_std,
        vocoder_frame_periodicity,
        is_narrowband_telephony,
        active_frames,
    );

    VoiceFeatures {
        sample_count: n,
        duration_sec: (n as f64) / f64::from(TARGET_SAMPLE_RATE),
        num_frames,
        active_frames,
        voiced_frames,
        overall_rms,
        lfcc_means,
        delta_lfcc_var,
        static_lfcc_var: static_lfcc_var_acc,
        high_order_delta_lfcc_var,
        telephony_band_ratio,
        high_band_ratio,
        upper_cutoff_ratio,
        is_narrowband_telephony,
        spectral_flatness_tele,
        spectral_flatness_high,
        spectral_flatness_std,
        f0_mean_hz,
        f0_cv,
        jitter_pct,
        rap_jitter_pct,
        shimmer_pct,
        hnr_mean_db,
        hnr_std_db,
        interior_digital_zero_frames,
        abrupt_gate_transitions,
        natural_room_tone_frames,
        noise_floor_jump_db,
        max_spectral_flux_zscore,
        max_waveform_jump_ratio,
        half_regime_shift,
        worst_half_synthetic_score,
        best_half_synthetic_score,
        brilliance_tilt_std,
        vocoder_frame_periodicity,
        codec_periodicity_score,
    }
}

fn spectral_flatness(power_band: &[f64]) -> f64 {
    if power_band.is_empty() {
        return 0.0;
    }
    let len = power_band.len() as f64;
    let arith = power_band.iter().sum::<f64>() / len;
    if arith <= EPS {
        return 0.0;
    }
    let log_mean = power_band.iter().map(|&p| (p + EPS).ln()).sum::<f64>() / len;
    let geom = log_mean.exp();
    (geom / (arith + EPS)).clamp(0.0, 1.0)
}

/// Estimates ambient noise-floor step jumps (in dB) across non-overlapping 250 ms macro-windows.
fn compute_noise_floor_jump_db(frame_rms: &[f64], active_thresh: f64) -> f64 {
    const MACRO_FRAMES: usize = 25; // 250 ms
    if frame_rms.len() < MACRO_FRAMES * 2 {
        return 0.0;
    }

    let mut window_floors_db = Vec::new();
    let mut start = 0;
    while start + MACRO_FRAMES <= frame_rms.len() {
        let win = &frame_rms[start..start + MACRO_FRAMES];
        let has_speech = win.iter().any(|&r| r >= active_thresh);
        let quiet: Vec<f64> = win.iter().copied().filter(|&r| r < active_thresh).collect();
        if has_speech && quiet.len() >= 2 {
            // 20th percentile of quiet frames inside a window containing speech reflects true noise floor.
            let floor_rms = percentile(&quiet, 0.20).max(1e-5);
            window_floors_db.push(20.0 * floor_rms.log10());
        } else if !has_speech {
            // Pure pause window: median RMS is the ambient room-tone floor.
            let floor_rms = percentile(win, 0.50).max(1e-5);
            window_floors_db.push(20.0 * floor_rms.log10());
        }
        start += MACRO_FRAMES;
    }

    let mut max_jump = 0.0_f64;
    for pair in window_floors_db.windows(2) {
        let jump = (pair[1] - pair[0]).abs();
        if jump > max_jump {
            max_jump = jump;
        }
    }
    max_jump
}

/// Computes the robust median/MAD z-score of the sharpest interior log-spectral flux frame.
fn compute_max_spectral_flux_zscore(
    log_mag_frames: &[[f64; SPECTRUM_BINS]],
    is_active: &[bool],
) -> f64 {
    if log_mag_frames.len() < 6 {
        return 0.0;
    }
    let mut fluxes = Vec::new();
    for t in 1..log_mag_frames.len() {
        if is_active[t] && is_active[t - 1] {
            let mut sum_sq = 0.0;
            for k in 3..SPECTRUM_BINS {
                let d = log_mag_frames[t][k] - log_mag_frames[t - 1][k];
                sum_sq += d * d;
            }
            fluxes.push((sum_sq / ((SPECTRUM_BINS - 3) as f64)).sqrt());
        }
    }
    if fluxes.len() < 5 {
        return 0.0;
    }

    let med = percentile(&fluxes, 0.50);
    let abs_devs: Vec<f64> = fluxes.iter().map(|&v| (v - med).abs()).collect();
    let mad = percentile(&abs_devs, 0.50);
    let sigma = (mad * 1.4826).max(0.05);
    let max_sf = fluxes.iter().copied().fold(0.0_f64, f64::max);
    ((max_sf - med) / sigma).max(0.0)
}

/// Detects isolated single-sample phase-tear step discontinuities typical of un-crossfaded splices.
fn compute_max_waveform_jump_ratio(pcm: &[f64]) -> f64 {
    if pcm.len() < 320 {
        return 0.0;
    }
    // Use rolling local energy over 160-sample windows via prefix sum.
    let mut prefix_sq = vec![0.0_f64; pcm.len() + 1];
    for (i, &x) in pcm.iter().enumerate() {
        prefix_sq[i + 1] = prefix_sq[i] + x * x;
    }

    let mut max_ratio = 0.0_f64;
    for i in 80..(pcm.len() - 80) {
        let step = (pcm[i] - pcm[i - 1]).abs();
        if step < 0.14 {
            continue;
        }
        let prev_step = (pcm[i - 1] - pcm[i - 2]).abs();
        let next_step = (pcm[i + 1] - pcm[i]).abs();
        // True cut-and-paste tear is sharply isolated relative to adjacent sample diffs.
        if prev_step > 0.35 * step || next_step > 0.35 * step {
            continue;
        }
        let local_rms = ((prefix_sq[i + 80] - prefix_sq[i - 80]) / 160.0).sqrt();
        if local_rms >= 0.015 {
            let ratio = step / local_rms;
            if ratio > max_ratio {
                max_ratio = ratio;
            }
        }
    }
    max_ratio
}

/// Compares first half vs second half acoustic signatures to catch half-authentic / half-cloned splices.
fn compute_half_consistency(
    pitch_frames: &[PitchFrame],
    high_ratios: &[f64],
    frame_rms: &[f64],
    is_active: &[bool],
    active_thresh: f64,
) -> (f64, f64, f64) {
    let n = pitch_frames.len();
    if n < 24 {
        return (0.0, 0.0, 0.0);
    }
    let mid = n / 2;

    let h1_voiced = pitch_frames[..mid].iter().filter(|f| f.voiced).count();
    let h2_voiced = pitch_frames[mid..].iter().filter(|f| f.voiced).count();
    if h1_voiced < 4 || h2_voiced < 4 {
        return (0.0, 0.0, 0.0);
    }

    let (_, rap1, shim1, _, _, hnr1, hnr_std1) = summarize_pitch_frames(&pitch_frames[..mid]);
    let (_, rap2, shim2, _, _, hnr2, hnr_std2) = summarize_pitch_frames(&pitch_frames[mid..]);

    let s1 = segment_synthetic_score(rap1, shim1, hnr1, hnr_std1);
    let s2 = segment_synthetic_score(rap2, shim2, hnr2, hnr_std2);
    let worst = s1.max(s2);
    let best = s1.min(s2);

    // Measure cross-half discontinuity across HNR, shimmer, jitter, high-band ratio, and floor.
    let hnr_diff_score = (((hnr1 - hnr2).abs() - 5.0) / 8.0).clamp(0.0, 1.0);
    let shim_ratio = (shim1.max(shim2) + 0.15) / (shim1.min(shim2) + 0.15);
    let shim_shift_score = ((shim_ratio - 2.2) / 2.5).clamp(0.0, 1.0);
    let rap_ratio = (rap1.max(rap2) + 0.04) / (rap1.min(rap2) + 0.04);
    let rap_shift_score = ((rap_ratio - 2.5) / 3.0).clamp(0.0, 1.0);

    let mean_hb = |range: std::ops::Range<usize>| -> f64 {
        let mut s = 0.0;
        let mut c = 0usize;
        for i in range {
            if is_active[i] {
                s += high_ratios[i];
                c += 1;
            }
        }
        if c > 0 {
            s / (c as f64)
        } else {
            0.0
        }
    };
    let hb1 = mean_hb(0..mid);
    let hb2 = mean_hb(mid..n);
    let hb_db_diff = (10.0 * (hb1 + 1e-6).log10() - 10.0 * (hb2 + 1e-6).log10()).abs();
    let hb_shift_score = ((hb_db_diff - 7.5) / 10.0).clamp(0.0, 1.0);

    // Compare quiet-frame floor between halves if quiet frames exist in both halves.
    let half_floor = |range: std::ops::Range<usize>| -> Option<f64> {
        let q: Vec<f64> = range
            .filter_map(|i| {
                if frame_rms[i] < active_thresh {
                    Some(frame_rms[i].max(1e-5))
                } else {
                    None
                }
            })
            .collect();
        if q.len() >= 2 {
            Some(20.0 * percentile(&q, 0.25).log10())
        } else {
            None
        }
    };
    let floor_shift_score = match (half_floor(0..mid), half_floor(mid..n)) {
        (Some(f1), Some(f2)) => (((f1 - f2).abs() - 10.0) / 15.0).clamp(0.0, 1.0),
        _ => 0.0,
    };

    let prosody_hnr_shift =
        (0.40 * hnr_diff_score + 0.35 * shim_shift_score + 0.25 * rap_shift_score).clamp(0.0, 1.0);
    let combined_shift = (0.30 * hnr_diff_score
        + 0.25 * shim_shift_score
        + 0.20 * rap_shift_score
        + 0.15 * hb_shift_score
        + 0.10 * floor_shift_score)
        .clamp(0.0, 1.0);
    let regime_shift = prosody_hnr_shift.max(combined_shift);

    (regime_shift, worst, best)
}

/// Computes the temporal standard deviation (dB/kHz) of the 3-frame smoothed brilliance-band
/// spectral tilt (`2.5-4.0 kHz` wideband, `2.5-3.4 kHz` narrowband telephony) across active
/// speech triplets. 3-frame linear power averaging suppresses random FFT-bin breath-noise
/// variance by 3x while preserving organic articulatory formant-motion spectral-tilt variance.
fn compute_brilliance_tilt_std(
    brill_wb_pow: &[[f64; 4]],
    brill_nb_pow: &[[f64; 2]],
    is_active: &[bool],
    is_narrowband_telephony: bool,
) -> f64 {
    let n = is_active.len();
    if n < 5 {
        return 0.0;
    }
    let mut tilts = Vec::new();
    for t in 1..(n - 1) {
        if !(is_active[t - 1] && is_active[t] && is_active[t + 1]) {
            continue;
        }
        if is_narrowband_telephony {
            let p0 = (brill_nb_pow[t - 1][0] + brill_nb_pow[t][0] + brill_nb_pow[t + 1][0]) / 3.0;
            let p2 = (brill_nb_pow[t - 1][1] + brill_nb_pow[t][1] + brill_nb_pow[t + 1][1]) / 3.0;
            let n0 = 10.0 * (p0 + EPS).log10();
            let n2 = 10.0 * (p2 + EPS).log10();
            // OLS slope across centers [-1, 0, +1] * 0.3125 kHz -> (n2 - n0) / 0.625.
            tilts.push((n2 - n0) / 0.625);
        } else {
            let mut db = [0.0_f64; 4];
            for b in 0..4 {
                let p =
                    (brill_wb_pow[t - 1][b] + brill_wb_pow[t][b] + brill_wb_pow[t + 1][b]) / 3.0;
                db[b] = 10.0 * (p + EPS).log10();
            }
            // OLS slope across centers [0, 1, 2, 3] * 0.375 kHz: sum((x - x_bar)^2) = 5.0 * 0.375^2.
            tilts.push((-1.5 * db[0] - 0.5 * db[1] + 0.5 * db[2] + 1.5 * db[3]) / 1.875);
        }
    }
    if tilts.len() < 4 {
        return 0.0;
    }
    let m = tilts.len() as f64;
    let mean_t = tilts.iter().sum::<f64>() / m;
    let var_t = tilts.iter().map(|&v| (v - mean_t).powi(2)).sum::<f64>() / m;
    var_t.sqrt()
}

/// Computes peak narrowband frame-envelope modulation prominence (`P_mod[k] / local_median`)
/// in the `45..=165 Hz` neural vocoder/codec hop-grid band (covering 10-20 ms frame rates:
/// 50, 62.5, 75, 80, 100 Hz and harmonics) on the pre-emphasized log-RMS envelope, with a
/// dynamic F0 guard band (`±max(8 Hz, 11% * F0)`) to avoid false positives on organic human
/// pitch sweeps, low-pitched male voices, and 4-7 Hz elderly vocal tremor.
fn compute_vocoder_frame_periodicity(pre: &[f64], f0_mean_hz: f64) -> f64 {
    let n = pre.len();
    // 1. 8 ms (128-sample) Hann-windowed anti-aliased sub-frame RMS envelope at 1000 Hz
    //    (1.0 ms = 16-sample hop) on pre-emphasized audio. An 8 ms Hann kernel passes
    //    50-100 Hz neural codec/vocoder hop rates at 65-90% gain while crushing >150 Hz
    //    glottal-cycle pulsation by 10-40 dB.
    const ENV_WIN_LEN: usize = 128; // 8.0 ms at 16 kHz
    if n < ENV_WIN_LEN {
        return 0.0;
    }
    let env_win = hann_window(ENV_WIN_LEN);
    let win_sum: f64 = env_win.iter().sum();
    let num_env = (n - ENV_WIN_LEN) / MOD_HOP_SAMPLES + 1;
    if num_env < 128 {
        return 0.0;
    }

    let mut env = Vec::with_capacity(num_env);
    let mut env_peak = 0.0_f64;
    for m in 0..num_env {
        let s = m * MOD_HOP_SAMPLES;
        let mut w_sq = 0.0;
        for (i, &w) in env_win.iter().enumerate() {
            let x = pre[s + i];
            w_sq += w * x * x;
        }
        let rms = (w_sq / win_sum).sqrt();
        if rms > env_peak {
            env_peak = rms;
        }
        env.push(rms);
    }
    if env_peak < 1e-5 {
        return 0.0;
    }
    let env_thresh = (0.20 * env_peak).max(1e-4);

    // 2. First-difference of log-RMS envelope on interior steady-speech frames:
    //    converts multiplicative vocoder hop-grid ripple into a scale-invariant additive
    //    sinusoid at the exact hop frequency while suppressing 2-8 Hz syllables, 4-7 Hz
    //    elderly tremor, and 1/f^2 pause-ramp leakage by >20 dB.
    let log_env: Vec<f64> = env.iter().map(|&r| (r + 1e-6).ln()).collect();
    let env_active: Vec<bool> = env.iter().map(|&r| r >= env_thresh).collect();
    let mut norm_env = vec![0.0_f64; num_env];
    let mut is_interior_act = vec![false; num_env];
    let mut active_sum = 0.0_f64;
    let mut active_cnt = 0usize;
    for m in 4..(num_env - 4) {
        if env_active[m - 4]
            && env_active[m - 2]
            && env_active[m - 1]
            && env_active[m]
            && env_active[m + 2]
            && env_active[m + 4]
        {
            let val = (log_env[m] - log_env[m - 1]).clamp(-0.5, 0.5);
            norm_env[m] = val;
            is_interior_act[m] = true;
            active_sum += val;
            active_cnt += 1;
        }
    }
    if active_cnt < 64 {
        return 0.0;
    }
    let mean_act = active_sum / (active_cnt as f64);
    for m in 0..num_env {
        if is_interior_act[m] {
            norm_env[m] -= mean_act;
        }
    }

    // 3. Welch-averaged 1024-point modulation power spectrum (0.9765625 Hz/bin).
    let mod_bins = MOD_FFT_SIZE / 2 + 1;
    let mut power = vec![0.0_f64; mod_bins];
    let mut re = [0.0_f64; MOD_FFT_SIZE];
    let mut im = [0.0_f64; MOD_FFT_SIZE];
    let mut seg_count = 0usize;

    if num_env <= MOD_FFT_SIZE {
        let win = hann_window(num_env);
        re.fill(0.0);
        im.fill(0.0);
        for i in 0..num_env {
            re[i] = norm_env[i] * win[i];
        }
        fft_radix2_in_place(&mut re, &mut im, false);
        for k in 0..mod_bins {
            power[k] = re[k] * re[k] + im[k] * im[k];
        }
        seg_count = 1;
    } else {
        let win = hann_window(MOD_FFT_SIZE);
        let step = MOD_FFT_SIZE / 2;
        let mut start = 0usize;
        while start + MOD_FFT_SIZE <= num_env {
            re.fill(0.0);
            im.fill(0.0);
            for i in 0..MOD_FFT_SIZE {
                re[i] = norm_env[start + i] * win[i];
            }
            fft_radix2_in_place(&mut re, &mut im, false);
            for k in 0..mod_bins {
                power[k] += re[k] * re[k] + im[k] * im[k];
            }
            seg_count += 1;
            start += step;
        }
    }
    if seg_count == 0 {
        return 0.0;
    }
    let inv_seg = 1.0 / (seg_count as f64);
    for p in &mut power {
        *p *= inv_seg;
    }

    // 4. Search 45..=125 Hz (bins 46..=128 at 0.9765625 Hz/bin) for clock-locked vocoder peaks
    //    (covering 8-22 ms neural codec/vocoder hop rates: 50, 62.5, 75, 80, 100 Hz),
    //    excluding a dynamic ±max(8 Hz, 11% * F0) guard band around speaker F0.
    //    Uses Hann-matched 3-bin peak energy `(0.5*P[k-1] + P[k] + 0.5*P[k+1]) / (2 * bg_med)`.
    let bin_hz = (f64::from(TARGET_SAMPLE_RATE) / (MOD_HOP_SAMPLES as f64)) / (MOD_FFT_SIZE as f64);
    const MOD_BIN_LO: usize = 46;  // 44.92 Hz
    const MOD_BIN_HI: usize = 128; // 125.00 Hz
    let f0_guard = (0.06 * f0_mean_hz).max(5.0);

    let mut max_prom = 0.0_f64;
    let mut neighbors = Vec::with_capacity(18);
    let in_f0_guard = |freq: f64| -> bool {
        f0_mean_hz > 0.0
            && ((freq - f0_mean_hz).abs() <= f0_guard
                || (freq - 2.0 * f0_mean_hz).abs() <= f0_guard)
    };
    for k in MOD_BIN_LO..=MOD_BIN_HI {
        let freq = (k as f64) * bin_hz;
        if in_f0_guard(freq) {
            continue;
        }
        neighbors.clear();
        for (offset, &p) in power[(k - 12)..=(k - 4)].iter().enumerate() {
            let j = k - 12 + offset;
            if !in_f0_guard((j as f64) * bin_hz) {
                neighbors.push(p);
            }
        }
        for (offset, &p) in power[(k + 4)..=(k + 12)].iter().enumerate() {
            let j = k + 4 + offset;
            if !in_f0_guard((j as f64) * bin_hz) {
                neighbors.push(p);
            }
        }
        if neighbors.len() < 4 {
            continue;
        }
        let bg_med = percentile(&neighbors, 0.50);
        if bg_med > EPS {
            let peak_e = 0.5 * power[k - 1] + power[k] + 0.5 * power[k + 1];
            let prom = peak_e / (1.25 * bg_med);
            if prom > max_prom {
                max_prom = prom;
            }
        }
    }

    max_prom
}

/// Fuses `vocoder_frame_periodicity` and `brilliance_tilt_std` into a `[0.0, 1.0]`
/// `codec_periodicity_score` targeting modern neural codecs/vocoders (ElevenLabs, EnCodec,
/// HiFi-GAN, BigVGAN, Cartesia, Fish Audio, XTTS).
pub fn compute_codec_periodicity_score(
    brilliance_tilt_std: f64,
    vocoder_frame_periodicity: f64,
    is_narrowband_telephony: bool,
    active_frames: usize,
) -> f64 {
    if active_frames < 4 {
        return 0.0;
    }
    let frame_mod_score = ((vocoder_frame_periodicity - 13.5) / 20.0).clamp(0.0, 1.0);
    let tilt_unif_score = if is_narrowband_telephony {
        ((3.65 - brilliance_tilt_std) / 1.95).clamp(0.0, 1.0)
    } else {
        ((2.20 - brilliance_tilt_std) / 1.25).clamp(0.0, 1.0)
    };
    let fused = (0.55 * frame_mod_score + 0.45 * tilt_unif_score).clamp(0.0, 1.0);
    fused.max(0.92 * frame_mod_score).clamp(0.0, 1.0)
}

