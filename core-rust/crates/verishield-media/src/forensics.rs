//! Offline 2D Radix-2 FFT Radial PSD (with 8x8 JPEG harmonic masking),
//! SRM 3x3 high-pass patch-grid noise forensics (with flat-UI & optical-bokeh guards),
//! and Chromatic R-G / B-G Bayer residual correlation.

use std::collections::VecDeque;
use std::f64::consts::PI;

use verishield_core::DetectionSignal;

use crate::watermark::{linear_ramp, MAX_WORK_DIM};

/// Results of 2D-FFT Radial PSD & periodic neural upsampling forensics.
#[derive(Debug, Clone, PartialEq)]
pub struct FftPsdReport {
    pub fft_size: usize,
    pub power_law_slope: f64,
    pub jpeg_blockiness: f64,
    pub radial_peak_excess: f64,
    pub non_jpeg_2d_peak_excess: f64,
    pub nyquist_checkerboard_excess: f64,
    pub vqvae_16x16_excess: f64,
    pub signal: DetectionSignal,
}

/// Results of SRM 3x3 high-pass noise residual & 8x8 patch-grid consistency forensics.
#[derive(Debug, Clone, PartialEq)]
pub struct SrmPatchReport {
    pub flat_pixel_fraction: f64,
    pub textured_patch_fraction: f64,
    pub median_textured_srm_var: f64,
    pub oversmooth_score: f64,
    pub splice_inconsistency_score: f64,
    pub bokeh_suppressed: bool,
    pub signal: DetectionSignal,
}

/// Results of Chromatic R-G / B-G high-pass Bayer residual correlation analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct ChromaticReport {
    pub is_grayscale: bool,
    pub corr_rg_hp: f64,
    pub corr_bg_hp: f64,
    pub corr_diff_rg_bg: f64,
    pub signal: DetectionSignal,
}

/// Pure-Rust 2D Radix-2 FFT Radial Power Spectral Density & checkerboard analyzer.
///
/// Explicitly masks out standard 8x8 JPEG block harmonic frequencies (`N/8`, `N/4`, `3N/8`)
/// so heavily JPEG-compressed authentic camera photos do NOT trigger false positives.
pub fn analyze_fft_psd(rgba: &[u8], orig_width: u32, orig_height: u32) -> FftPsdReport {
    let w = orig_width as usize;
    let h = orig_height as usize;
    let n = if w >= 128 && h >= 128 {
        128usize
    } else if w >= 64 && h >= 64 {
        64usize
    } else if w >= 32 && h >= 32 {
        32usize
    } else {
        return FftPsdReport {
            fft_size: 0,
            power_law_slope: 0.0,
            jpeg_blockiness: 0.0,
            radial_peak_excess: 0.0,
            non_jpeg_2d_peak_excess: 0.0,
            nyquist_checkerboard_excess: 0.0,
            vqvae_16x16_excess: 0.0,
            signal: DetectionSignal::new(
                "fft_radial_psd",
                "forensics",
                0.0,
                0.24,
                "Frame too small for 2D Radix-2 FFT",
            ),
        };
    };

    let expected = match w.checked_mul(h).and_then(|v| v.checked_mul(4)) {
        Some(v) if rgba.len() >= v => v,
        _ => {
            return FftPsdReport {
                fft_size: 0,
                power_law_slope: 0.0,
                jpeg_blockiness: 0.0,
                radial_peak_excess: 0.0,
                non_jpeg_2d_peak_excess: 0.0,
                nyquist_checkerboard_excess: 0.0,
                vqvae_16x16_excess: 0.0,
                signal: DetectionSignal::new(
                    "fft_radial_psd",
                    "forensics",
                    0.0,
                    0.24,
                    "Invalid RGBA buffer length",
                ),
            };
        }
    };
    let _ = expected;

    // Extract native 1:1 pixel N x N ROI (preserving Nyquist & 8x8 JPEG harmonic frequencies!).
    // Prefer center crop, falling back to highest-variance quadrant tile if center is flat.
    let (roi_x0, roi_y0) = select_best_roi(rgba, w, h, n);
    let mut patch = vec![0.0_f64; n * n];
    let mut sum = 0.0_f64;
    for y in 0..n {
        let row_off = (roi_y0 + y) * w * 4;
        for x in 0..n {
            let off = row_off + (roi_x0 + x) * 4;
            let lum = 0.299 * f64::from(rgba[off])
                + 0.587 * f64::from(rgba[off + 1])
                + 0.114 * f64::from(rgba[off + 2]);
            patch[y * n + x] = lum;
            sum += lum;
        }
    }
    let mean = sum / ((n * n) as f64);
    let mut var = 0.0_f64;
    for &v in &patch {
        let d = v - mean;
        var += d * d;
    }
    var /= (n * n) as f64;
    if var < 2.0 {
        return FftPsdReport {
            fft_size: n,
            power_law_slope: 0.0,
            jpeg_blockiness: 0.0,
            radial_peak_excess: 0.0,
            non_jpeg_2d_peak_excess: 0.0,
            nyquist_checkerboard_excess: 0.0,
            vqvae_16x16_excess: 0.0,
            signal: DetectionSignal::new(
                "fft_radial_psd",
                "forensics",
                0.0,
                0.24,
                "Flat/constant ROI; skipped spectral anomaly check",
            ),
        };
    }

    // Apply 2D Hann window.
    let mut hann = vec![0.0_f64; n];
    for (i, slot) in hann.iter_mut().enumerate() {
        *slot = 0.5 * (1.0 - (2.0 * PI * (i as f64) / ((n - 1) as f64)).cos());
    }

    let mut re = vec![0.0_f64; n * n];
    let mut im = vec![0.0_f64; n * n];
    for y in 0..n {
        let wy = hann[y];
        for x in 0..n {
            re[y * n + x] = (patch[y * n + x] - mean) * wy * hann[x];
        }
    }

    // 2D FFT = 1D FFT along every row, then along every column.
    let mut row_re = vec![0.0_f64; n];
    let mut row_im = vec![0.0_f64; n];
    for y in 0..n {
        let off = y * n;
        row_re.copy_from_slice(&re[off..off + n]);
        row_im.copy_from_slice(&im[off..off + n]);
        fft_1d(&mut row_re, &mut row_im);
        re[off..off + n].copy_from_slice(&row_re);
        im[off..off + n].copy_from_slice(&row_im);
    }
    for x in 0..n {
        for y in 0..n {
            row_re[y] = re[y * n + x];
            row_im[y] = im[y * n + x];
        }
        fft_1d(&mut row_re, &mut row_im);
        for y in 0..n {
            re[y * n + x] = row_re[y];
            im[y * n + x] = row_im[y];
        }
    }

    // Compute DC-shifted log-power spectrum P[u, v] = ln(1 + |F|^2 / N^2).
    let half = n / 2;
    let inv_n2 = 1.0 / ((n * n) as f64);
    let mut log_power = vec![0.0_f64; n * n];
    for sy in 0..n {
        let fy = (sy + half) % n;
        for sx in 0..n {
            let fx = (sx + half) % n;
            let idx = fy * n + fx;
            let mag2 = (re[idx] * re[idx] + im[idx] * im[idx]) * inv_n2;
            log_power[sy * n + sx] = (1.0 + mag2).ln();
        }
    }

    // Measure 8x8 JPEG block harmonic energy at (N/8, 0), (0, N/8), (N/4, 0), (0, N/4)
    // relative to non-harmonic axial neighbors so we know if this image is JPEG-compressed.
    let step = n / 8;
    let jpeg_blockiness = measure_jpeg_blockiness(&log_power, n, half, step);

    // Build Radial PSD S(r) for r = 1..half, EXPLICITLY MASKING standard 8x8 JPEG harmonics:
    // N/8, N/4, 3N/8 (and +-1 bin neighborhoods around their intersections & axial lines).
    let mut ring_sum = vec![0.0_f64; half];
    let mut ring_cnt = vec![0usize; half];
    let mut hf_unmasked_vals = Vec::with_capacity(n * n / 2);
    let hf_r_min = (n / 6).max(6);

    for sy in 0..n {
        let du = (sy as isize) - (half as isize);
        let au = du.unsigned_abs();
        for sx in 0..n {
            let dv = (sx as isize) - (half as isize);
            let av = dv.unsigned_abs();
            let r = (((du * du + dv * dv) as f64).sqrt().floor()) as usize;
            if r == 0 || r >= half {
                continue;
            }
            if is_jpeg_8x8_harmonic(au, av, step, half) {
                continue;
            }
            let p = log_power[sy * n + sx];
            ring_sum[r] += p;
            ring_cnt[r] += 1;
            // Exclude axial DC/edge-wrap strips (au <= 1 || av <= 1) from 2D narrowband peak scan
            // because sharp horizontal/vertical real-world scene edges create natural axial ridges.
            if r >= hf_r_min && au >= 2 && av >= 2 {
                hf_unmasked_vals.push((r, p));
            }
        }
    }

    let mut radial = vec![0.0_f64; half];
    for r in 1..half {
        radial[r] = if ring_cnt[r] > 0 {
            ring_sum[r] / (ring_cnt[r] as f64)
        } else if r > 1 {
            radial[r - 1]
        } else {
            0.0
        };
    }

    // 1. OLS Power-Law Slope beta fitting S(r) ~ a - beta * ln(r) over r in [4 .. half-1].
    let r_fit_lo = 4usize.min(half.saturating_sub(2));
    let r_fit_hi = half.saturating_sub(1);
    let mut sx_sum = 0.0_f64;
    let mut sy_sum = 0.0_f64;
    let mut sxx_sum = 0.0_f64;
    let mut sxy_sum = 0.0_f64;
    let mut fit_cnt = 0usize;
    for (r, &sr) in radial.iter().enumerate().take(r_fit_hi + 1).skip(r_fit_lo) {
        if ring_cnt[r] == 0 {
            continue;
        }
        let lx = (r as f64).ln();
        sx_sum += lx;
        sy_sum += sr;
        sxx_sum += lx * lx;
        sxy_sum += lx * sr;
        fit_cnt += 1;
    }
    let power_law_slope = if fit_cnt >= 4 {
        let m = fit_cnt as f64;
        let denom = m * sxx_sum - sx_sum * sx_sum;
        if denom.abs() > 1e-12 {
            -((m * sxy_sum - sx_sum * sy_sum) / denom)
        } else {
            0.0
        }
    } else {
        0.0
    };

    // 2. High-frequency radial peak excess (on JPEG-masked spectrum).
    let mut radial_peak_excess = 0.0_f64;
    for r in hf_r_min..half.saturating_sub(1) {
        let mut neighbors = Vec::with_capacity(5);
        for k in r.saturating_sub(2)..=(r + 2).min(half - 1) {
            if k != r && ring_cnt[k] > 0 {
                neighbors.push(radial[k]);
            }
        }
        if neighbors.len() >= 3 {
            neighbors.sort_by(|a, b| a.total_cmp(b));
            let med = neighbors[neighbors.len() / 2];
            let diff = radial[r] - med;
            if diff > radial_peak_excess {
                radial_peak_excess = diff;
            }
        }
    }

    // 3. Non-JPEG 2D narrowband periodic upsampling peak excess (e.g. 3x, 5x, 6x, diagonal grids).
    let mut non_jpeg_2d_peak_excess = 0.0_f64;
    for &(r, p) in &hf_unmasked_vals {
        let baseline = radial[r];
        let excess = p - baseline;
        if excess > non_jpeg_2d_peak_excess {
            non_jpeg_2d_peak_excess = excess;
        }
    }

    // 4. Nyquist 2x2 checkerboard peak test: P(N/2, N/2) vs high-freq radial floor.
    //    Guarded against JPEG blockiness: only fires when Nyquist peak clearly exceeds the
    //    N/8 JPEG fundamental peak (JPEG decays with k, whereas 2x2 GAN checkerboard peaks at N/2!).
    let p_nyq_diag = log_power[0]; // sy=0, sx=0 => du=-N/2, dv=-N/2 (Nyquist diagonal!)
    let p_nyq_h = log_power[half * n]; // du=0, dv=-N/2
    let p_nyq_v = log_power[half]; // du=-N/2, dv=0
    let p_nyq = p_nyq_diag.max(p_nyq_h).max(p_nyq_v);

    let p_jpeg_fund = log_power[(half + step) * n + half]
        .max(log_power[(half - step) * n + half])
        .max(log_power[half * n + (half + step)])
        .max(log_power[half * n + (half - step)]);

    let hf_tail_floor = if half >= 6 {
        let tail_start = (half * 3) / 4;
        let slice = &radial[tail_start..half];
        slice.iter().sum::<f64>() / (slice.len().max(1) as f64)
    } else {
        0.0
    };

    let nyquist_checkerboard_excess =
        if p_nyq_diag > hf_tail_floor + 2.8 && p_nyq_diag > p_jpeg_fund + 0.35 {
            p_nyq_diag - hf_tail_floor
        } else if p_nyq > hf_tail_floor + 3.4 && p_nyq > p_jpeg_fund + 0.80 && jpeg_blockiness < 1.2
        {
            p_nyq - hf_tail_floor
        } else {
            0.0
        };

    // 5. High-frequency azimuthal roll-off collapse (suppressed when JPEG blockiness explains roll-off).
    let rolloff_score = if jpeg_blockiness < 1.15 && power_law_slope > 3.85 {
        linear_ramp(power_law_slope, 3.85, 5.40) * 0.75
    } else {
        0.0
    };

    // 6. Autoregressive VQ-VAE / Patch-Tokenizer 16x16 grid harmonics (odd multiples of N/16:
    //    N/16, 3N/16, 5N/16, 7N/16 — completely disjoint from 8x8 JPEG harmonics N/8, N/4, 3N/8!).
    let vqvae_16x16_excess = measure_vqvae_16x16_excess(&log_power, n, half, step);
    let vqvae_score = linear_ramp(vqvae_16x16_excess, 1.45, 2.85);

    let radial_peak_score = linear_ramp(radial_peak_excess, 0.55, 1.35);
    let peak_2d_score = linear_ramp(non_jpeg_2d_peak_excess, 5.2, 7.6);
    let checkerboard_score = linear_ramp(nyquist_checkerboard_excess, 3.0, 5.4);

    let score = checkerboard_score
        .max(radial_peak_score)
        .max(peak_2d_score)
        .max(rolloff_score)
        .max(vqvae_score)
        .clamp(0.0, 1.0);

    let detail = format!(
        "N={n}, slope={power_law_slope:.2}, jpeg_blk={jpeg_blockiness:.2}, rad_pk={radial_peak_excess:.2}, 2d_pk={non_jpeg_2d_peak_excess:.2}, nyq_chk={nyquist_checkerboard_excess:.2}, vqvae16={vqvae_16x16_excess:.2}"
    );

    FftPsdReport {
        fft_size: n,
        power_law_slope,
        jpeg_blockiness,
        radial_peak_excess,
        non_jpeg_2d_peak_excess,
        nyquist_checkerboard_excess,
        vqvae_16x16_excess,
        signal: DetectionSignal::new("fft_radial_psd", "forensics", score, 0.24, detail),
    }
}

/// SRM 3x3 high-pass noise residual across an 8x8 patch grid.
///
/// Detects:
/// 1. Synthetic diffusion over-smoothing (while ignoring flat UI screenshots & blue-sky gradients).
/// 2. Localized 15-25% deepfake/face-swap patch-variance inconsistency (while explicitly suppressing
///    smooth radial optical bokeh falloff!).
pub fn analyze_srm_patches(luma: &[f64], width: usize, height: usize) -> SrmPatchReport {
    if width < 32 || height < 32 || luma.len() < width * height {
        return SrmPatchReport {
            flat_pixel_fraction: 0.0,
            textured_patch_fraction: 0.0,
            median_textured_srm_var: 0.0,
            oversmooth_score: 0.0,
            splice_inconsistency_score: 0.0,
            bokeh_suppressed: false,
            signal: DetectionSignal::new(
                "srm_patch_consistency",
                "forensics",
                0.0,
                0.26,
                "Frame too small for 8x8 SRM patch grid",
            ),
        };
    }

    // Compute flat-pixel fraction (solid UI / crisp graphic backgrounds have very high flat fraction).
    let mut flat_pixels = 0usize;
    let total_inner = (height - 1) * (width - 1);
    for y in 1..height {
        for x in 1..width {
            let cur = luma[y * width + x];
            let left = luma[y * width + x - 1];
            let up = luma[(y - 1) * width + x];
            if (cur - left).abs() < 0.5 && (cur - up).abs() < 0.5 {
                flat_pixels += 1;
            }
        }
    }
    let flat_pixel_fraction = (flat_pixels as f64) / (total_inner.max(1) as f64);

    // Convolve with blended SRM 3x3 high-pass kernels K_edge3 and K_square3, truncated to [-12, 12].
    const TRUNC: f64 = 12.0;
    let mut residual = vec![0.0_f64; width * height];
    for y in 1..height - 1 {
        let rm = (y - 1) * width;
        let r0 = y * width;
        let rp = (y + 1) * width;
        for x in 1..width - 1 {
            let c = luma[r0 + x];
            let n = luma[rm + x];
            let s = luma[rp + x];
            let w_p = luma[r0 + x - 1];
            let e_p = luma[r0 + x + 1];
            let nw = luma[rm + x - 1];
            let ne = luma[rm + x + 1];
            let sw = luma[rp + x - 1];
            let se = luma[rp + x + 1];

            let k_edge3 = (4.0 * c - n - s - w_p - e_p) * 0.25;
            let k_square3 = (-4.0 * c + 2.0 * (n + s + w_p + e_p) - (nw + ne + sw + se)) / 12.0;
            residual[r0 + x] = (0.5 * k_edge3 + 0.5 * k_square3).clamp(-TRUNC, TRUNC);
        }
    }

    // Partition into an 8x8 patch grid (64 patches).
    let mut patch_log_v = [[0.0_f64; 8]; 8];
    let mut textured_srm_vars = Vec::with_capacity(64);
    let mut textured_hf_ratios = Vec::with_capacity(64);
    let mut high_texture_patches = 0usize;

    for (pr, log_row) in patch_log_v.iter_mut().enumerate() {
        let y0 = ((pr * height) / 8).max(1);
        let y1 = (((pr + 1) * height) / 8).min(height - 1);
        for (pc, log_slot) in log_row.iter_mut().enumerate() {
            let x0 = ((pc * width) / 8).max(1);
            let x1 = (((pc + 1) * width) / 8).min(width - 1);

            let mut cnt = 0usize;
            let mut sum_r = 0.0_f64;
            let mut sum_y = 0.0_f64;
            for y in y0..y1 {
                for x in x0..x1 {
                    sum_r += residual[y * width + x];
                    sum_y += luma[y * width + x];
                    cnt += 1;
                }
            }
            if cnt == 0 {
                continue;
            }
            let n = cnt as f64;
            let mean_r = sum_r / n;
            let mean_y = sum_y / n;

            let mut vr = 0.0_f64;
            let mut vy = 0.0_f64;
            for y in y0..y1 {
                for x in x0..x1 {
                    let dr = residual[y * width + x] - mean_r;
                    let dy = luma[y * width + x] - mean_y;
                    vr += dr * dr;
                    vy += dy * dy;
                }
            }
            vr /= n;
            vy /= n;

            *log_slot = (vr + 0.05).ln();

            if vy >= 45.0 {
                high_texture_patches += 1;
                textured_srm_vars.push(vr);
                textured_hf_ratios.push(vr / (vy + 1.0));
            }
        }
    }

    let textured_patch_fraction = (high_texture_patches as f64) / 64.0;
    textured_srm_vars.sort_by(|a, b| a.total_cmp(b));
    textured_hf_ratios.sort_by(|a, b| a.total_cmp(b));
    let median_textured_srm_var = if textured_srm_vars.is_empty() {
        0.0
    } else {
        textured_srm_vars[textured_srm_vars.len() / 2]
    };
    let p75_textured_srm_var = if textured_srm_vars.is_empty() {
        0.0
    } else {
        let idx = ((textured_srm_vars.len() - 1) * 75) / 100;
        textured_srm_vars[idx]
    };
    let p95_textured_srm_var = if textured_srm_vars.is_empty() {
        0.0
    } else {
        let idx = ((textured_srm_vars.len() - 1) * 95) / 100;
        textured_srm_vars[idx]
    };
    let median_hf_ratio = if textured_hf_ratios.is_empty() {
        0.0
    } else {
        textured_hf_ratios[textured_hf_ratios.len() / 2]
    };

    // Compute spatial 8x8 JPEG block-grid ratio on the SRM residual:
    // Heavy JPEG quantization zeroes high frequencies *inside* 8x8 blocks while leaving
    // distinct micro-step residuals along 8x8 block boundaries (x%8 in {0,7} or y%8 in {0,7}).
    // Authentic JPEG photos have srm_jpeg_grid_ratio > 1.25; smooth diffusion renders have ~1.0.
    let mut bnd_abs_sum = 0.0_f64;
    let mut bnd_cnt = 0usize;
    let mut int_abs_sum = 0.0_f64;
    let mut int_cnt = 0usize;
    for y in 1..height - 1 {
        let y_mod = y % 8;
        let y_bnd = y_mod == 0 || y_mod == 7;
        for x in 1..width - 1 {
            let x_mod = x % 8;
            let x_bnd = x_mod == 0 || x_mod == 7;
            let r_abs = residual[y * width + x].abs();
            if x_bnd || y_bnd {
                bnd_abs_sum += r_abs;
                bnd_cnt += 1;
            } else {
                int_abs_sum += r_abs;
                int_cnt += 1;
            }
        }
    }
    let srm_jpeg_grid_ratio = if bnd_cnt > 0 && int_cnt > 0 {
        (bnd_abs_sum / (bnd_cnt as f64)) / ((int_abs_sum / (int_cnt as f64)) + 1e-6)
    } else {
        1.0
    };

    // 1. Partial-Region Deepfake / Face-Swap Patch-Variance Inconsistency Detector:
    //    Detects a localized contiguous minority region (6..=22 of 64 patches, ~9%..34%,
    //    targeting 15-25% face-swaps) with an abrupt SRM variance cliff against its border,
    //    while explicitly suppressing smooth radial optical bokeh falloff!
    let (splice_inconsistency_score, bokeh_suppressed) =
        detect_localized_patch_splice(&patch_log_v, flat_pixel_fraction);

    // 2. Synthetic Diffusion & DiT / Rectified-Flow Smooth Micro-Texture Detector:
    //    Requires rich macro-structure (>= 35% of patches have luminance variance >= 45),
    //    non-flat graphic layout (flat_pixel_fraction < 0.45), ABSENCE of an 8x8 JPEG block
    //    quantization grid (srm_jpeg_grid_ratio <= 1.22), and NOT an optical bokeh portrait.
    //    - Classic diffusion over-smoothing: globally collapsed noise (med < 0.45, p95 < 0.70).
    //    - DiT / Rectified-Flow (Grok Aurora / Flux / GPT-Image-1): crisp synthetic macro-edges
    //      (p95 up to ~1.65) paired with unnaturally smooth interior micro-texture (med < 0.68, p75 < 0.90).
    let base_oversmooth_score = if !bokeh_suppressed
        && textured_patch_fraction >= 0.35
        && flat_pixel_fraction < 0.45
        && srm_jpeg_grid_ratio <= 1.22
        && median_textured_srm_var > 0.001
        && median_textured_srm_var < 0.45
        && p95_textured_srm_var < 0.70
        && median_hf_ratio < 0.0045
    {
        let var_s = linear_ramp(0.45 - median_textured_srm_var, 0.0, 0.32);
        let hf_s = linear_ramp(0.0045 - median_hf_ratio, 0.0, 0.0032);
        (0.55 * var_s + 0.45 * hf_s).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let dit_flow_smooth_score = if !bokeh_suppressed
        && textured_patch_fraction >= 0.35
        && flat_pixel_fraction < 0.45
        && srm_jpeg_grid_ratio <= 1.22
        && median_textured_srm_var > 0.001
        && median_textured_srm_var < 0.68
        && p75_textured_srm_var < 0.90
        && p95_textured_srm_var < 1.65
        && median_hf_ratio < 0.0058
    {
        let med_s = linear_ramp(0.68 - median_textured_srm_var, 0.0, 0.42);
        let p75_s = linear_ramp(0.90 - p75_textured_srm_var, 0.0, 0.55);
        let hf_s = linear_ramp(0.0058 - median_hf_ratio, 0.0, 0.0040);
        (0.40 * med_s + 0.30 * p75_s + 0.30 * hf_s).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let oversmooth_score = base_oversmooth_score.max(dit_flow_smooth_score);

    let score = oversmooth_score
        .max(splice_inconsistency_score)
        .clamp(0.0, 1.0);
    let detail = format!(
        "flat={flat_pixel_fraction:.2}, tex_patches={textured_patch_fraction:.2}, med_srm_var={median_textured_srm_var:.3}, p95_srm_var={p95_textured_srm_var:.3}, jpeg_grid={srm_jpeg_grid_ratio:.2}, oversmooth={oversmooth_score:.2}, splice={splice_inconsistency_score:.2}, bokeh_guard={bokeh_suppressed}"
    );

    SrmPatchReport {
        flat_pixel_fraction,
        textured_patch_fraction,
        median_textured_srm_var,
        oversmooth_score,
        splice_inconsistency_score,
        bokeh_suppressed,
        signal: DetectionSignal::new("srm_patch_consistency", "forensics", score, 0.26, detail),
    }
}

/// Chromatic R-G / B-G high-pass Bayer residual correlation analyzer.
///
/// Neutral (`0.0`) on grayscale/monochrome images and normal JPEG 4:2:0 camera photos.
pub fn analyze_chromatic_bayer(rgba: &[u8], orig_width: u32, orig_height: u32) -> ChromaticReport {
    let w = orig_width as usize;
    let h = orig_height as usize;
    let expected = match w.checked_mul(h).and_then(|v| v.checked_mul(4)) {
        Some(v) if rgba.len() >= v && w >= 16 && h >= 16 => v,
        _ => {
            return ChromaticReport {
                is_grayscale: true,
                corr_rg_hp: 0.0,
                corr_bg_hp: 0.0,
                corr_diff_rg_bg: 0.0,
                signal: DetectionSignal::new(
                    "chromatic_bayer_residual",
                    "forensics",
                    0.0,
                    0.12,
                    "Frame too small for chromatic Bayer analysis",
                ),
            };
        }
    };
    let _ = expected;

    // Native center crop up to 256x256 so Bayer demosaicing correlations are preserved cleanly.
    let cw = w.min(MAX_WORK_DIM);
    let ch = h.min(MAX_WORK_DIM);
    let x0 = (w - cw) / 2;
    let y0 = (h - ch) / 2;

    let mut r_hp = Vec::with_capacity((cw - 2) * (ch - 2));
    let mut g_hp = Vec::with_capacity((cw - 2) * (ch - 2));
    let mut b_hp = Vec::with_capacity((cw - 2) * (ch - 2));
    let mut chroma_energy = 0.0_f64;

    for y in 1..ch - 1 {
        let rm = (y0 + y - 1) * w * 4;
        let r0 = (y0 + y) * w * 4;
        let rp = (y0 + y + 1) * w * 4;
        for x in 1..cw - 1 {
            let cx = (x0 + x) * 4;
            let lx = cx - 4;
            let rx = cx + 4;

            let rc = f64::from(rgba[r0 + cx]);
            let gc = f64::from(rgba[r0 + cx + 1]);
            let bc = f64::from(rgba[r0 + cx + 2]);
            chroma_energy += (rc - gc).abs() + (bc - gc).abs();

            let hp = |chan: usize| -> f64 {
                let c = f64::from(rgba[r0 + cx + chan]);
                let n = f64::from(rgba[rm + cx + chan]);
                let s = f64::from(rgba[rp + cx + chan]);
                let wp = f64::from(rgba[r0 + lx + chan]);
                let ep = f64::from(rgba[r0 + rx + chan]);
                ((4.0 * c - n - s - wp - ep) * 0.25).clamp(-16.0, 16.0)
            };

            r_hp.push(hp(0));
            g_hp.push(hp(1));
            b_hp.push(hp(2));
        }
    }

    let mean_chroma = chroma_energy / (r_hp.len().max(1) as f64);
    if mean_chroma < 1.5 {
        return ChromaticReport {
            is_grayscale: true,
            corr_rg_hp: 1.0,
            corr_bg_hp: 1.0,
            corr_diff_rg_bg: 0.0,
            signal: DetectionSignal::new(
                "chromatic_bayer_residual",
                "forensics",
                0.0,
                0.12,
                "Grayscale/achromatic frame; chromatic residual neutral",
            ),
        };
    }

    let corr_rg_hp = pearson_corr(&r_hp, &g_hp);
    let corr_bg_hp = pearson_corr(&b_hp, &g_hp);

    let rg_diff: Vec<f64> = r_hp.iter().zip(g_hp.iter()).map(|(&r, &g)| r - g).collect();
    let bg_diff: Vec<f64> = b_hp.iter().zip(g_hp.iter()).map(|(&b, &g)| b - g).collect();
    let corr_diff_rg_bg = pearson_corr(&rg_diff, &bg_diff);

    // Anomalous chromatic physics:
    // 1. Severe channel desynchronization (RGB channels uncorrelated with luminance edges on colored scenes).
    let min_ch_corr = corr_rg_hp.min(corr_bg_hp);
    let desync_score = if var_of(&g_hp) > 1.5 {
        linear_ramp(0.22 - min_ch_corr, 0.0, 0.35)
    } else {
        0.0
    };

    // 2. Extreme anti-correlation in (R-G) vs (B-G) high-pass residuals (impossible under normal Bayer/YCbCr).
    let anti_corr_score = linear_ramp(-0.55 - corr_diff_rg_bg, 0.0, 0.35);

    let score = desync_score.max(anti_corr_score).clamp(0.0, 1.0);
    let detail = format!(
        "corr_rg={corr_rg_hp:.3}, corr_bg={corr_bg_hp:.3}, corr_diff={corr_diff_rg_bg:.3}"
    );

    ChromaticReport {
        is_grayscale: false,
        corr_rg_hp,
        corr_bg_hp,
        corr_diff_rg_bg,
        signal: DetectionSignal::new("chromatic_bayer_residual", "forensics", score, 0.12, detail),
    }
}

// -----------------------------------------------------------------------------
// Internal Helpers: 1D Radix-2 FFT, JPEG Harmonic Mask, Splice vs Bokeh Guard
// -----------------------------------------------------------------------------

fn select_best_roi(rgba: &[u8], w: usize, h: usize, n: usize) -> (usize, usize) {
    let cx = (w - n) / 2;
    let cy = (h - n) / 2;
    let center_var = quick_roi_variance(rgba, w, cx, cy, n);
    if center_var >= 25.0 || (w == n && h == n) {
        return (cx, cy);
    }

    let candidates = [
        (cx, cy),
        (0, 0),
        (w - n, 0),
        (0, h - n),
        (w - n, h - n),
    ];
    let mut best = (cx, cy);
    let mut best_var = center_var;
    for &(x0, y0) in candidates.iter().skip(1) {
        let v = quick_roi_variance(rgba, w, x0, y0, n);
        if v > best_var {
            best_var = v;
            best = (x0, y0);
        }
    }
    best
}

fn quick_roi_variance(rgba: &[u8], w: usize, x0: usize, y0: usize, n: usize) -> f64 {
    let stride = (n / 16).max(1);
    let mut sum = 0.0_f64;
    let mut sum_sq = 0.0_f64;
    let mut cnt = 0usize;
    let mut y = 0usize;
    while y < n {
        let row_off = (y0 + y) * w * 4;
        let mut x = 0usize;
        while x < n {
            let off = row_off + (x0 + x) * 4;
            let lum = 0.299 * f64::from(rgba[off])
                + 0.587 * f64::from(rgba[off + 1])
                + 0.114 * f64::from(rgba[off + 2]);
            sum += lum;
            sum_sq += lum * lum;
            cnt += 1;
            x += stride;
        }
        y += stride;
    }
    if cnt == 0 {
        return 0.0;
    }
    let m = sum / (cnt as f64);
    (sum_sq / (cnt as f64) - m * m).max(0.0)
}

/// In-place iterative Cooley-Tukey Radix-2 FFT (power-of-two `n`).
pub(crate) fn fft_1d(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    debug_assert_eq!(n, im.len());
    debug_assert!(n.is_power_of_two());

    // Bit-reversal permutation
    let mut j = 0usize;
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

    let mut len = 2usize;
    while len <= n {
        let half_len = len / 2;
        let angle = -2.0 * PI / (len as f64);
        let wlen_re = angle.cos();
        let wlen_im = angle.sin();

        let mut i = 0usize;
        while i < n {
            let mut w_re = 1.0_f64;
            let mut w_im = 0.0_f64;
            for k in 0..half_len {
                let u_re = re[i + k];
                let u_im = im[i + k];
                let v_re = re[i + k + half_len] * w_re - im[i + k + half_len] * w_im;
                let v_im = re[i + k + half_len] * w_im + im[i + k + half_len] * w_re;
                re[i + k] = u_re + v_re;
                im[i + k] = u_im + v_im;
                re[i + k + half_len] = u_re - v_re;
                im[i + k + half_len] = u_im - v_im;

                let next_re = w_re * wlen_re - w_im * wlen_im;
                let next_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_re;
                w_im = next_im;
            }
            i += len;
        }
        len <<= 1;
    }
}

/// Returns `true` if centered frequency offset `(au, av)` lies on or adjacent (`+-1` bin)
/// to an 8x8 JPEG block harmonic (`N/8`, `N/4`, `3N/8`) grid intersection or axis harmonic.
fn is_jpeg_8x8_harmonic(au: usize, av: usize, step: usize, half: usize) -> bool {
    if step < 4 {
        return false;
    }
    let is_jpeg_coord = |c: usize| -> bool {
        let h1 = step;
        let h2 = step * 2;
        let h3 = step * 3;
        c <= 1
            || c.abs_diff(h1) <= 1
            || c.abs_diff(h2) <= 1
            || (h3 < half && c.abs_diff(h3) <= 1)
    };
    // Mask axial harmonics (N/8, N/4, 3N/8 along either axis) AND their 2D cross-grid points,
    // while keeping non-harmonic bins and Nyquist checkerboard test cleanly accessible.
    let u_harm = au > 1 && is_jpeg_coord(au);
    let v_harm = av > 1 && is_jpeg_coord(av);
    (u_harm && is_jpeg_coord(av)) || (v_harm && is_jpeg_coord(au))
}

fn measure_jpeg_blockiness(log_power: &[f64], n: usize, half: usize, step: usize) -> f64 {
    if step < 4 {
        return 0.0;
    }
    let mut excess_sum = 0.0_f64;
    let mut cnt = 0usize;
    for k in [1usize, 2, 3] {
        let f = k * step;
        if f + 2 >= half {
            continue;
        }
        // Horizontal axis harmonic (half, half + f) vs neighbor bins (half, half + f +- 2)
        let ph = log_power[half * n + (half + f)];
        let nh = 0.5 * (log_power[half * n + (half + f - 2)] + log_power[half * n + (half + f + 2)]);
        excess_sum += (ph - nh).max(0.0);

        // Vertical axis harmonic (half + f, half) vs neighbor bins
        let pv = log_power[(half + f) * n + half];
        let nv = 0.5 * (log_power[(half + f - 2) * n + half] + log_power[(half + f + 2) * n + half]);
        excess_sum += (pv - nv).max(0.0);
        cnt += 2;
    }
    if cnt == 0 {
        0.0
    } else {
        excess_sum / (cnt as f64)
    }
}

/// Measures odd `N/16` harmonic excess (`3N/16`, `5N/16`, `7N/16` axial symmetric + 2D diagonal
/// cross-grid points at `N/16`, `3N/16`, `5N/16`, `7N/16`) produced by 16x16 autoregressive
/// VQ-VAE / Patch-Tokenizer grids (e.g. DeepSeek Janus-Pro).
///
/// Completely disjoint from 8x8 JPEG harmonics (`2N/16`, `4N/16`, `6N/16`) and requires 2D X/Y
/// symmetry so 1D real-world edges or UI bars never false-positive.
fn measure_vqvae_16x16_excess(log_power: &[f64], n: usize, half: usize, step8: usize) -> f64 {
    let step16 = step8 / 2;
    if step16 < 4 {
        return 0.0;
    }

    // 1. Symmetric horizontal & vertical axial excess at odd high-freq 16x16 harmonics (3, 5, 7) * N/16.
    let mut h_sum = 0.0_f64;
    let mut v_sum = 0.0_f64;
    let mut ax_cnt = 0usize;
    for k in [3usize, 5, 7] {
        let f = k * step16;
        if f < 4 || f + 2 >= half {
            continue;
        }
        let ph = log_power[half * n + (half + f)];
        let nh = 0.5 * (log_power[half * n + (half + f - 2)] + log_power[half * n + (half + f + 2)]);
        h_sum += (ph - nh).max(0.0);

        let pv = log_power[(half + f) * n + half];
        let nv = 0.5 * (log_power[(half + f - 2) * n + half] + log_power[(half + f + 2) * n + half]);
        v_sum += (pv - nv).max(0.0);
        ax_cnt += 1;
    }
    let sym_axial = if ax_cnt > 0 {
        (h_sum / (ax_cnt as f64)).min(v_sum / (ax_cnt as f64))
    } else {
        0.0
    };

    // 2. 2D diagonal cross-grid excess at (+-f, +-f) for odd multiples (1, 3, 5, 7) * N/16.
    let mut diag_sum = 0.0_f64;
    let mut diag_cnt = 0usize;
    for k in [1usize, 3, 5, 7] {
        let f = k * step16;
        if f < 4 || f + 2 >= half {
            continue;
        }
        let p_pp = log_power[(half + f) * n + (half + f)];
        let n_pp = 0.25
            * (log_power[(half + f - 2) * n + (half + f)]
                + log_power[(half + f + 2) * n + (half + f)]
                + log_power[(half + f) * n + (half + f - 2)]
                + log_power[(half + f) * n + (half + f + 2)]);
        let p_pm = log_power[(half + f) * n + (half - f)];
        let n_pm = 0.25
            * (log_power[(half + f - 2) * n + (half - f)]
                + log_power[(half + f + 2) * n + (half - f)]
                + log_power[(half + f) * n + (half - f - 2)]
                + log_power[(half + f) * n + (half - f + 2)]);
        diag_sum += 0.5 * ((p_pp - n_pp).max(0.0) + (p_pm - n_pm).max(0.0));
        diag_cnt += 1;
    }
    let diag_mean = if diag_cnt > 0 {
        diag_sum / (diag_cnt as f64)
    } else {
        0.0
    };

    sym_axial.max(diag_mean)
}

/// Detects an abrupt localized 15-25% patch-variance anomaly (face-swap / inpainting) on the 8x8
/// SRM patch grid while explicitly suppressing smooth radial optical bokeh falloff.
fn detect_localized_patch_splice(
    log_v: &[[f64; 8]; 8],
    flat_pixel_fraction: f64,
) -> (f64, bool) {
    // Skip predominantly flat UI/graphics where solid regions vs text bars create artificial steps.
    if flat_pixel_fraction > 0.50 {
        return (0.0, false);
    }

    // Flatten 64 patch log-variances and run exact 1D threshold search over candidate splits
    // that produce a localized minority cluster S of size 6..=22 (~9%..34%).
    let mut vals = Vec::with_capacity(64);
    for row in log_v {
        vals.extend_from_slice(row);
    }
    vals.sort_by(|a, b| a.total_cmp(b));

    let global_spread = vals[63] - vals[0];
    if global_spread < 1.1 {
        return (0.0, false);
    }

    // Radial profile of log_v across 3 concentric rings (inner, mid, outer) + Pearson correlation
    // with radius from center (authentic optical & portrait bokeh decays smoothly outward!).
    let mut radii = Vec::with_capacity(64);
    let mut flat_log_v = Vec::with_capacity(64);
    let mut ring_sum = [0.0_f64; 3];
    let mut ring_cnt = [0usize; 3];
    for (r, row) in log_v.iter().enumerate() {
        for (c, &v) in row.iter().enumerate() {
            let dr = (r as f64) - 3.5;
            let dc = (c as f64) - 3.5;
            let rad = (dr * dr + dc * dc).sqrt();
            radii.push(rad);
            flat_log_v.push(v);
            let ring = if rad < 1.9 {
                0
            } else if rad < 3.1 {
                1
            } else {
                2
            };
            ring_sum[ring] += v;
            ring_cnt[ring] += 1;
        }
    }
    let radial_corr = pearson_corr(&radii, &flat_log_v);
    let ring_inner = ring_sum[0] / (ring_cnt[0].max(1) as f64);
    let ring_mid = ring_sum[1] / (ring_cnt[1].max(1) as f64);
    let ring_outer = ring_sum[2] / (ring_cnt[2].max(1) as f64);
    let ring_span = ring_inner - ring_outer;
    let smooth_3ring_bokeh_decay = ring_span > 0.6
        && (ring_inner - ring_mid) > 0.15 * ring_span
        && (ring_mid - ring_outer) > 0.15 * ring_span;

    let mut best_score = 0.0_f64;
    let mut any_bokeh_suppressed = false;

    // Test both low-outlier minority (smooth AI face pasted on real noisy background)
    // and high-outlier minority (noisier/sharper splice pasted on calmer background).
    for is_low_minority in [true, false] {
        let mut best_candidate_metric = 0.0_f64;
        let mut best_mask = [[false; 8]; 8];
        let mut best_gap = 0.0_f64;
        let mut best_sharpness = 0.0_f64;
        let mut best_conn_ratio = 0.0_f64;
        let mut best_size = 0usize;

        for k in 6..=22 {
            let thresh = if is_low_minority {
                0.5 * (vals[k - 1] + vals[k])
            } else {
                0.5 * (vals[64 - k - 1] + vals[64 - k])
            };

            let mut mask = [[false; 8]; 8];
            let mut s_cnt = 0usize;
            let mut s_sum = 0.0_f64;
            let mut b_sum = 0.0_f64;

            for r in 0..8 {
                for c in 0..8 {
                    let in_s = if is_low_minority {
                        log_v[r][c] <= thresh
                    } else {
                        log_v[r][c] >= thresh
                    };
                    mask[r][c] = in_s;
                    if in_s {
                        s_cnt += 1;
                        s_sum += log_v[r][c];
                    } else {
                        b_sum += log_v[r][c];
                    }
                }
            }
            if !(6..=22).contains(&s_cnt) {
                continue;
            }
            let b_cnt = 64 - s_cnt;
            let s_mean = s_sum / (s_cnt as f64);
            let b_mean = b_sum / (b_cnt as f64);
            let gap = (s_mean - b_mean).abs();
            if gap < 1.05 {
                continue;
            }

            let largest_comp = largest_4_connected_component(&mask);
            let conn_ratio = (largest_comp as f64) / (s_cnt as f64);
            if conn_ratio < 0.70 {
                continue;
            }

            // Compute boundary-vs-internal step sharpness on the 8x8 grid.
            let mut cross_sum = 0.0_f64;
            let mut cross_cnt = 0usize;
            let mut int_s_sum = 0.0_f64;
            let mut int_s_cnt = 0usize;
            let mut int_b_sum = 0.0_f64;
            let mut int_b_cnt = 0usize;

            for r in 0..8 {
                for c in 0..8 {
                    let v = log_v[r][c];
                    let m = mask[r][c];
                    if r + 1 < 8 {
                        let d = (v - log_v[r + 1][c]).abs();
                        if m != mask[r + 1][c] {
                            cross_sum += d;
                            cross_cnt += 1;
                        } else if m {
                            int_s_sum += d;
                            int_s_cnt += 1;
                        } else {
                            int_b_sum += d;
                            int_b_cnt += 1;
                        }
                    }
                    if c + 1 < 8 {
                        let d = (v - log_v[r][c + 1]).abs();
                        if m != mask[r][c + 1] {
                            cross_sum += d;
                            cross_cnt += 1;
                        } else if m {
                            int_s_sum += d;
                            int_s_cnt += 1;
                        } else {
                            int_b_sum += d;
                            int_b_cnt += 1;
                        }
                    }
                }
            }
            if cross_cnt == 0 {
                continue;
            }
            let mean_cross = cross_sum / (cross_cnt as f64);
            let mean_int_s = if int_s_cnt > 0 {
                int_s_sum / (int_s_cnt as f64)
            } else {
                0.0
            };
            let mean_int_b = if int_b_cnt > 0 {
                int_b_sum / (int_b_cnt as f64)
            } else {
                0.0
            };
            let sharpness = mean_cross / (0.5 * (mean_int_s + mean_int_b) + 0.08);
            let metric = gap * sharpness * conn_ratio;

            if metric > best_candidate_metric {
                best_candidate_metric = metric;
                best_mask = mask;
                best_gap = gap;
                best_sharpness = sharpness;
                best_conn_ratio = conn_ratio;
                best_size = s_cnt;
            }
        }

        if best_size == 0 {
            continue;
        }

        // Optical Bokeh Guard:
        // In authentic optical / smartphone portrait bokeh, the higher-variance cluster S is
        // centered (smaller mean radius than background B), log_v correlates strongly negatively
        // with radius (radial_corr < -0.55), AND the 3 concentric rings decay smoothly outward
        // (inner > mid > outer with mid genuinely intermediate, unlike an abrupt cut-and-paste!).
        if !is_low_minority {
            let mut s_rad_sum = 0.0_f64;
            let mut b_rad_sum = 0.0_f64;
            for (r, row) in best_mask.iter().enumerate() {
                for (c, &in_s) in row.iter().enumerate() {
                    let dr = (r as f64) - 3.5;
                    let dc = (c as f64) - 3.5;
                    let rad = (dr * dr + dc * dc).sqrt();
                    if in_s {
                        s_rad_sum += rad;
                    } else {
                        b_rad_sum += rad;
                    }
                }
            }
            let s_mean_rad = s_rad_sum / (best_size as f64);
            let b_mean_rad = b_rad_sum / ((64 - best_size) as f64);

            let looks_like_radial_bokeh = s_mean_rad < b_mean_rad - 0.50
                && radial_corr < -0.55
                && smooth_3ring_bokeh_decay;

            if looks_like_radial_bokeh {
                any_bokeh_suppressed = true;
                continue;
            }
        }

        // Score requires BOTH a substantial variance gap (>= 1.05 log-units)
        // AND an abrupt boundary cliff (sharpness >= 2.15) on a spatially compact region.
        let gap_s = linear_ramp(best_gap, 1.05, 2.25);
        let sharp_s = linear_ramp(best_sharpness, 2.15, 4.20);
        let conn_s = linear_ramp(best_conn_ratio, 0.70, 0.95);
        let cand_score = if sharp_s > 0.0 && gap_s > 0.0 {
            (0.45 * gap_s + 0.45 * sharp_s + 0.10 * conn_s).clamp(0.0, 1.0)
        } else {
            0.0
        };
        if cand_score > best_score {
            best_score = cand_score;
        }
    }

    (best_score, any_bokeh_suppressed)
}

fn largest_4_connected_component(mask: &[[bool; 8]; 8]) -> usize {
    let mut visited = [[false; 8]; 8];
    let mut best = 0usize;
    let mut queue = VecDeque::with_capacity(64);

    for r in 0..8 {
        for c in 0..8 {
            if !mask[r][c] || visited[r][c] {
                continue;
            }
            visited[r][c] = true;
            queue.push_back((r, c));
            let mut size = 0usize;
            while let Some((cr, cc)) = queue.pop_front() {
                size += 1;
                let neighbors = [
                    (cr.wrapping_sub(1), cc),
                    (cr + 1, cc),
                    (cr, cc.wrapping_sub(1)),
                    (cr, cc + 1),
                ];
                for (nr, nc) in neighbors {
                    if nr < 8 && nc < 8 && mask[nr][nc] && !visited[nr][nc] {
                        visited[nr][nc] = true;
                        queue.push_back((nr, nc));
                    }
                }
            }
            if size > best {
                best = size;
            }
        }
    }
    best
}

fn pearson_corr(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len().min(b.len());
    if n < 4 {
        return 0.0;
    }
    let nf = n as f64;
    let ma = a[..n].iter().sum::<f64>() / nf;
    let mb = b[..n].iter().sum::<f64>() / nf;
    let mut cov = 0.0_f64;
    let mut va = 0.0_f64;
    let mut vb = 0.0_f64;
    for i in 0..n {
        let da = a[i] - ma;
        let db = b[i] - mb;
        cov += da * db;
        va += da * da;
        vb += db * db;
    }
    let denom = (va * vb).sqrt();
    if denom < 1e-12 {
        0.0
    } else {
        (cov / denom).clamp(-1.0, 1.0)
    }
}

fn var_of(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let n = vals.len() as f64;
    let mean = vals.iter().sum::<f64>() / n;
    vals.iter().map(|&v| (v - mean) * (v - mean)).sum::<f64>() / n
}
