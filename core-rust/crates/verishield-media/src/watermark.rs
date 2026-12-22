//! Offline 2-level 2D Haar DWT, 8x8 block DCT-II mid-frequency anomaly, and LSB plane analyzers.

use std::f64::consts::PI;

use verishield_core::DetectionSignal;

/// Maximum working dimension for fast `<15ms` mobile/desktop frame analysis.
pub(crate) const MAX_WORK_DIM: usize = 256;

/// Extracted working grayscale luminance plane (BT.601) plus original dimensions.
#[derive(Debug, Clone)]
pub(crate) struct WorkingLuma {
    pub luma: Vec<f64>,
    pub width: usize,
    pub height: usize,
}

/// Converts RGBA pixels into a BT.601 grayscale luminance plane (`Y = 0.299R + 0.587G + 0.114B`).
///
/// Frames up to `256x256` are kept at exact 1:1 native pixel resolution; larger frames are
/// box-averaged down to `<= 256` (rounded to a multiple of 8) for bounded latency.
pub(crate) fn extract_working_luma(rgba: &[u8], width: u32, height: u32) -> Option<WorkingLuma> {
    let w = width as usize;
    let h = height as usize;
    if w < 16 || h < 16 {
        return None;
    }
    let expected_len = w.checked_mul(h)?.checked_mul(4)?;
    if rgba.len() < expected_len {
        return None;
    }

    if w <= MAX_WORK_DIM && h <= MAX_WORK_DIM {
        let mut luma = Vec::with_capacity(w * h);
        let (pixels, _) = rgba[..expected_len].as_chunks::<4>();
        for &[r, g, b, _] in pixels {
            let y = 0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b);
            luma.push(y);
        }
        return Some(WorkingLuma {
            luma,
            width: w,
            height: h,
        });
    }

    let scale = (MAX_WORK_DIM as f64) / (w.max(h) as f64);
    let out_w = (((w as f64) * scale).floor() as usize).clamp(16, MAX_WORK_DIM) & !7;
    let out_h = (((h as f64) * scale).floor() as usize).clamp(16, MAX_WORK_DIM) & !7;
    let out_w = out_w.max(16);
    let out_h = out_h.max(16);

    let mut luma = vec![0.0_f64; out_w * out_h];
    for oy in 0..out_h {
        let y0 = (oy * h) / out_h;
        let y1 = (((oy + 1) * h) / out_h).max(y0 + 1).min(h);
        for ox in 0..out_w {
            let x0 = (ox * w) / out_w;
            let x1 = (((ox + 1) * w) / out_w).max(x0 + 1).min(w);
            let mut sum = 0.0_f64;
            let mut count = 0usize;
            for sy in y0..y1 {
                let row_off = sy * w * 4;
                for sx in x0..x1 {
                    let off = row_off + sx * 4;
                    sum += 0.299 * f64::from(rgba[off])
                        + 0.587 * f64::from(rgba[off + 1])
                        + 0.114 * f64::from(rgba[off + 2]);
                    count += 1;
                }
            }
            luma[oy * out_w + ox] = sum / (count as f64);
        }
    }

    Some(WorkingLuma {
        luma,
        width: out_w,
        height: out_h,
    })
}

/// Extracts a native 1:1 (un-resampled) center BT.601 luminance crop capped at `256x256`.
/// Preserves true pixel-level CMOS sensor noise and 8x8 JPEG block grids on high-res frames.
pub(crate) fn extract_native_center_luma(
    rgba: &[u8],
    width: u32,
    height: u32,
) -> Option<WorkingLuma> {
    let w = width as usize;
    let h = height as usize;
    if w < 16 || h < 16 {
        return None;
    }
    let expected_len = w.checked_mul(h)?.checked_mul(4)?;
    if rgba.len() < expected_len {
        return None;
    }
    let cw = w.min(MAX_WORK_DIM);
    let ch = h.min(MAX_WORK_DIM);
    let x0 = (w - cw) / 2;
    let y0 = (h - ch) / 2;
    let mut luma = Vec::with_capacity(cw * ch);
    for y in 0..ch {
        let row_off = (y0 + y) * w * 4;
        for x in 0..cw {
            let off = row_off + (x0 + x) * 4;
            luma.push(
                0.299 * f64::from(rgba[off])
                    + 0.587 * f64::from(rgba[off + 1])
                    + 0.114 * f64::from(rgba[off + 2]),
            );
        }
    }
    Some(WorkingLuma {
        luma,
        width: cw,
        height: ch,
    })
}

/// Metrics produced by 2-level 2D Haar DWT invisible watermark analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct DwtReport {
    pub r_hf_level1: f64,
    pub rho_diag_level1: f64,
    pub rho_diag_level2: f64,
    pub mid_band_ratio: f64,
    pub hh1_excess_kurtosis: f64,
    pub hh2_excess_kurtosis: f64,
    pub max_periodic_autocorr: f64,
    pub signal: DetectionSignal,
}

/// Metrics produced by 8x8 DCT-II mid-frequency and LSB plane analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct DctLsbReport {
    pub dct_gamma_high_mid: f64,
    pub dct_gamma_mid_low: f64,
    pub dct_max_coherent_bias: f64,
    pub dct_max_isolated_spike: f64,
    pub lsb_entropy_bits: f64,
    pub lsb_max_autocorr: f64,
    pub lsb_pov_staircase_ratio: f64,
    pub signal: DetectionSignal,
}

/// Runs 2-level 2D Haar DWT analysis on grayscale luminance (`w >= 16, h >= 16`).
pub fn analyze_haar_dwt(luma: &[f64], width: usize, height: usize) -> DwtReport {
    if width < 16 || height < 16 || luma.len() < width * height {
        return DwtReport {
            r_hf_level1: 0.0,
            rho_diag_level1: 0.0,
            rho_diag_level2: 0.0,
            mid_band_ratio: 0.0,
            hh1_excess_kurtosis: 0.0,
            hh2_excess_kurtosis: 0.0,
            max_periodic_autocorr: 0.0,
            signal: DetectionSignal::new(
                "haar_dwt_watermark",
                "watermark",
                0.0,
                0.28,
                "Frame too small for 2-level 2D Haar DWT",
            ),
        };
    }

    let (ll1, lh1, hl1, hh1, w1, h1) = haar_dwt_level(luma, width, height);
    let (_ll2, lh2, hl2, hh2, w2, h2) = haar_dwt_level(&ll1, w1, h1);

    let e_ll1 = mean_sq(&ll1);
    let e_lh1 = mean_sq(&lh1);
    let e_hl1 = mean_sq(&hl1);
    let e_hh1 = mean_sq(&hh1);

    let e_lh2 = mean_sq(&lh2);
    let e_hl2 = mean_sq(&hl2);
    let e_hh2 = mean_sq(&hh2);

    let eps = 1e-9;
    let r_hf_level1 = (e_lh1 + e_hl1 + e_hh1) / (e_ll1 + e_lh1 + e_hl1 + e_hh1 + eps);
    let rho_diag_level1 = e_hh1 / (0.5 * (e_lh1 + e_hl1) + eps);
    let rho_diag_level2 = e_hh2 / (0.5 * (e_lh2 + e_hl2) + eps);
    let mid_band_ratio = e_hh2 / (e_hh1 + e_hh2 + eps);

    let hh1_excess_kurtosis = excess_kurtosis(&hh1);
    let hh2_excess_kurtosis = excess_kurtosis(&hh2);

    // Periodic diagonal & non-JPEG-lag autocorrelation strictly on diagonal high-pass HH1 and HH2.
    // Smooth optical bokeh and natural gradients carry coherent waves in LH2/HL2, whereas HH1/HH2
    // annihilate smooth 1D gradients and expose periodic DWT/SynthID watermark carriers cleanly.
    // Requiring dense non-zero subband coverage (>= 30%) and non-extreme kurtosis (< 20.0) prevents
    // sparse UI text-glyph corners on flat backgrounds from triggering periodic watermark detection.
    // JPEG 8x8 harmonics fall at L1 lags divisible by 4 and L2 lags divisible by 2, so those are excluded.
    let hh1_active = active_fraction(&hh1, 0.25);
    let hh2_active = active_fraction(&hh2, 0.25);
    let mut max_ac_l1 = 0.0_f64;
    if e_hh1 > 0.35 && rho_diag_level1 > 0.10 && hh1_active >= 0.30 && hh1_excess_kurtosis < 20.0 {
        const L1_LAGS: &[(isize, isize)] = &[
            (2, 2),
            (3, 3),
            (5, 5),
            (6, 6),
            (2, -2),
            (3, -3),
            (3, 0),
            (0, 3),
            (5, 0),
            (0, 5),
            (6, 0),
            (0, 6),
        ];
        for &(dx, dy) in L1_LAGS {
            max_ac_l1 = max_ac_l1.max(subband_autocorr(&hh1, w1, h1, dx, dy).abs());
        }
    }
    let mut max_ac_l2 = 0.0_f64;
    if e_hh2 > 0.35 && rho_diag_level2 > 0.12 && hh2_active >= 0.30 && hh2_excess_kurtosis < 20.0 {
        const L2_HH_LAGS: &[(isize, isize)] = &[
            (3, 3),
            (3, -3),
            (5, 5),
            (3, 0),
            (0, 3),
            (5, 0),
            (0, 5),
        ];
        for &(dx, dy) in L2_HH_LAGS {
            max_ac_l2 = max_ac_l2.max(subband_autocorr(&hh2, w2, h2, dx, dy).abs());
        }
    }
    let max_autocorr = max_ac_l1.max(max_ac_l2);

    // 1. Periodic diagonal/mid-band watermark carrier score (single-scale + multi-scale SynthID coherence).
    let periodic_score = linear_ramp(max_autocorr, 0.28, 0.56);
    let multiscale_periodic_score = if max_ac_l1 >= 0.18 && max_ac_l2 >= 0.18 {
        linear_ramp(0.5 * (max_ac_l1 + max_ac_l2), 0.18, 0.38)
    } else {
        0.0
    };

    // 2. Diagonal energy excess above physical isotropic white-noise ceiling (~1.0).
    let diag_excess_l1 = if e_hh1 > 0.80 {
        linear_ramp(rho_diag_level1, 1.25, 1.95)
    } else {
        0.0
    };
    let diag_excess_l2 = if e_hh2 > 0.80 {
        linear_ramp(rho_diag_level2, 1.20, 1.90)
    } else {
        0.0
    };
    let diag_excess_score = diag_excess_l1.max(diag_excess_l2);

    // 3. Dense SynthID-class mid-band spread-spectrum / bipolar watermark signature:
    //    Elevated Level-2 HH energy relative to both HH1 (excludes pixel-level white noise)
    //    and LH2/HL2 (excludes natural & JPEG images), paired with low/Gaussianized HH2 kurtosis.
    let midband_wm_score = if e_hh2 > 1.00
        && mid_band_ratio > 0.57
        && rho_diag_level2 > 0.74
        && hh2_active >= 0.35
    {
        let ratio_s = linear_ramp(mid_band_ratio, 0.57, 0.75);
        let diag_s = linear_ramp(rho_diag_level2, 0.74, 1.12);
        let kurt_s = linear_ramp(1.4 - hh2_excess_kurtosis, 0.0, 1.6);
        (0.40 * ratio_s + 0.35 * diag_s + 0.25 * kurt_s).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let score = periodic_score
        .max(multiscale_periodic_score)
        .max(diag_excess_score)
        .max(midband_wm_score)
        .clamp(0.0, 1.0);

    let detail = format!(
        "rho_diag1={rho_diag_level1:.3}, rho_diag2={rho_diag_level2:.3}, mid_ratio={mid_band_ratio:.3}, kurt_hh2={hh2_excess_kurtosis:.2}, autocorr={max_autocorr:.3}"
    );

    DwtReport {
        r_hf_level1,
        rho_diag_level1,
        rho_diag_level2,
        mid_band_ratio,
        hh1_excess_kurtosis,
        hh2_excess_kurtosis,
        max_periodic_autocorr: max_autocorr,
        signal: DetectionSignal::new("haar_dwt_watermark", "watermark", score, 0.28, detail),
    }
}

/// Runs 8x8 block DCT-II mid-frequency anomaly analysis and LSB plane steganography analysis.
pub fn analyze_dct_and_lsb(
    rgba: &[u8],
    orig_width: u32,
    orig_height: u32,
    luma: &[f64],
    work_width: usize,
    work_height: usize,
) -> DctLsbReport {
    let (gamma_hm, gamma_ml, max_bias, max_spike, dct_score) =
        analyze_dct_8x8(luma, work_width, work_height);
    let (lsb_entropy, lsb_autocorr, pov_stair, lsb_score) =
        analyze_lsb_plane(rgba, orig_width as usize, orig_height as usize);

    let combined = dct_score.max(lsb_score).clamp(0.0, 1.0);
    let detail = format!(
        "dct_bias={max_bias:.3}, dct_spike={max_spike:.2}, lsb_H={lsb_entropy:.3}, lsb_ac={lsb_autocorr:.3}, pov_stair={pov_stair:.3}"
    );

    DctLsbReport {
        dct_gamma_high_mid: gamma_hm,
        dct_gamma_mid_low: gamma_ml,
        dct_max_coherent_bias: max_bias,
        dct_max_isolated_spike: max_spike,
        lsb_entropy_bits: lsb_entropy,
        lsb_max_autocorr: lsb_autocorr,
        lsb_pov_staircase_ratio: pov_stair,
        signal: DetectionSignal::new("dct_lsb_watermark", "watermark", combined, 0.22, detail),
    }
}

fn haar_dwt_level(
    img: &[f64],
    w: usize,
    h: usize,
) -> (Vec<f64>, Vec<f64>, Vec<f64>, Vec<f64>, usize, usize) {
    let w2 = w / 2;
    let h2 = h / 2;
    let n = w2 * h2;
    let mut ll = Vec::with_capacity(n);
    let mut lh = Vec::with_capacity(n);
    let mut hl = Vec::with_capacity(n);
    let mut hh = Vec::with_capacity(n);

    for i in 0..h2 {
        let r0 = (2 * i) * w;
        let r1 = (2 * i + 1) * w;
        for j in 0..w2 {
            let c0 = 2 * j;
            let c1 = c0 + 1;
            let a = img[r0 + c0];
            let b = img[r0 + c1];
            let c = img[r1 + c0];
            let d = img[r1 + c1];
            ll.push(0.5 * (a + b + c + d));
            lh.push(0.5 * (a + b - c - d));
            hl.push(0.5 * (a - b + c - d));
            hh.push(0.5 * (a - b - c + d));
        }
    }

    (ll, lh, hl, hh, w2, h2)
}

fn mean_sq(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let sum: f64 = vals.iter().map(|&v| v * v).sum();
    sum / (vals.len() as f64)
}

fn active_fraction(vals: &[f64], min_abs: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let active = vals.iter().filter(|&&v| v.abs() > min_abs).count();
    (active as f64) / (vals.len() as f64)
}

fn excess_kurtosis(vals: &[f64]) -> f64 {
    if vals.len() < 8 {
        return 0.0;
    }
    let n = vals.len() as f64;
    let mean = vals.iter().sum::<f64>() / n;
    let mut m2 = 0.0_f64;
    let mut m4 = 0.0_f64;
    for &v in vals {
        let d = v - mean;
        let d2 = d * d;
        m2 += d2;
        m4 += d2 * d2;
    }
    m2 /= n;
    m4 /= n;
    if m2 < 1e-10 {
        return 0.0;
    }
    (m4 / (m2 * m2)) - 3.0
}

fn subband_autocorr(sub: &[f64], w: usize, h: usize, dx: isize, dy: isize) -> f64 {
    let x_start = if dx < 0 { (-dx) as usize } else { 0 };
    let x_end = if dx > 0 {
        w.saturating_sub(dx as usize)
    } else {
        w
    };
    let y_start = if dy < 0 { (-dy) as usize } else { 0 };
    let y_end = if dy > 0 {
        h.saturating_sub(dy as usize)
    } else {
        h
    };
    if x_start >= x_end || y_start >= y_end {
        return 0.0;
    }

    let mut count = 0usize;
    let mut sum_a = 0.0_f64;
    let mut sum_b = 0.0_f64;
    for y in y_start..y_end {
        let y2 = (y as isize + dy) as usize;
        for x in x_start..x_end {
            let x2 = (x as isize + dx) as usize;
            sum_a += sub[y * w + x];
            sum_b += sub[y2 * w + x2];
            count += 1;
        }
    }
    if count < 16 {
        return 0.0;
    }
    let mean_a = sum_a / (count as f64);
    let mean_b = sum_b / (count as f64);

    let mut cov = 0.0_f64;
    let mut var_a = 0.0_f64;
    let mut var_b = 0.0_f64;
    for y in y_start..y_end {
        let y2 = (y as isize + dy) as usize;
        for x in x_start..x_end {
            let x2 = (x as isize + dx) as usize;
            let da = sub[y * w + x] - mean_a;
            let db = sub[y2 * w + x2] - mean_b;
            cov += da * db;
            var_a += da * da;
            var_b += db * db;
        }
    }
    let denom = (var_a * var_b).sqrt();
    if denom < 1e-9 {
        0.0
    } else {
        (cov / denom).clamp(-1.0, 1.0)
    }
}

fn analyze_dct_8x8(luma: &[f64], w: usize, h: usize) -> (f64, f64, f64, f64, f64) {
    let bx = w / 8;
    let by = h / 8;
    let n_blocks = bx * by;
    if n_blocks < 16 {
        return (0.0, 0.0, 0.0, 0.0, 0.0);
    }

    // Precompute orthonormal 1D 8-point DCT-II basis matrix C[u][x].
    let mut cos_mat = [[0.0_f64; 8]; 8];
    for (u, row) in cos_mat.iter_mut().enumerate() {
        let alpha = if u == 0 {
            (1.0_f64 / 8.0_f64).sqrt()
        } else {
            (2.0_f64 / 8.0_f64).sqrt()
        };
        for (x, cell) in row.iter_mut().enumerate() {
            *cell = alpha * (((2 * x + 1) as f64) * (u as f64) * PI / 16.0).cos();
        }
    }

    let mut sum_val = [[0.0_f64; 8]; 8];
    let mut sum_sq = [[0.0_f64; 8]; 8];
    let mut temp = [[0.0_f64; 8]; 8];

    for by_i in 0..by {
        let y0 = by_i * 8;
        for bx_i in 0..bx {
            let x0 = bx_i * 8;
            // Row-wise 1D DCT
            for (r, temp_row) in temp.iter_mut().enumerate() {
                let row_off = (y0 + r) * w + x0;
                for (v, slot) in temp_row.iter_mut().enumerate() {
                    let mut acc = 0.0_f64;
                    for (c, &cos_vc) in cos_mat[v].iter().enumerate() {
                        acc += (luma[row_off + c] - 128.0) * cos_vc;
                    }
                    *slot = acc;
                }
            }
            // Column-wise 1D DCT
            for u in 0..8 {
                for v in 0..8 {
                    let mut acc = 0.0_f64;
                    for r in 0..8 {
                        acc += cos_mat[u][r] * temp[r][v];
                    }
                    sum_val[u][v] += acc;
                    sum_sq[u][v] += acc * acc;
                }
            }
        }
    }

    let nb = n_blocks as f64;
    let mut energy = [[0.0_f64; 8]; 8];
    let mut mean = [[0.0_f64; 8]; 8];
    let mut low_sum = 0.0_f64;
    let mut low_cnt = 0usize;
    let mut mid_sum = 0.0_f64;
    let mut mid_cnt = 0usize;
    let mut high_sum = 0.0_f64;
    let mut high_cnt = 0usize;

    for u in 0..8 {
        for v in 0..8 {
            energy[u][v] = sum_sq[u][v] / nb;
            mean[u][v] = sum_val[u][v] / nb;
            let k = u + v;
            if (1..=4).contains(&k) {
                low_sum += energy[u][v];
                low_cnt += 1;
            } else if (5..=8).contains(&k) {
                mid_sum += energy[u][v];
                mid_cnt += 1;
            } else if (9..=14).contains(&k) {
                high_sum += energy[u][v];
                high_cnt += 1;
            }
        }
    }

    let e_low = low_sum / (low_cnt as f64);
    let e_mid = mid_sum / (mid_cnt as f64);
    let e_high = high_sum / (high_cnt as f64);
    let eps = 1e-9;
    let gamma_hm = e_high / (e_mid + eps);
    let gamma_ml = e_mid / (e_low + eps);

    // 1. Coherent block-mean bias across interior mid-band AC bins (5 <= u+v <= 8, u>=1, v>=1).
    //    Symmetric JPEG quantization preserves zero mean; additive/phase-locked DCT watermarks
    //    create single-bin or multi-bin coherent bias (including subtle multi-bin SynthID-class watermarks).
    let mut max_bias = 0.0_f64;
    let mut interior_mid_energies = Vec::with_capacity(20);
    let mut mid_biases = Vec::with_capacity(20);
    for u in 1..8 {
        for v in 1..8 {
            let k = u + v;
            if (5..=8).contains(&k) {
                let e = energy[u][v];
                interior_mid_energies.push((u, v, e));
                if e > 4.0 {
                    let b = mean[u][v].abs() / (e + 1.0).sqrt();
                    mid_biases.push(b);
                    if e > 6.0 && b > max_bias {
                        max_bias = b;
                    }
                }
            }
        }
    }

    // 2. Isolated mid-band frequency spike relative to same-diagonal interior neighbors.
    //    JPEG quantization matrices decay smoothly along u+v; fixed-pair DCT watermarks spike isolated bins.
    let mut max_spike = 0.0_f64;
    for &(u, v, e) in &interior_mid_energies {
        if e < 12.0 {
            continue;
        }
        let target_k = u + v;
        let mut peers: Vec<f64> = interior_mid_energies
            .iter()
            .filter(|&&(pu, pv, _)| (pu != u || pv != v) && (pu + pv) == target_k)
            .map(|&(_, _, pe)| pe)
            .collect();
        if peers.len() >= 3 {
            peers.sort_by(|a, b| a.total_cmp(b));
            let med = peers[peers.len() / 2];
            let ratio = e / (med + 1.5);
            if ratio > max_spike {
                max_spike = ratio;
            }
        }
    }

    // 3. Multi-bin subtle mid-band coherent bias (top-4 mean across interior mid-band AC bins).
    let multibin_bias_score = if n_blocks >= 64 && mid_biases.len() >= 4 {
        mid_biases.sort_by(|a, b| b.total_cmp(a));
        let top4_mean = (mid_biases[0] + mid_biases[1] + mid_biases[2] + mid_biases[3]) * 0.25;
        linear_ramp(top4_mean, 0.26, 0.44)
    } else {
        0.0
    };

    // Require sufficient block count for tight statistical confidence on coherent bias.
    let bias_thresh_lo = if n_blocks >= 64 { 0.36 } else { 0.50 };
    let bias_thresh_hi = if n_blocks >= 64 { 0.62 } else { 0.78 };
    let bias_score = linear_ramp(max_bias, bias_thresh_lo, bias_thresh_hi);
    let spike_score = linear_ramp(max_spike, 6.0, 12.5);

    let dct_score = bias_score
        .max(spike_score)
        .max(multibin_bias_score)
        .clamp(0.0, 1.0);
    (gamma_hm, gamma_ml, max_bias, max_spike, dct_score)
}

fn analyze_lsb_plane(rgba: &[u8], w: usize, h: usize) -> (f64, f64, f64, f64) {
    let expected = match w.checked_mul(h).and_then(|n| n.checked_mul(4)) {
        Some(v) if rgba.len() >= v => v,
        _ => return (1.0, 0.0, 1.0, 0.0),
    };
    if w < 16 || h < 16 || expected == 0 {
        return (1.0, 0.0, 1.0, 0.0);
    }

    // Inspect center crop up to 256x256 natively (no resampling, preserving exact LSBs!).
    let cw = w.min(MAX_WORK_DIM);
    let ch = h.min(MAX_WORK_DIM);
    let x0 = (w - cw) / 2;
    let y0 = (h - ch) / 2;

    let mut textured_lsb_ones = 0usize;
    let mut textured_count = 0usize;
    let mut hist = [[0u32; 256]; 3];
    let mut lsb_grid = vec![0i8; cw * ch]; // Green-channel LSB in {-1, +1}
    let mut textured_mask = vec![false; cw * ch];

    for y in 0..ch {
        let row_off = (y0 + y) * w * 4;
        for x in 0..cw {
            let off = row_off + (x0 + x) * 4;
            let r = rgba[off];
            let g = rgba[off + 1];
            let b = rgba[off + 2];
            lsb_grid[y * cw + x] = if (g & 1) != 0 { 1 } else { -1 };

            let is_textured = if x > 0 {
                let poff = off - 4;
                (r >> 1) != (rgba[poff] >> 1)
                    || (g >> 1) != (rgba[poff + 1] >> 1)
                    || (b >> 1) != (rgba[poff + 2] >> 1)
            } else {
                false
            };

            if is_textured {
                textured_mask[y * cw + x] = true;
                textured_count += 3;
                textured_lsb_ones += usize::from(r & 1) + usize::from(g & 1) + usize::from(b & 1);
                hist[0][r as usize] += 1;
                hist[1][g as usize] += 1;
                hist[2][b as usize] += 1;
            }
        }
    }

    // Flat UI screenshots / solid banners have very few textured pixels: never false-positive.
    if textured_count < 600 {
        return (1.0, 0.0, 1.0, 0.0);
    }

    // 1. Textured-region LSB Shannon entropy (catches zeroed/stripped/constant LSB bit-planes).
    let p1 = (textured_lsb_ones as f64) / (textured_count as f64);
    let p0 = 1.0 - p1;
    let entropy = -(if p1 > 0.0 { p1 * p1.log2() } else { 0.0 }
        + if p0 > 0.0 { p0 * p0.log2() } else { 0.0 });
    let low_entropy_score = linear_ramp(0.75 - entropy, 0.0, 0.45);

    // 2. Periodic / tiled LSB watermark autocorrelation on textured pixels (lags >= 2).
    let mut max_lsb_ac = 0.0_f64;
    for &(dx, dy) in &[(2usize, 0usize), (0, 2), (3, 0), (4, 0), (0, 4), (8, 0), (2, 2)] {
        let mut prod = 0.0_f64;
        let mut cnt = 0usize;
        for y in 0..ch.saturating_sub(dy) {
            for x in 0..cw.saturating_sub(dx) {
                let i1 = y * cw + x;
                let i2 = (y + dy) * cw + (x + dx);
                if textured_mask[i1] && textured_mask[i2] {
                    prod += f64::from(lsb_grid[i1]) * f64::from(lsb_grid[i2]);
                    cnt += 1;
                }
            }
        }
        if cnt >= 256 {
            let ac = (prod / (cnt as f64)).abs();
            if ac > max_lsb_ac {
                max_lsb_ac = ac;
            }
        }
    }
    let periodic_lsb_score = linear_ramp(max_lsb_ac, 0.34, 0.62);

    // 3. Pair-of-Values (PoV) Chi-Square + Histogram Staircase Equalization test.
    //    Random LSB replacement equalizes (h[2k], h[2k+1]) even across steep histogram slopes,
    //    making reduced chi2 <= 1.45 AND collapsing within-pair diff relative to cross-pair diff.
    let mut best_stair_score = 0.0_f64;
    let mut min_stair_ratio = 1.0_f64;

    for ch_hist in &hist {
        let mut chi2 = 0.0_f64;
        let mut df = 0usize;
        let mut within_pair = 0.0_f64;
        let mut cross_pair = 0.0_f64;

        for k in 0..128 {
            let h0 = f64::from(ch_hist[2 * k]);
            let h1 = f64::from(ch_hist[2 * k + 1]);
            let s = h0 + h1;
            if s >= 12.0 {
                let exp = 0.5 * s;
                chi2 += ((h0 - exp) * (h0 - exp)) / exp + ((h1 - exp) * (h1 - exp)) / exp;
                df += 1;
            }
            within_pair += (h1 - h0).abs();
            if k + 1 < 128 {
                let h2 = f64::from(ch_hist[2 * k + 2]);
                cross_pair += (h2 - h1).abs();
            }
        }

        if df >= 36 && cross_pair > 200.0 {
            let reduced_chi2 = chi2 / (df as f64);
            let stair_ratio = within_pair / (cross_pair + 1e-9);
            if stair_ratio < min_stair_ratio {
                min_stair_ratio = stair_ratio;
            }
            if reduced_chi2 <= 1.55 && stair_ratio < 0.62 {
                let s = linear_ramp(0.62 - stair_ratio, 0.0, 0.28);
                if s > best_stair_score {
                    best_stair_score = s;
                }
            }
        }
    }

    let lsb_score = low_entropy_score
        .max(periodic_lsb_score)
        .max(best_stair_score)
        .clamp(0.0, 1.0);
    (entropy, max_lsb_ac, min_stair_ratio, lsb_score)
}

pub(crate) fn linear_ramp(val: f64, lo: f64, hi: f64) -> f64 {
    if !val.is_finite() || hi <= lo {
        return 0.0;
    }
    ((val - lo) / (hi - lo)).clamp(0.0, 1.0)
}
