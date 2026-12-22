"""Offline 2D Radix-2 FFT Radial PSD, SRM 3x3 Patch Consistency, and Bayer Forensics.

1-to-1 educational Python 3.12 stdlib mirror of
`core-rust/crates/verishield-media/src/forensics.rs`.

Three Orthogonal Pixel-Forensics Detectors
------------------------------------------

1. **2D Radix-2 FFT Radial Power Spectral Density** (weight ``0.24``):
   Computes a native 1:1 ``N x N`` (``N in {128, 64, 32}``) 2D Hann-windowed FFT:

   .. code-block:: text

       P[u, v] = ln(1 + |F[u, v]|^2 / N^2)   (DC-shifted to center (N/2, N/2))

   Crucial JPEG False-Positive Guard:
     Standard 8x8 JPEG quantization creates strong periodic spikes at axial and grid
     harmonics ``k * N/8`` (``N/8, N/4, 3N/8``). We **explicitly mask** all bins within
     ``+-1`` of these 8x8 JPEG harmonics when building the radial PSD ``S(r)`` and
     scanning for non-JPEG narrowband neural upsampling grids (e.g. 3x3 / 5x5).
     Meanwhile, 2x2 GAN transposed-convolution checkerboards peak at Nyquist ``(N/2, N/2)``,
     above the ``N/8`` JPEG fundamental, cleanly separating GANs from JPEG Q=25 photos.

2. **Blended SRM 3x3 High-Pass 8x8 Patch Grid** (weight ``0.26``):
   Convolves luminance with two classic Steganalysis Rich Model (SRM) high-pass kernels,
   truncated to ``[-12, 12]``:

   .. code-block:: text

       K_edge3   = (1/4)  * [[ 0, -1,  0], [-1, +4, -1], [ 0, -1,  0]]
       K_square3 = (1/12) * [[-1, +2, -1], [+2, -4, +2], [-1, +2, -1]]
       R(x, y)   = clamp(0.5 * K_edge3 + 0.5 * K_square3, -12, +12)

   Partitions ``R`` into an 8x8 grid (64 patches) of ``log(Var(R) + 0.05)`` to detect:
     - **Diffusion over-smoothing**: Rich macro scene structure with globally collapsed
       CMOS shot noise, guarded against flat UI screenshots, blue-sky gradients, and
       8x8 JPEG boundary grids (``srm_jpeg_grid_ratio <= 1.22``).
     - **Localized 15-25% Face-Swap / Inpainting Splices**: 1D threshold search +
       4-connected BFS cluster (``6..=22`` patches, connectivity >= 0.70, log-gap >= 1.05,
       boundary-to-interior step sharpness >= 2.15), with an explicit **3-ring concentric
       radial optical bokeh guard** (``radial_corr < -0.55``, ``inner > mid > outer``).

3. **Bayer Chromatic R-G / B-G Residual Correlation** (weight ``0.12``):
   Evaluates high-pass channel synchronization ``corr(R_hp, G_hp)``, ``corr(B_hp, G_hp)``,
   and ``corr(R_hp - G_hp, B_hp - G_hp)``. Neutral (``0.0``) on grayscale/monochrome
   photos and normal JPEG 4:2:0 camera captures.
"""

from __future__ import annotations

import cmath
import math
from collections import deque
from dataclasses import dataclass

from .core import DetectionSignal, clamp, linear_ramp
from .watermark import MAX_WORK_DIM


@dataclass
class FftPsdReport:
    """Results of 2D-FFT Radial PSD & periodic neural upsampling forensics."""

    fft_size: int
    power_law_slope: float
    jpeg_blockiness: float
    radial_peak_excess: float
    non_jpeg_2d_peak_excess: float
    nyquist_checkerboard_excess: float
    vqvae_16x16_excess: float
    signal: DetectionSignal


@dataclass
class SrmPatchReport:
    """Results of SRM 3x3 high-pass noise residual & 8x8 patch-grid consistency forensics."""

    flat_pixel_fraction: float
    textured_patch_fraction: float
    median_textured_srm_var: float
    oversmooth_score: float
    splice_inconsistency_score: float
    bokeh_suppressed: bool
    signal: DetectionSignal


@dataclass
class ChromaticReport:
    """Results of Chromatic R-G / B-G high-pass Bayer residual correlation analysis."""

    is_grayscale: bool
    corr_rg_hp: float
    corr_bg_hp: float
    corr_diff_rg_bg: float
    signal: DetectionSignal


# ---------------------------------------------------------------------------
# Precomputed Iterative Cooley-Tukey Radix-2 FFT Tables (Power-of-Two N)
# ---------------------------------------------------------------------------

_FFT_BITREV_CACHE: dict[int, list[int]] = {}
_FFT_TWIDDLE_CACHE: dict[tuple[int, bool], list[list[complex]]] = {}


def _get_fft_tables(n: int, inverse: bool) -> tuple[list[int], list[list[complex]]]:
    bitrev = _FFT_BITREV_CACHE.get(n)
    if bitrev is None:
        bitrev = [0] * n
        j = 0
        for i in range(1, n):
            bit = n >> 1
            while j & bit:
                j ^= bit
                bit >>= 1
            j ^= bit
            bitrev[i] = j
        _FFT_BITREV_CACHE[n] = bitrev

    key = (n, inverse)
    twiddles = _FFT_TWIDDLE_CACHE.get(key)
    if twiddles is None:
        sign = 1.0 if inverse else -1.0
        twiddles = []
        length = 2
        while length <= n:
            half = length >> 1
            step = sign * 2.0 * math.pi / length
            stage = [cmath.rect(1.0, step * k) for k in range(half)]
            twiddles.append(stage)
            length <<= 1
        _FFT_TWIDDLE_CACHE[key] = twiddles
    return bitrev, twiddles


def fft_1d_complex(buf: list[complex], inverse: bool = False) -> list[complex]:
    """Iterative Cooley-Tukey Radix-2 FFT on a power-of-two list of complex numbers."""
    n = len(buf)
    if n <= 1 or (n & (n - 1)) != 0:
        return list(buf)
    bitrev, twiddles = _get_fft_tables(n, inverse)
    a = [buf[bitrev[i]] for i in range(n)]

    length = 2
    stage_idx = 0
    while length <= n:
        half = length >> 1
        stage_w = twiddles[stage_idx]
        for start in range(0, n, length):
            for k in range(half):
                u = a[start + k]
                v = a[start + k + half] * stage_w[k]
                a[start + k] = u + v
                a[start + k + half] = u - v
        length <<= 1
        stage_idx += 1

    if inverse:
        inv_n = 1.0 / n
        return [x * inv_n for x in a]
    return a


def fft_1d(re: list[float], im: list[float]) -> None:
    """In-place forward 1D Radix-2 FFT matching `forensics.rs::fft_1d`."""
    n = len(re)
    if n <= 1 or n != len(im) or (n & (n - 1)) != 0:
        return
    res = fft_1d_complex([complex(r, i) for r, i in zip(re, im)], inverse=False)
    for idx, val in enumerate(res):
        re[idx] = val.real
        im[idx] = val.imag


# ---------------------------------------------------------------------------
# 1. 2D Radix-2 FFT Radial PSD & Checkerboard Forensics
# ---------------------------------------------------------------------------


def analyze_fft_psd(rgba: bytes | bytearray, orig_width: int, orig_height: int) -> FftPsdReport:
    """Pure-Python 2D Radix-2 FFT Radial PSD & GAN checkerboard analyzer.

    Explicitly masks standard 8x8 JPEG block harmonic frequencies (`N/8`, `N/4`, `3N/8`)
    so heavily JPEG-compressed authentic camera photos do NOT false-positive.
    """
    w = int(orig_width)
    h = int(orig_height)
    if w >= 128 and h >= 128:
        n = 128
    elif w >= 64 and h >= 64:
        n = 64
    elif w >= 32 and h >= 32:
        n = 32
    else:
        return FftPsdReport(
            fft_size=0,
            power_law_slope=0.0,
            jpeg_blockiness=0.0,
            radial_peak_excess=0.0,
            non_jpeg_2d_peak_excess=0.0,
            nyquist_checkerboard_excess=0.0,
            vqvae_16x16_excess=0.0,
            signal=DetectionSignal.new(
                "fft_radial_psd",
                "forensics",
                0.0,
                0.24,
                "Frame too small for 2D Radix-2 FFT",
            ),
        )

    expected = w * h * 4
    if len(rgba) < expected:
        return FftPsdReport(
            fft_size=0,
            power_law_slope=0.0,
            jpeg_blockiness=0.0,
            radial_peak_excess=0.0,
            non_jpeg_2d_peak_excess=0.0,
            nyquist_checkerboard_excess=0.0,
            vqvae_16x16_excess=0.0,
            signal=DetectionSignal.new(
                "fft_radial_psd",
                "forensics",
                0.0,
                0.24,
                "Invalid RGBA buffer length",
            ),
        )

    roi_x0, roi_y0 = _select_best_roi(rgba, w, h, n)
    mv = memoryview(rgba)
    row_stride = w * 4
    x0_4 = roi_x0 * 4
    x1_4 = (roi_x0 + n) * 4

    patch: list[float] = []
    patch_extend = patch.extend
    for y in range(n):
        base = (roi_y0 + y) * row_stride
        row_seg = mv[base + x0_4 : base + x1_4]
        patch_extend(
            0.299 * r + 0.587 * g + 0.114 * b
            for r, g, b in zip(row_seg[0::4], row_seg[1::4], row_seg[2::4])
        )

    n2 = n * n
    mean = sum(patch) / n2
    var = sum((v - mean) ** 2 for v in patch) / n2
    if var < 2.0:
        return FftPsdReport(
            fft_size=n,
            power_law_slope=0.0,
            jpeg_blockiness=0.0,
            radial_peak_excess=0.0,
            non_jpeg_2d_peak_excess=0.0,
            nyquist_checkerboard_excess=0.0,
            vqvae_16x16_excess=0.0,
            signal=DetectionSignal.new(
                "fft_radial_psd",
                "forensics",
                0.0,
                0.24,
                "Flat/constant ROI; skipped spectral anomaly check",
            ),
        )

    # Apply 2D Hann window and run separable 2D Radix-2 FFT (rows then columns).
    hann = [0.5 * (1.0 - math.cos(2.0 * math.pi * i / (n - 1))) for i in range(n)]
    rows_fft: list[list[complex]] = []
    for y in range(n):
        wy = hann[y]
        off = y * n
        row_c = [
            complex((patch[off + x] - mean) * wy * hann[x], 0.0) for x in range(n)
        ]
        rows_fft.append(fft_1d_complex(row_c, inverse=False))

    cols_fft: list[list[complex]] = [
        fft_1d_complex([rows_fft[y][x] for y in range(n)], inverse=False) for x in range(n)
    ]

    # DC-shifted log-power spectrum P[sy, sx] = ln(1 + |F|^2 / N^2).
    half = n // 2
    inv_n2 = 1.0 / n2
    log_power = [0.0] * n2
    log_fn = math.log
    for sy in range(n):
        fy = (sy + half) % n
        row_off = sy * n
        for sx in range(n):
            fx = (sx + half) % n
            val = cols_fft[fx][fy]
            mag2 = (val.real * val.real + val.imag * val.imag) * inv_n2
            log_power[row_off + sx] = log_fn(1.0 + mag2)

    step = n // 8
    jpeg_blockiness = _measure_jpeg_blockiness(log_power, n, half, step)

    ring_sum = [0.0] * half
    ring_cnt = [0] * half
    hf_unmasked_vals: list[tuple[int, float]] = []
    hf_r_min = max(n // 6, 6)
    sqrt_fn = math.sqrt

    for sy in range(n):
        du = sy - half
        au = abs(du)
        du2 = du * du
        row_off = sy * n
        for sx in range(n):
            dv = sx - half
            av = abs(dv)
            r = int(sqrt_fn(du2 + dv * dv))
            if r == 0 or r >= half:
                continue
            if _is_jpeg_8x8_harmonic(au, av, step, half):
                continue
            p = log_power[row_off + sx]
            ring_sum[r] += p
            ring_cnt[r] += 1
            if r >= hf_r_min and au >= 2 and av >= 2:
                hf_unmasked_vals.append((r, p))

    radial = [0.0] * half
    for r in range(1, half):
        if ring_cnt[r] > 0:
            radial[r] = ring_sum[r] / ring_cnt[r]
        elif r > 1:
            radial[r] = radial[r - 1]

    # 1. OLS Power-Law Slope beta fitting S(r) ~ a - beta * ln(r) over r in [4 .. half-1].
    r_fit_lo = min(4, max(0, half - 2))
    r_fit_hi = max(0, half - 1)
    sx_sum = 0.0
    sy_sum = 0.0
    sxx_sum = 0.0
    sxy_sum = 0.0
    fit_cnt = 0
    for r in range(r_fit_lo, r_fit_hi + 1):
        if ring_cnt[r] == 0:
            continue
        lx = math.log(float(r))
        sr = radial[r]
        sx_sum += lx
        sy_sum += sr
        sxx_sum += lx * lx
        sxy_sum += lx * sr
        fit_cnt += 1

    if fit_cnt >= 4:
        m = float(fit_cnt)
        denom = m * sxx_sum - sx_sum * sx_sum
        power_law_slope = -((m * sxy_sum - sx_sum * sy_sum) / denom) if abs(denom) > 1e-12 else 0.0
    else:
        power_law_slope = 0.0

    # 2. High-frequency radial peak excess (on JPEG-masked spectrum).
    radial_peak_excess = 0.0
    for r in range(hf_r_min, max(hf_r_min, half - 1)):
        lo_k = max(0, r - 2)
        hi_k = min(half - 1, r + 2)
        neighbors = sorted(radial[k] for k in range(lo_k, hi_k + 1) if k != r and ring_cnt[k] > 0)
        if len(neighbors) >= 3:
            med = neighbors[len(neighbors) // 2]
            diff = radial[r] - med
            if diff > radial_peak_excess:
                radial_peak_excess = diff

    # 3. Non-JPEG 2D narrowband periodic upsampling peak excess.
    non_jpeg_2d_peak_excess = 0.0
    for r, p in hf_unmasked_vals:
        excess = p - radial[r]
        if excess > non_jpeg_2d_peak_excess:
            non_jpeg_2d_peak_excess = excess

    # 4. Nyquist 2x2 checkerboard peak test guarded against JPEG fundamental decay.
    p_nyq_diag = log_power[0]
    p_nyq_h = log_power[half * n]
    p_nyq_v = log_power[half]
    p_nyq = max(p_nyq_diag, p_nyq_h, p_nyq_v)

    p_jpeg_fund = max(
        log_power[(half + step) * n + half],
        log_power[(half - step) * n + half],
        log_power[half * n + (half + step)],
        log_power[half * n + (half - step)],
    )

    if half >= 6:
        tail_start = (half * 3) // 4
        tail_slice = radial[tail_start:half]
        hf_tail_floor = sum(tail_slice) / max(1, len(tail_slice))
    else:
        hf_tail_floor = 0.0

    if p_nyq_diag > hf_tail_floor + 2.8 and p_nyq_diag > p_jpeg_fund + 0.35:
        nyquist_checkerboard_excess = p_nyq_diag - hf_tail_floor
    elif p_nyq > hf_tail_floor + 3.4 and p_nyq > p_jpeg_fund + 0.80 and jpeg_blockiness < 1.2:
        nyquist_checkerboard_excess = p_nyq - hf_tail_floor
    else:
        nyquist_checkerboard_excess = 0.0

    # 5. High-frequency azimuthal roll-off collapse (suppressed under JPEG blockiness).
    if jpeg_blockiness < 1.15 and power_law_slope > 3.85:
        rolloff_score = linear_ramp(power_law_slope, 3.85, 5.40) * 0.75
    else:
        rolloff_score = 0.0

    # 6. Autoregressive VQ-VAE / Patch-Tokenizer 16x16 grid harmonics (odd multiples of N/16).
    vqvae_16x16_excess = _measure_vqvae_16x16_excess(log_power, n, half, step)
    vqvae_score = linear_ramp(vqvae_16x16_excess, 1.45, 2.85)

    radial_peak_score = linear_ramp(radial_peak_excess, 0.55, 1.35)
    peak_2d_score = linear_ramp(non_jpeg_2d_peak_excess, 5.2, 7.6)
    checkerboard_score = linear_ramp(nyquist_checkerboard_excess, 3.0, 5.4)

    score = clamp(
        max(checkerboard_score, radial_peak_score, peak_2d_score, rolloff_score, vqvae_score),
        0.0,
        1.0,
    )
    detail = (
        f"N={n}, slope={power_law_slope:.2f}, jpeg_blk={jpeg_blockiness:.2f}, "
        f"rad_pk={radial_peak_excess:.2f}, 2d_pk={non_jpeg_2d_peak_excess:.2f}, "
        f"nyq_chk={nyquist_checkerboard_excess:.2f}, vqvae16={vqvae_16x16_excess:.2f}"
    )

    return FftPsdReport(
        fft_size=n,
        power_law_slope=power_law_slope,
        jpeg_blockiness=jpeg_blockiness,
        radial_peak_excess=radial_peak_excess,
        non_jpeg_2d_peak_excess=non_jpeg_2d_peak_excess,
        nyquist_checkerboard_excess=nyquist_checkerboard_excess,
        vqvae_16x16_excess=vqvae_16x16_excess,
        signal=DetectionSignal.new("fft_radial_psd", "forensics", score, 0.24, detail),
    )


def _select_best_roi(rgba: bytes | bytearray, w: int, h: int, n: int) -> tuple[int, int]:
    cx = (w - n) // 2
    cy = (h - n) // 2
    center_var = _quick_roi_variance(rgba, w, cx, cy, n)
    if center_var >= 25.0 or (w == n and h == n):
        return (cx, cy)

    candidates = ((0, 0), (w - n, 0), (0, h - n), (w - n, h - n))
    best = (cx, cy)
    best_var = center_var
    for x0, y0 in candidates:
        v = _quick_roi_variance(rgba, w, x0, y0, n)
        if v > best_var:
            best_var = v
            best = (x0, y0)
    return best


def _quick_roi_variance(rgba: bytes | bytearray, w: int, x0: int, y0: int, n: int) -> float:
    stride = max(1, n // 16)
    s = 0.0
    s_sq = 0.0
    cnt = 0
    y = 0
    while y < n:
        row_off = (y0 + y) * w * 4
        x = 0
        while x < n:
            off = row_off + (x0 + x) * 4
            lum = 0.299 * rgba[off] + 0.587 * rgba[off + 1] + 0.114 * rgba[off + 2]
            s += lum
            s_sq += lum * lum
            cnt += 1
            x += stride
        y += stride
    if cnt == 0:
        return 0.0
    m = s / cnt
    return max(0.0, s_sq / cnt - m * m)


def _is_jpeg_8x8_harmonic(au: int, av: int, step: int, half: int) -> bool:
    if step < 4:
        return False
    h1 = step
    h2 = step * 2
    h3 = step * 3

    def is_jpeg_coord(c: int) -> bool:
        return (
            c <= 1
            or abs(c - h1) <= 1
            or abs(c - h2) <= 1
            or (h3 < half and abs(c - h3) <= 1)
        )

    u_harm = au > 1 and is_jpeg_coord(au)
    v_harm = av > 1 and is_jpeg_coord(av)
    return (u_harm and is_jpeg_coord(av)) or (v_harm and is_jpeg_coord(au))


def _measure_jpeg_blockiness(log_power: list[float], n: int, half: int, step: int) -> float:
    if step < 4:
        return 0.0
    excess_sum = 0.0
    cnt = 0
    for k in (1, 2, 3):
        f = k * step
        if f + 2 >= half:
            continue
        ph = log_power[half * n + (half + f)]
        nh = 0.5 * (log_power[half * n + (half + f - 2)] + log_power[half * n + (half + f + 2)])
        if ph > nh:
            excess_sum += ph - nh

        pv = log_power[(half + f) * n + half]
        nv = 0.5 * (log_power[(half + f - 2) * n + half] + log_power[(half + f + 2) * n + half])
        if pv > nv:
            excess_sum += pv - nv
        cnt += 2
    return 0.0 if cnt == 0 else (excess_sum / cnt)


def _measure_vqvae_16x16_excess(log_power: list[float], n: int, half: int, step8: int) -> float:
    """Measures odd N/16 harmonic excess produced by 16x16 VQ-VAE / Patch-Tokenizer grids."""
    step16 = step8 // 2
    if step16 < 4:
        return 0.0

    h_sum = 0.0
    v_sum = 0.0
    ax_cnt = 0
    for k in (3, 5, 7):
        f = k * step16
        if f < 4 or f + 2 >= half:
            continue
        ph = log_power[half * n + (half + f)]
        nh = 0.5 * (log_power[half * n + (half + f - 2)] + log_power[half * n + (half + f + 2)])
        if ph > nh:
            h_sum += ph - nh

        pv = log_power[(half + f) * n + half]
        nv = 0.5 * (log_power[(half + f - 2) * n + half] + log_power[(half + f + 2) * n + half])
        if pv > nv:
            v_sum += pv - nv
        ax_cnt += 1
    sym_axial = min(h_sum / ax_cnt, v_sum / ax_cnt) if ax_cnt > 0 else 0.0

    diag_sum = 0.0
    diag_cnt = 0
    for k in (1, 3, 5, 7):
        f = k * step16
        if f < 4 or f + 2 >= half:
            continue
        p_pp = log_power[(half + f) * n + (half + f)]
        n_pp = 0.25 * (
            log_power[(half + f - 2) * n + (half + f)]
            + log_power[(half + f + 2) * n + (half + f)]
            + log_power[(half + f) * n + (half + f - 2)]
            + log_power[(half + f) * n + (half + f + 2)]
        )
        p_pm = log_power[(half + f) * n + (half - f)]
        n_pm = 0.25 * (
            log_power[(half + f - 2) * n + (half - f)]
            + log_power[(half + f + 2) * n + (half - f)]
            + log_power[(half + f) * n + (half - f - 2)]
            + log_power[(half + f) * n + (half - f + 2)]
        )
        diag_sum += 0.5 * (max(0.0, p_pp - n_pp) + max(0.0, p_pm - n_pm))
        diag_cnt += 1
    diag_mean = (diag_sum / diag_cnt) if diag_cnt > 0 else 0.0
    return max(sym_axial, diag_mean)


# ---------------------------------------------------------------------------
# 2. Blended SRM 3x3 High-Pass 8x8 Patch Grid + Bokeh Guard + Splice Detector
# ---------------------------------------------------------------------------


def analyze_srm_patches(luma: list[float], width: int, height: int) -> SrmPatchReport:
    """Blended SRM 3x3 high-pass noise residual over an 8x8 patch grid."""
    if width < 32 or height < 32 or len(luma) < width * height:
        return SrmPatchReport(
            flat_pixel_fraction=0.0,
            textured_patch_fraction=0.0,
            median_textured_srm_var=0.0,
            oversmooth_score=0.0,
            splice_inconsistency_score=0.0,
            bokeh_suppressed=False,
            signal=DetectionSignal.new(
                "srm_patch_consistency",
                "forensics",
                0.0,
                0.26,
                "Frame too small for 8x8 SRM patch grid",
            ),
        )

    # 1. Flat-pixel fraction (guards against UI screenshots & graphic banners).
    flat_pixels = 0
    total_inner = (height - 1) * (width - 1)
    for y in range(1, height):
        r0 = y * width
        rm = r0 - width
        for x in range(1, width):
            cur = luma[r0 + x]
            if abs(cur - luma[r0 + x - 1]) < 0.5 and abs(cur - luma[rm + x]) < 0.5:
                flat_pixels += 1
    flat_pixel_fraction = flat_pixels / max(1, total_inner)

    # 2. Convolve with blended SRM 3x3 K_edge3 & K_square3, clamped to [-12, 12],
    #    simultaneously accumulating the spatial 8x8 JPEG block-grid boundary ratio.
    residual = [0.0] * (width * height)
    bnd_abs_sum = 0.0
    bnd_cnt = 0
    int_abs_sum = 0.0
    int_cnt = 0

    for y in range(1, height - 1):
        rm = (y - 1) * width
        r0 = y * width
        rp = (y + 1) * width
        y_mod = y & 7
        y_bnd = y_mod == 0 or y_mod == 7
        for x in range(1, width - 1):
            c = luma[r0 + x]
            n_p = luma[rm + x]
            s_p = luma[rp + x]
            w_p = luma[r0 + x - 1]
            e_p = luma[r0 + x + 1]
            nw = luma[rm + x - 1]
            ne = luma[rm + x + 1]
            sw = luma[rp + x - 1]
            se = luma[rp + x + 1]

            k_edge3 = (4.0 * c - n_p - s_p - w_p - e_p) * 0.25
            k_square3 = (-4.0 * c + 2.0 * (n_p + s_p + w_p + e_p) - (nw + ne + sw + se)) / 12.0
            val = 0.5 * k_edge3 + 0.5 * k_square3
            if val > 12.0:
                val = 12.0
            elif val < -12.0:
                val = -12.0
            residual[r0 + x] = val

            r_abs = -val if val < 0.0 else val
            x_mod = x & 7
            if y_bnd or x_mod == 0 or x_mod == 7:
                bnd_abs_sum += r_abs
                bnd_cnt += 1
            else:
                int_abs_sum += r_abs
                int_cnt += 1

    # 3. Partition into an 8x8 patch grid (64 patches).
    patch_log_v = [[0.0] * 8 for _ in range(8)]
    textured_srm_vars: list[float] = []
    textured_hf_ratios: list[float] = []
    high_texture_patches = 0

    for pr in range(8):
        y0 = max(1, (pr * height) // 8)
        y1 = min(height - 1, ((pr + 1) * height) // 8)
        for pc in range(8):
            x0 = max(1, (pc * width) // 8)
            x1 = min(width - 1, ((pc + 1) * width) // 8)
            cnt = (y1 - y0) * (x1 - x0)
            if cnt <= 0:
                continue

            sum_r = 0.0
            sum_y = 0.0
            for y in range(y0, y1):
                off = y * width
                sum_r += sum(residual[off + x0 : off + x1])
                sum_y += sum(luma[off + x0 : off + x1])
            mean_r = sum_r / cnt
            mean_y = sum_y / cnt

            vr = 0.0
            vy = 0.0
            for y in range(y0, y1):
                off = y * width
                for rv, yv in zip(residual[off + x0 : off + x1], luma[off + x0 : off + x1]):
                    dr = rv - mean_r
                    dy = yv - mean_y
                    vr += dr * dr
                    vy += dy * dy
            vr /= cnt
            vy /= cnt

            patch_log_v[pr][pc] = math.log(vr + 0.05)
            if vy >= 45.0:
                high_texture_patches += 1
                textured_srm_vars.append(vr)
                textured_hf_ratios.append(vr / (vy + 1.0))

    textured_patch_fraction = high_texture_patches / 64.0
    textured_srm_vars.sort()
    textured_hf_ratios.sort()
    median_textured_srm_var = (
        textured_srm_vars[len(textured_srm_vars) // 2] if textured_srm_vars else 0.0
    )
    p75_textured_srm_var = (
        textured_srm_vars[((len(textured_srm_vars) - 1) * 75) // 100]
        if textured_srm_vars
        else 0.0
    )
    p95_textured_srm_var = (
        textured_srm_vars[((len(textured_srm_vars) - 1) * 95) // 100]
        if textured_srm_vars
        else 0.0
    )
    median_hf_ratio = (
        textured_hf_ratios[len(textured_hf_ratios) // 2] if textured_hf_ratios else 0.0
    )

    if bnd_cnt > 0 and int_cnt > 0:
        srm_jpeg_grid_ratio = (bnd_abs_sum / bnd_cnt) / ((int_abs_sum / int_cnt) + 1e-6)
    else:
        srm_jpeg_grid_ratio = 1.0

    # 4. Partial-region face-swap / splice detector with concentric radial bokeh guard.
    splice_inconsistency_score, bokeh_suppressed = _detect_localized_patch_splice(
        patch_log_v, flat_pixel_fraction
    )

    # 5. Synthetic diffusion & DiT / Rectified-Flow smooth micro-texture detector.
    if (
        not bokeh_suppressed
        and textured_patch_fraction >= 0.35
        and flat_pixel_fraction < 0.45
        and srm_jpeg_grid_ratio <= 1.22
        and 0.001 < median_textured_srm_var < 0.45
        and p95_textured_srm_var < 0.70
        and median_hf_ratio < 0.0045
    ):
        var_s = linear_ramp(0.45 - median_textured_srm_var, 0.0, 0.32)
        hf_s = linear_ramp(0.0045 - median_hf_ratio, 0.0, 0.0032)
        base_oversmooth_score = clamp(0.55 * var_s + 0.45 * hf_s, 0.0, 1.0)
    else:
        base_oversmooth_score = 0.0

    if (
        not bokeh_suppressed
        and textured_patch_fraction >= 0.35
        and flat_pixel_fraction < 0.45
        and srm_jpeg_grid_ratio <= 1.22
        and 0.001 < median_textured_srm_var < 0.68
        and p75_textured_srm_var < 0.90
        and p95_textured_srm_var < 1.65
        and median_hf_ratio < 0.0058
    ):
        med_s = linear_ramp(0.68 - median_textured_srm_var, 0.0, 0.42)
        p75_s = linear_ramp(0.90 - p75_textured_srm_var, 0.0, 0.55)
        hf_s = linear_ramp(0.0058 - median_hf_ratio, 0.0, 0.0040)
        dit_flow_smooth_score = clamp(0.40 * med_s + 0.30 * p75_s + 0.30 * hf_s, 0.0, 1.0)
    else:
        dit_flow_smooth_score = 0.0

    oversmooth_score = max(base_oversmooth_score, dit_flow_smooth_score)

    score = clamp(max(oversmooth_score, splice_inconsistency_score), 0.0, 1.0)
    detail = (
        f"flat={flat_pixel_fraction:.2f}, tex_patches={textured_patch_fraction:.2f}, "
        f"med_srm_var={median_textured_srm_var:.3f}, p95_srm_var={p95_textured_srm_var:.3f}, "
        f"jpeg_grid={srm_jpeg_grid_ratio:.2f}, oversmooth={oversmooth_score:.2f}, "
        f"splice={splice_inconsistency_score:.2f}, bokeh_guard={str(bokeh_suppressed).lower()}"
    )

    return SrmPatchReport(
        flat_pixel_fraction=flat_pixel_fraction,
        textured_patch_fraction=textured_patch_fraction,
        median_textured_srm_var=median_textured_srm_var,
        oversmooth_score=oversmooth_score,
        splice_inconsistency_score=splice_inconsistency_score,
        bokeh_suppressed=bokeh_suppressed,
        signal=DetectionSignal.new("srm_patch_consistency", "forensics", score, 0.26, detail),
    )


def _detect_localized_patch_splice(
    log_v: list[list[float]], flat_pixel_fraction: float
) -> tuple[float, bool]:
    if flat_pixel_fraction > 0.50:
        return (0.0, False)

    vals = sorted(v for row in log_v for v in row)
    if vals[63] - vals[0] < 1.1:
        return (0.0, False)

    radii: list[float] = []
    flat_log_v: list[float] = []
    ring_sum = [0.0, 0.0, 0.0]
    ring_cnt = [0, 0, 0]
    for r in range(8):
        dr = r - 3.5
        for c in range(8):
            dc = c - 3.5
            rad = math.sqrt(dr * dr + dc * dc)
            v = log_v[r][c]
            radii.append(rad)
            flat_log_v.append(v)
            ring = 0 if rad < 1.9 else (1 if rad < 3.1 else 2)
            ring_sum[ring] += v
            ring_cnt[ring] += 1

    radial_corr = _pearson_corr(radii, flat_log_v)
    ring_inner = ring_sum[0] / max(1, ring_cnt[0])
    ring_mid = ring_sum[1] / max(1, ring_cnt[1])
    ring_outer = ring_sum[2] / max(1, ring_cnt[2])
    ring_span = ring_inner - ring_outer
    smooth_3ring_bokeh_decay = (
        ring_span > 0.6
        and (ring_inner - ring_mid) > 0.15 * ring_span
        and (ring_mid - ring_outer) > 0.15 * ring_span
    )

    best_score = 0.0
    any_bokeh_suppressed = False

    for is_low_minority in (True, False):
        best_candidate_metric = 0.0
        best_mask = [[False] * 8 for _ in range(8)]
        best_gap = 0.0
        best_sharpness = 0.0
        best_conn_ratio = 0.0
        best_size = 0

        for k in range(6, 23):
            if is_low_minority:
                thresh = 0.5 * (vals[k - 1] + vals[k])
            else:
                thresh = 0.5 * (vals[64 - k - 1] + vals[64 - k])

            mask = [[False] * 8 for _ in range(8)]
            s_cnt = 0
            s_sum = 0.0
            b_sum = 0.0
            for r in range(8):
                for c in range(8):
                    v = log_v[r][c]
                    in_s = (v <= thresh) if is_low_minority else (v >= thresh)
                    mask[r][c] = in_s
                    if in_s:
                        s_cnt += 1
                        s_sum += v
                    else:
                        b_sum += v
            if not (6 <= s_cnt <= 22):
                continue

            b_cnt = 64 - s_cnt
            gap = abs((s_sum / s_cnt) - (b_sum / b_cnt))
            if gap < 1.05:
                continue

            largest_comp = _largest_4_connected_component(mask)
            conn_ratio = largest_comp / s_cnt
            if conn_ratio < 0.70:
                continue

            cross_sum = 0.0
            cross_cnt = 0
            int_s_sum = 0.0
            int_s_cnt = 0
            int_b_sum = 0.0
            int_b_cnt = 0
            for r in range(8):
                for c in range(8):
                    v = log_v[r][c]
                    m = mask[r][c]
                    if r + 1 < 8:
                        d = abs(v - log_v[r + 1][c])
                        if m != mask[r + 1][c]:
                            cross_sum += d
                            cross_cnt += 1
                        elif m:
                            int_s_sum += d
                            int_s_cnt += 1
                        else:
                            int_b_sum += d
                            int_b_cnt += 1
                    if c + 1 < 8:
                        d = abs(v - log_v[r][c + 1])
                        if m != mask[r][c + 1]:
                            cross_sum += d
                            cross_cnt += 1
                        elif m:
                            int_s_sum += d
                            int_s_cnt += 1
                        else:
                            int_b_sum += d
                            int_b_cnt += 1

            if cross_cnt == 0:
                continue
            mean_cross = cross_sum / cross_cnt
            mean_int_s = (int_s_sum / int_s_cnt) if int_s_cnt > 0 else 0.0
            mean_int_b = (int_b_sum / int_b_cnt) if int_b_cnt > 0 else 0.0
            sharpness = mean_cross / (0.5 * (mean_int_s + mean_int_b) + 0.08)
            metric = gap * sharpness * conn_ratio

            if metric > best_candidate_metric:
                best_candidate_metric = metric
                best_mask = mask
                best_gap = gap
                best_sharpness = sharpness
                best_conn_ratio = conn_ratio
                best_size = s_cnt

        if best_size == 0:
            continue

        # Concentric Radial Optical Bokeh Guard:
        if not is_low_minority:
            s_rad_sum = 0.0
            b_rad_sum = 0.0
            for r in range(8):
                dr = r - 3.5
                for c in range(8):
                    dc = c - 3.5
                    rad = math.sqrt(dr * dr + dc * dc)
                    if best_mask[r][c]:
                        s_rad_sum += rad
                    else:
                        b_rad_sum += rad
            s_mean_rad = s_rad_sum / best_size
            b_mean_rad = b_rad_sum / (64 - best_size)
            if (
                s_mean_rad < b_mean_rad - 0.50
                and radial_corr < -0.55
                and smooth_3ring_bokeh_decay
            ):
                any_bokeh_suppressed = True
                continue

        gap_s = linear_ramp(best_gap, 1.05, 2.25)
        sharp_s = linear_ramp(best_sharpness, 2.15, 4.20)
        conn_s = linear_ramp(best_conn_ratio, 0.70, 0.95)
        if sharp_s > 0.0 and gap_s > 0.0:
            cand_score = clamp(0.45 * gap_s + 0.45 * sharp_s + 0.10 * conn_s, 0.0, 1.0)
        else:
            cand_score = 0.0
        if cand_score > best_score:
            best_score = cand_score

    return (best_score, any_bokeh_suppressed)


def _largest_4_connected_component(mask: list[list[bool]]) -> int:
    visited = [[False] * 8 for _ in range(8)]
    best = 0
    queue: deque[tuple[int, int]] = deque()
    for r in range(8):
        for c in range(8):
            if not mask[r][c] or visited[r][c]:
                continue
            visited[r][c] = True
            queue.append((r, c))
            size = 0
            while queue:
                cr, cc = queue.popleft()
                size += 1
                for nr, nc in ((cr - 1, cc), (cr + 1, cc), (cr, cc - 1), (cr, cc + 1)):
                    if 0 <= nr < 8 and 0 <= nc < 8 and mask[nr][nc] and not visited[nr][nc]:
                        visited[nr][nc] = True
                        queue.append((nr, nc))
            if size > best:
                best = size
    return best


# ---------------------------------------------------------------------------
# 3. Chromatic R-G / B-G Bayer Residual Correlation Analyzer
# ---------------------------------------------------------------------------


def analyze_chromatic_bayer(
    rgba: bytes | bytearray, orig_width: int, orig_height: int
) -> ChromaticReport:
    """Chromatic R-G / B-G high-pass Bayer residual correlation analyzer."""
    w = int(orig_width)
    h = int(orig_height)
    expected = w * h * 4
    if w < 16 or h < 16 or len(rgba) < expected:
        return ChromaticReport(
            is_grayscale=True,
            corr_rg_hp=0.0,
            corr_bg_hp=0.0,
            corr_diff_rg_bg=0.0,
            signal=DetectionSignal.new(
                "chromatic_bayer_residual",
                "forensics",
                0.0,
                0.12,
                "Frame too small for chromatic Bayer analysis",
            ),
        )

    cw = min(w, MAX_WORK_DIM)
    ch = min(h, MAX_WORK_DIM)
    x0 = (w - cw) // 2
    y0 = (h - ch) // 2

    n_inner = (cw - 2) * (ch - 2)
    r_hp = [0.0] * n_inner
    g_hp = [0.0] * n_inner
    b_hp = [0.0] * n_inner
    chroma_energy = 0.0

    mv = memoryview(rgba)
    row_stride = w * 4
    x0_4 = x0 * 4
    x1_4 = (x0 + cw) * 4

    # Extract per-row RGB slices in C for crisp pure-Python speed.
    rows_r = [mv[(y0 + y) * row_stride + x0_4 : (y0 + y) * row_stride + x1_4 : 4] for y in range(ch)]
    rows_g = [mv[(y0 + y) * row_stride + x0_4 + 1 : (y0 + y) * row_stride + x1_4 : 4] for y in range(ch)]
    rows_b = [mv[(y0 + y) * row_stride + x0_4 + 2 : (y0 + y) * row_stride + x1_4 : 4] for y in range(ch)]

    idx = 0
    for y in range(1, ch - 1):
        rm_r, r0_r, rp_r = rows_r[y - 1], rows_r[y], rows_r[y + 1]
        rm_g, r0_g, rp_g = rows_g[y - 1], rows_g[y], rows_g[y + 1]
        rm_b, r0_b, rp_b = rows_b[y - 1], rows_b[y], rows_b[y + 1]
        for x in range(1, cw - 1):
            rc = r0_r[x]
            gc = r0_g[x]
            bc = r0_b[x]
            chroma_energy += abs(rc - gc) + abs(bc - gc)

            vr = (4 * rc - rm_r[x] - rp_r[x] - r0_r[x - 1] - r0_r[x + 1]) * 0.25
            vg = (4 * gc - rm_g[x] - rp_g[x] - r0_g[x - 1] - r0_g[x + 1]) * 0.25
            vb = (4 * bc - rm_b[x] - rp_b[x] - r0_b[x - 1] - r0_b[x + 1]) * 0.25
            r_hp[idx] = 16.0 if vr > 16.0 else (-16.0 if vr < -16.0 else vr)
            g_hp[idx] = 16.0 if vg > 16.0 else (-16.0 if vg < -16.0 else vg)
            b_hp[idx] = 16.0 if vb > 16.0 else (-16.0 if vb < -16.0 else vb)
            idx += 1

    mean_chroma = chroma_energy / max(1, n_inner)
    if mean_chroma < 1.5:
        return ChromaticReport(
            is_grayscale=True,
            corr_rg_hp=1.0,
            corr_bg_hp=1.0,
            corr_diff_rg_bg=0.0,
            signal=DetectionSignal.new(
                "chromatic_bayer_residual",
                "forensics",
                0.0,
                0.12,
                "Grayscale/achromatic frame; chromatic residual neutral",
            ),
        )

    corr_rg_hp = _pearson_corr(r_hp, g_hp)
    corr_bg_hp = _pearson_corr(b_hp, g_hp)
    rg_diff = [r - g for r, g in zip(r_hp, g_hp)]
    bg_diff = [b - g for b, g in zip(b_hp, g_hp)]
    corr_diff_rg_bg = _pearson_corr(rg_diff, bg_diff)

    min_ch_corr = min(corr_rg_hp, corr_bg_hp)
    desync_score = linear_ramp(0.22 - min_ch_corr, 0.0, 0.35) if _var_of(g_hp) > 1.5 else 0.0
    anti_corr_score = linear_ramp(-0.55 - corr_diff_rg_bg, 0.0, 0.35)
    score = clamp(max(desync_score, anti_corr_score), 0.0, 1.0)
    detail = f"corr_rg={corr_rg_hp:.3f}, corr_bg={corr_bg_hp:.3f}, corr_diff={corr_diff_rg_bg:.3f}"

    return ChromaticReport(
        is_grayscale=False,
        corr_rg_hp=corr_rg_hp,
        corr_bg_hp=corr_bg_hp,
        corr_diff_rg_bg=corr_diff_rg_bg,
        signal=DetectionSignal.new("chromatic_bayer_residual", "forensics", score, 0.12, detail),
    )


def _pearson_corr(a: list[float], b: list[float]) -> float:
    n = min(len(a), len(b))
    if n < 4:
        return 0.0
    ma = sum(a[:n]) / n
    mb = sum(b[:n]) / n
    cov = 0.0
    va = 0.0
    vb = 0.0
    for x, y in zip(a[:n], b[:n]):
        da = x - ma
        db = y - mb
        cov += da * db
        va += da * da
        vb += db * db
    denom = math.sqrt(va * vb)
    if denom < 1e-12:
        return 0.0
    return clamp(cov / denom, -1.0, 1.0)


def _var_of(vals: list[float]) -> float:
    n = len(vals)
    if n == 0:
        return 0.0
    mean = sum(vals) / n
    return sum((v - mean) ** 2 for v in vals) / n
