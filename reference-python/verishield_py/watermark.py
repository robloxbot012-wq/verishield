"""Offline 2-level 2D Haar DWT, 8x8 DCT-II mid-frequency, and LSB watermark analyzers.

1-to-1 educational Python 3.12 stdlib mirror of
`core-rust/crates/verishield-media/src/watermark.rs`.

Mathematical Summary
--------------------

1. **2-Level 2D Haar Discrete Wavelet Transform (DWT)** (weight ``0.28``):
   For every non-overlapping 2x2 pixel block ``[[a, b], [c, d]]``:

   .. code-block:: text

       LL = 0.5 * (a + b + c + d)   (low-pass approximation -> feeds Level 2)
       LH = 0.5 * (a + b - c - d)   (horizontal edge detail)
       HL = 0.5 * (a - b + c - d)   (vertical edge detail)
       HH = 0.5 * (a - b - c + d)   (diagonal high-pass detail)

   From Level 1 and Level 2 subband energies ``E(S) = mean(S^2)``:
     - Diagonal ratios: ``rho_diag_k = E(HH_k) / (0.5 * (E(LH_k) + E(HL_k)) + eps)``
     - Mid-band ratio: ``mid_band_ratio = E(HH_2) / (E(HH_1) + E(HH_2) + eps)``
     - Excess kurtosis: ``kappa(S) = E[(S - mu)^4] / Var(S)^2 - 3``
     - Dense periodic autocorrelation on ``HH_1`` / ``HH_2`` excluding all 8-pixel JPEG
       multiples (L1 lags divisible by 4; L2 lags divisible by 2), detecting SynthID-class
       invisible watermarks even after JPEG Q=75 recompression.

2. **8x8 Orthonormal DCT-II Mid-Frequency Analysis** (weight ``0.22`` combined w/ LSB):
   Each 8x8 level-shifted luminance block ``B - 128`` is transformed via the separable
   orthonormal DCT-II basis ``C[u][x] = alpha(u) * cos((2x + 1) * u * pi / 16)``:
     - **Coherent block-mean bias**: ``|mean(D[u,v])| / sqrt(E[u,v] + 1)`` across interior
       mid-band bins ``(5 <= u+v <= 8, u >= 1, v >= 1)``. Symmetric JPEG quantization
       preserves zero mean, whereas phase-locked additive DCT watermarks induce bias.
     - **Isolated diagonal spike**: compares ``E[u,v]`` against the median energy of its
       same-diagonal peers ``u' + v' == u + v``, catching fixed-bin blind watermarks.

3. **Textured-Region LSB Plane Steganography** (native 1:1 center crop):
   Evaluated strictly on textured pixels (excluding flat UI/solid regions) to prevent
   false positives on screenshots:
     - **Shannon entropy** ``H = -(p0 log2 p0 + p1 log2 p1)`` (catches zeroed/stripped LSBs).
     - **Periodic LSB autocorrelation** across lags ``(2,0), (0,2), (3,0), (4,0), (0,4), (8,0), (2,2)``.
     - **Pair-of-Values (PoV) Chi-Square & Staircase Equalization**: random LSB replacement
       equalizes adjacent histogram bins ``(h[2k], h[2k+1])``, driving ``reduced_chi2 <= 1.55``
       while collapsing ``within_pair / cross_pair < 0.62``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from .core import DetectionSignal, clamp, linear_ramp

#: Maximum working dimension for bounded-latency frame analysis.
MAX_WORK_DIM: int = 256


@dataclass
class WorkingLuma:
    """Extracted BT.601 grayscale luminance plane and working dimensions."""

    luma: list[float]
    width: int
    height: int


@dataclass
class DwtReport:
    """Metrics produced by 2-level 2D Haar DWT invisible watermark analysis."""

    r_hf_level1: float
    rho_diag_level1: float
    rho_diag_level2: float
    mid_band_ratio: float
    hh1_excess_kurtosis: float
    hh2_excess_kurtosis: float
    max_periodic_autocorr: float
    signal: DetectionSignal


@dataclass
class DctLsbReport:
    """Metrics produced by 8x8 DCT-II mid-frequency and LSB plane analysis."""

    dct_gamma_high_mid: float
    dct_gamma_mid_low: float
    dct_max_coherent_bias: float
    dct_max_isolated_spike: float
    lsb_entropy_bits: float
    lsb_max_autocorr: float
    lsb_pov_staircase_ratio: float
    signal: DetectionSignal


# Precompute orthonormal 8x8 1D DCT-II basis matrix C[u][x] once at import time.
_COS_MAT_8: tuple[tuple[float, ...], ...] = tuple(
    tuple(
        (math.sqrt(1.0 / 8.0) if u == 0 else math.sqrt(2.0 / 8.0))
        * math.cos((2 * x + 1) * u * math.pi / 16.0)
        for x in range(8)
    )
    for u in range(8)
)


# ---------------------------------------------------------------------------
# Luminance Extraction Helpers (mirroring `watermark.rs`)
# ---------------------------------------------------------------------------


def extract_working_luma(rgba: bytes | bytearray, width: int, height: int) -> WorkingLuma | None:
    """Converts RGBA8888 pixels to BT.601 luminance (`Y = 0.299R + 0.587G + 0.114B`).

    Frames up to `256x256` stay at exact 1:1 resolution; larger frames are box-averaged
    down to `<= 256` (rounded down to a multiple of 8) for bounded latency.
    """
    w = int(width)
    h = int(height)
    if w < 16 or h < 16:
        return None
    expected_len = w * h * 4
    if len(rgba) < expected_len:
        return None

    mv = memoryview(rgba)[:expected_len]
    if w <= MAX_WORK_DIM and h <= MAX_WORK_DIM:
        luma = [
            0.299 * r + 0.587 * g + 0.114 * b
            for r, g, b in zip(mv[0::4], mv[1::4], mv[2::4])
        ]
        return WorkingLuma(luma=luma, width=w, height=h)

    scale = MAX_WORK_DIM / float(max(w, h))
    out_w = max(16, int(clamp(math.floor(w * scale), 16.0, float(MAX_WORK_DIM))) & ~7)
    out_h = max(16, int(clamp(math.floor(h * scale), 16.0, float(MAX_WORK_DIM))) & ~7)

    # Precompute box ranges once per axis for exact parity and fast pure-Python execution.
    y_ranges = [((oy * h) // out_h, min(h, max((oy * h) // out_h + 1, ((oy + 1) * h) // out_h))) for oy in range(out_h)]
    x_ranges = [((ox * w) // out_w, min(w, max((ox * w) // out_w + 1, ((ox + 1) * w) // out_w))) for ox in range(out_w)]

    luma = [0.0] * (out_w * out_h)
    row_stride = w * 4
    for oy, (y0, y1) in enumerate(y_ranges):
        row_out = oy * out_w
        ny = y1 - y0
        for ox, (x0, x1) in enumerate(x_ranges):
            sum_r = 0
            sum_g = 0
            sum_b = 0
            x0_4 = x0 * 4
            x1_4 = x1 * 4
            for sy in range(y0, y1):
                base = sy * row_stride
                row_seg = mv[base + x0_4 : base + x1_4]
                sum_r += sum(row_seg[0::4])
                sum_g += sum(row_seg[1::4])
                sum_b += sum(row_seg[2::4])
            count = ny * (x1 - x0)
            luma[row_out + ox] = (0.299 * sum_r + 0.587 * sum_g + 0.114 * sum_b) / count

    return WorkingLuma(luma=luma, width=out_w, height=out_h)


def extract_native_center_luma(
    rgba: bytes | bytearray, width: int, height: int
) -> WorkingLuma | None:
    """Extracts an un-resampled 1:1 native center BT.601 luminance crop capped at `256x256`.

    Preserves exact pixel-level CMOS sensor noise and 8x8 JPEG block grids on high-res frames.
    """
    w = int(width)
    h = int(height)
    if w < 16 or h < 16:
        return None
    expected_len = w * h * 4
    if len(rgba) < expected_len:
        return None

    cw = min(w, MAX_WORK_DIM)
    ch = min(h, MAX_WORK_DIM)
    x0 = (w - cw) // 2
    y0 = (h - ch) // 2
    mv = memoryview(rgba)
    row_stride = w * 4
    x0_4 = x0 * 4
    x1_4 = (x0 + cw) * 4

    luma: list[float] = []
    luma_extend = luma.extend
    for y in range(ch):
        base = (y0 + y) * row_stride
        row_seg = mv[base + x0_4 : base + x1_4]
        luma_extend(
            0.299 * r + 0.587 * g + 0.114 * b
            for r, g, b in zip(row_seg[0::4], row_seg[1::4], row_seg[2::4])
        )
    return WorkingLuma(luma=luma, width=cw, height=ch)


# ---------------------------------------------------------------------------
# 1. 2-Level 2D Haar DWT Watermark Analyzer
# ---------------------------------------------------------------------------

_L1_LAGS: tuple[tuple[int, int], ...] = (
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
)

_L2_HH_LAGS: tuple[tuple[int, int], ...] = (
    (3, 3),
    (3, -3),
    (5, 5),
    (3, 0),
    (0, 3),
    (5, 0),
    (0, 5),
)


def analyze_haar_dwt(luma: list[float], width: int, height: int) -> DwtReport:
    """Runs 2-level 2D Haar DWT invisible watermark analysis (`width >= 16, height >= 16`)."""
    if width < 16 or height < 16 or len(luma) < width * height:
        return DwtReport(
            r_hf_level1=0.0,
            rho_diag_level1=0.0,
            rho_diag_level2=0.0,
            mid_band_ratio=0.0,
            hh1_excess_kurtosis=0.0,
            hh2_excess_kurtosis=0.0,
            max_periodic_autocorr=0.0,
            signal=DetectionSignal.new(
                "haar_dwt_watermark",
                "watermark",
                0.0,
                0.28,
                "Frame too small for 2-level 2D Haar DWT",
            ),
        )

    ll1, lh1, hl1, hh1, w1, h1 = _haar_dwt_level(luma, width, height)
    _ll2, lh2, hl2, hh2, w2, h2 = _haar_dwt_level(ll1, w1, h1)

    e_ll1 = _mean_sq(ll1)
    e_lh1 = _mean_sq(lh1)
    e_hl1 = _mean_sq(hl1)
    e_hh1 = _mean_sq(hh1)

    e_lh2 = _mean_sq(lh2)
    e_hl2 = _mean_sq(hl2)
    e_hh2 = _mean_sq(hh2)

    eps = 1e-9
    r_hf_level1 = (e_lh1 + e_hl1 + e_hh1) / (e_ll1 + e_lh1 + e_hl1 + e_hh1 + eps)
    rho_diag_level1 = e_hh1 / (0.5 * (e_lh1 + e_hl1) + eps)
    rho_diag_level2 = e_hh2 / (0.5 * (e_lh2 + e_hl2) + eps)
    mid_band_ratio = e_hh2 / (e_hh1 + e_hh2 + eps)

    hh1_excess_kurtosis = _excess_kurtosis(hh1)
    hh2_excess_kurtosis = _excess_kurtosis(hh2)

    hh1_active = _active_fraction(hh1, 0.25)
    hh2_active = _active_fraction(hh2, 0.25)
    max_ac_l1 = 0.0
    if e_hh1 > 0.35 and rho_diag_level1 > 0.10 and hh1_active >= 0.30 and hh1_excess_kurtosis < 20.0:
        for dx, dy in _L1_LAGS:
            ac = abs(_subband_autocorr(hh1, w1, h1, dx, dy))
            if ac > max_ac_l1:
                max_ac_l1 = ac
    max_ac_l2 = 0.0
    if e_hh2 > 0.35 and rho_diag_level2 > 0.12 and hh2_active >= 0.30 and hh2_excess_kurtosis < 20.0:
        for dx, dy in _L2_HH_LAGS:
            ac = abs(_subband_autocorr(hh2, w2, h2, dx, dy))
            if ac > max_ac_l2:
                max_ac_l2 = ac
    max_autocorr = max(max_ac_l1, max_ac_l2)

    periodic_score = linear_ramp(max_autocorr, 0.28, 0.56)
    multiscale_periodic_score = (
        linear_ramp(0.5 * (max_ac_l1 + max_ac_l2), 0.18, 0.38)
        if (max_ac_l1 >= 0.18 and max_ac_l2 >= 0.18)
        else 0.0
    )
    diag_excess_l1 = linear_ramp(rho_diag_level1, 1.25, 1.95) if e_hh1 > 0.80 else 0.0
    diag_excess_l2 = linear_ramp(rho_diag_level2, 1.20, 1.90) if e_hh2 > 0.80 else 0.0
    diag_excess_score = max(diag_excess_l1, diag_excess_l2)

    if e_hh2 > 1.00 and mid_band_ratio > 0.57 and rho_diag_level2 > 0.74 and hh2_active >= 0.35:
        ratio_s = linear_ramp(mid_band_ratio, 0.57, 0.75)
        diag_s = linear_ramp(rho_diag_level2, 0.74, 1.12)
        kurt_s = linear_ramp(1.4 - hh2_excess_kurtosis, 0.0, 1.6)
        midband_wm_score = clamp(0.40 * ratio_s + 0.35 * diag_s + 0.25 * kurt_s, 0.0, 1.0)
    else:
        midband_wm_score = 0.0

    score = clamp(
        max(periodic_score, multiscale_periodic_score, diag_excess_score, midband_wm_score),
        0.0,
        1.0,
    )
    detail = (
        f"rho_diag1={rho_diag_level1:.3f}, rho_diag2={rho_diag_level2:.3f}, "
        f"mid_ratio={mid_band_ratio:.3f}, kurt_hh2={hh2_excess_kurtosis:.2f}, "
        f"autocorr={max_autocorr:.3f}"
    )

    return DwtReport(
        r_hf_level1=r_hf_level1,
        rho_diag_level1=rho_diag_level1,
        rho_diag_level2=rho_diag_level2,
        mid_band_ratio=mid_band_ratio,
        hh1_excess_kurtosis=hh1_excess_kurtosis,
        hh2_excess_kurtosis=hh2_excess_kurtosis,
        max_periodic_autocorr=max_autocorr,
        signal=DetectionSignal.new("haar_dwt_watermark", "watermark", score, 0.28, detail),
    )


def _haar_dwt_level(
    img: list[float], w: int, h: int
) -> tuple[list[float], list[float], list[float], list[float], int, int]:
    w2 = w // 2
    h2 = h // 2
    n = w2 * h2
    ll = [0.0] * n
    lh = [0.0] * n
    hl = [0.0] * n
    hh = [0.0] * n

    idx = 0
    for i in range(h2):
        r0 = (2 * i) * w
        r1 = r0 + w
        for j in range(w2):
            c0 = 2 * j
            a = img[r0 + c0]
            b = img[r0 + c0 + 1]
            c = img[r1 + c0]
            d = img[r1 + c0 + 1]
            ab_sum = a + b
            cd_sum = c + d
            ab_diff = a - b
            cd_diff = c - d
            ll[idx] = 0.5 * (ab_sum + cd_sum)
            lh[idx] = 0.5 * (ab_sum - cd_sum)
            hl[idx] = 0.5 * (ab_diff + cd_diff)
            hh[idx] = 0.5 * (ab_diff - cd_diff)
            idx += 1

    return ll, lh, hl, hh, w2, h2


def _mean_sq(vals: list[float]) -> float:
    if not vals:
        return 0.0
    return sum(v * v for v in vals) / len(vals)


def _active_fraction(vals: list[float], min_abs: float) -> float:
    if not vals:
        return 0.0
    active = sum(1 for v in vals if abs(v) > min_abs)
    return active / len(vals)


def _excess_kurtosis(vals: list[float]) -> float:
    n = len(vals)
    if n < 8:
        return 0.0
    mean = sum(vals) / n
    m2 = 0.0
    m4 = 0.0
    for v in vals:
        d = v - mean
        d2 = d * d
        m2 += d2
        m4 += d2 * d2
    m2 /= n
    m4 /= n
    if m2 < 1e-10:
        return 0.0
    return (m4 / (m2 * m2)) - 3.0


def _subband_autocorr(sub: list[float], w: int, h: int, dx: int, dy: int) -> float:
    x_start = -dx if dx < 0 else 0
    x_end = max(0, w - dx) if dx > 0 else w
    y_start = -dy if dy < 0 else 0
    y_end = max(0, h - dy) if dy > 0 else h
    if x_start >= x_end or y_start >= y_end:
        return 0.0

    count = (y_end - y_start) * (x_end - x_start)
    if count < 16:
        return 0.0

    row_len = x_end - x_start
    sum_a = 0.0
    sum_b = 0.0
    for y in range(y_start, y_end):
        off_a = y * w + x_start
        off_b = (y + dy) * w + (x_start + dx)
        sum_a += sum(sub[off_a : off_a + row_len])
        sum_b += sum(sub[off_b : off_b + row_len])

    mean_a = sum_a / count
    mean_b = sum_b / count

    cov = 0.0
    var_a = 0.0
    var_b = 0.0
    for y in range(y_start, y_end):
        off_a = y * w + x_start
        off_b = (y + dy) * w + (x_start + dx)
        for a, b in zip(sub[off_a : off_a + row_len], sub[off_b : off_b + row_len]):
            da = a - mean_a
            db = b - mean_b
            cov += da * db
            var_a += da * da
            var_b += db * db

    denom = math.sqrt(var_a * var_b)
    if denom < 1e-9:
        return 0.0
    return clamp(cov / denom, -1.0, 1.0)


# ---------------------------------------------------------------------------
# 2. 8x8 DCT-II Mid-Frequency & LSB Plane Steganography Analyzer
# ---------------------------------------------------------------------------


def analyze_dct_and_lsb(
    rgba: bytes | bytearray,
    orig_width: int,
    orig_height: int,
    luma: list[float],
    work_width: int,
    work_height: int,
) -> DctLsbReport:
    """Runs 8x8 orthonormal DCT-II mid-frequency anomaly & LSB plane analysis."""
    gamma_hm, gamma_ml, max_bias, max_spike, dct_score = _analyze_dct_8x8(
        luma, work_width, work_height
    )
    lsb_entropy, lsb_autocorr, pov_stair, lsb_score = _analyze_lsb_plane(
        rgba, int(orig_width), int(orig_height)
    )

    combined = clamp(max(dct_score, lsb_score), 0.0, 1.0)
    detail = (
        f"dct_bias={max_bias:.3f}, dct_spike={max_spike:.2f}, "
        f"lsb_H={lsb_entropy:.3f}, lsb_ac={lsb_autocorr:.3f}, pov_stair={pov_stair:.3f}"
    )

    return DctLsbReport(
        dct_gamma_high_mid=gamma_hm,
        dct_gamma_mid_low=gamma_ml,
        dct_max_coherent_bias=max_bias,
        dct_max_isolated_spike=max_spike,
        lsb_entropy_bits=lsb_entropy,
        lsb_max_autocorr=lsb_autocorr,
        lsb_pov_staircase_ratio=pov_stair,
        signal=DetectionSignal.new("dct_lsb_watermark", "watermark", combined, 0.22, detail),
    )


def _analyze_dct_8x8(
    luma: list[float], w: int, h: int
) -> tuple[float, float, float, float, float]:
    bx = w // 8
    by = h // 8
    n_blocks = bx * by
    if n_blocks < 16:
        return (0.0, 0.0, 0.0, 0.0, 0.0)

    c_mat = _COS_MAT_8
    c0, c1, c2, c3, c4, c5, c6, c7 = c_mat

    sum_val = [[0.0] * 8 for _ in range(8)]
    sum_sq = [[0.0] * 8 for _ in range(8)]
    temp = [[0.0] * 8 for _ in range(8)]

    for by_i in range(by):
        y0 = by_i * 8
        for bx_i in range(bx):
            x0 = bx_i * 8
            # Row-wise 1D DCT-II (unrolled 8-tap dot product for crisp speed in pure Python).
            for r in range(8):
                off = (y0 + r) * w + x0
                p0 = luma[off] - 128.0
                p1 = luma[off + 1] - 128.0
                p2 = luma[off + 2] - 128.0
                p3 = luma[off + 3] - 128.0
                p4 = luma[off + 4] - 128.0
                p5 = luma[off + 5] - 128.0
                p6 = luma[off + 6] - 128.0
                p7 = luma[off + 7] - 128.0
                tr = temp[r]
                tr[0] = c0[0]*p0 + c0[1]*p1 + c0[2]*p2 + c0[3]*p3 + c0[4]*p4 + c0[5]*p5 + c0[6]*p6 + c0[7]*p7
                tr[1] = c1[0]*p0 + c1[1]*p1 + c1[2]*p2 + c1[3]*p3 + c1[4]*p4 + c1[5]*p5 + c1[6]*p6 + c1[7]*p7
                tr[2] = c2[0]*p0 + c2[1]*p1 + c2[2]*p2 + c2[3]*p3 + c2[4]*p4 + c2[5]*p5 + c2[6]*p6 + c2[7]*p7
                tr[3] = c3[0]*p0 + c3[1]*p1 + c3[2]*p2 + c3[3]*p3 + c3[4]*p4 + c3[5]*p5 + c3[6]*p6 + c3[7]*p7
                tr[4] = c4[0]*p0 + c4[1]*p1 + c4[2]*p2 + c4[3]*p3 + c4[4]*p4 + c4[5]*p5 + c4[6]*p6 + c4[7]*p7
                tr[5] = c5[0]*p0 + c5[1]*p1 + c5[2]*p2 + c5[3]*p3 + c5[4]*p4 + c5[5]*p5 + c5[6]*p6 + c5[7]*p7
                tr[6] = c6[0]*p0 + c6[1]*p1 + c6[2]*p2 + c6[3]*p3 + c6[4]*p4 + c6[5]*p5 + c6[6]*p6 + c6[7]*p7
                tr[7] = c7[0]*p0 + c7[1]*p1 + c7[2]*p2 + c7[3]*p3 + c7[4]*p4 + c7[5]*p5 + c7[6]*p6 + c7[7]*p7

            # Column-wise 1D DCT-II.
            t0, t1, t2, t3, t4, t5, t6, t7 = temp
            for u in range(8):
                cu = c_mat[u]
                cu0, cu1, cu2, cu3, cu4, cu5, cu6, cu7 = cu
                sv_u = sum_val[u]
                sq_u = sum_sq[u]
                for v in range(8):
                    acc = (
                        cu0 * t0[v]
                        + cu1 * t1[v]
                        + cu2 * t2[v]
                        + cu3 * t3[v]
                        + cu4 * t4[v]
                        + cu5 * t5[v]
                        + cu6 * t6[v]
                        + cu7 * t7[v]
                    )
                    sv_u[v] += acc
                    sq_u[v] += acc * acc

    nb = float(n_blocks)
    energy = [[sum_sq[u][v] / nb for v in range(8)] for u in range(8)]
    mean = [[sum_val[u][v] / nb for v in range(8)] for u in range(8)]

    low_sum = 0.0
    low_cnt = 0
    mid_sum = 0.0
    mid_cnt = 0
    high_sum = 0.0
    high_cnt = 0
    for u in range(8):
        for v in range(8):
            k = u + v
            if 1 <= k <= 4:
                low_sum += energy[u][v]
                low_cnt += 1
            elif 5 <= k <= 8:
                mid_sum += energy[u][v]
                mid_cnt += 1
            elif 9 <= k <= 14:
                high_sum += energy[u][v]
                high_cnt += 1

    e_low = low_sum / low_cnt
    e_mid = mid_sum / mid_cnt
    e_high = high_sum / high_cnt
    eps = 1e-9
    gamma_hm = e_high / (e_mid + eps)
    gamma_ml = e_mid / (e_low + eps)

    # 1. Coherent block-mean bias across interior mid-band AC bins (5 <= u+v <= 8, u>=1, v>=1).
    max_bias = 0.0
    interior_mid_energies: list[tuple[int, int, float]] = []
    mid_biases: list[float] = []
    for u in range(1, 8):
        for v in range(1, 8):
            k = u + v
            if 5 <= k <= 8:
                e = energy[u][v]
                interior_mid_energies.append((u, v, e))
                if e > 4.0:
                    b = abs(mean[u][v]) / math.sqrt(e + 1.0)
                    mid_biases.append(b)
                    if e > 6.0 and b > max_bias:
                        max_bias = b

    # 2. Isolated mid-band frequency spike relative to same-diagonal interior neighbors.
    max_spike = 0.0
    for u, v, e in interior_mid_energies:
        if e < 12.0:
            continue
        target_k = u + v
        peers = sorted(
            pe
            for pu, pv, pe in interior_mid_energies
            if (pu != u or pv != v) and (pu + pv == target_k)
        )
        if len(peers) >= 3:
            med = peers[len(peers) // 2]
            ratio = e / (med + 1.5)
            if ratio > max_spike:
                max_spike = ratio

    # 3. Multi-bin subtle mid-band coherent bias (top-4 mean across interior mid-band AC bins).
    if n_blocks >= 64 and len(mid_biases) >= 4:
        mid_biases.sort(reverse=True)
        top4_mean = (mid_biases[0] + mid_biases[1] + mid_biases[2] + mid_biases[3]) * 0.25
        multibin_bias_score = linear_ramp(top4_mean, 0.26, 0.44)
    else:
        multibin_bias_score = 0.0

    bias_thresh_lo = 0.36 if n_blocks >= 64 else 0.50
    bias_thresh_hi = 0.62 if n_blocks >= 64 else 0.78
    bias_score = linear_ramp(max_bias, bias_thresh_lo, bias_thresh_hi)
    spike_score = linear_ramp(max_spike, 6.0, 12.5)

    dct_score = clamp(max(bias_score, spike_score, multibin_bias_score), 0.0, 1.0)
    return (gamma_hm, gamma_ml, max_bias, max_spike, dct_score)


def _analyze_lsb_plane(
    rgba: bytes | bytearray, w: int, h: int
) -> tuple[float, float, float, float]:
    expected = w * h * 4
    if w < 16 or h < 16 or expected == 0 or len(rgba) < expected:
        return (1.0, 0.0, 1.0, 0.0)

    cw = min(w, MAX_WORK_DIM)
    ch = min(h, MAX_WORK_DIM)
    x0 = (w - cw) // 2
    y0 = (h - ch) // 2

    textured_lsb_ones = 0
    textured_count = 0
    hist_r = [0] * 256
    hist_g = [0] * 256
    hist_b = [0] * 256
    # Signed masked green-channel LSB: +1 or -1 on textured pixels, 0 on flat pixels.
    # Product a*b is non-zero iff BOTH pixels are textured, making lag autocorr exact & fast.
    lsb_masked = [0] * (cw * ch)

    mv = memoryview(rgba)
    row_stride = w * 4
    x0_4 = x0 * 4
    x1_4 = (x0 + cw) * 4

    for y in range(ch):
        base = (y0 + y) * row_stride
        row_bytes = mv[base + x0_4 : base + x1_4]
        out_row = y * cw
        prev_r = row_bytes[0] >> 1
        prev_g = row_bytes[1] >> 1
        prev_b = row_bytes[2] >> 1
        for x in range(1, cw):
            off = x * 4
            r = row_bytes[off]
            g = row_bytes[off + 1]
            b = row_bytes[off + 2]
            r7 = r >> 1
            g7 = g >> 1
            b7 = b >> 1
            if r7 != prev_r or g7 != prev_g or b7 != prev_b:
                idx = out_row + x
                lsb_masked[idx] = 1 if (g & 1) else -1
                textured_count += 3
                textured_lsb_ones += (r & 1) + (g & 1) + (b & 1)
                hist_r[r] += 1
                hist_g[g] += 1
                hist_b[b] += 1
            prev_r = r7
            prev_g = g7
            prev_b = b7

    if textured_count < 600:
        return (1.0, 0.0, 1.0, 0.0)

    # 1. Textured-region LSB Shannon entropy.
    p1 = textured_lsb_ones / textured_count
    p0 = 1.0 - p1
    entropy = -(
        (p1 * math.log2(p1) if p1 > 0.0 else 0.0)
        + (p0 * math.log2(p0) if p0 > 0.0 else 0.0)
    )
    low_entropy_score = linear_ramp(0.75 - entropy, 0.0, 0.45)

    # 2. Periodic / tiled LSB watermark autocorrelation on textured pixels (lags >= 2).
    max_lsb_ac = 0.0
    for dx, dy in ((2, 0), (0, 2), (3, 0), (4, 0), (0, 4), (8, 0), (2, 2)):
        prod = 0
        cnt = 0
        y_lim = max(0, ch - dy)
        x_lim = max(0, cw - dx)
        for y in range(y_lim):
            off1 = y * cw
            off2 = (y + dy) * cw + dx
            row_a = lsb_masked[off1 : off1 + x_lim]
            row_b = lsb_masked[off2 : off2 + x_lim]
            for a, b in zip(row_a, row_b):
                if a and b:
                    prod += a * b
                    cnt += 1
        if cnt >= 256:
            ac = abs(prod / cnt)
            if ac > max_lsb_ac:
                max_lsb_ac = ac
    periodic_lsb_score = linear_ramp(max_lsb_ac, 0.34, 0.62)

    # 3. Pair-of-Values (PoV) Chi-Square + Histogram Staircase Equalization test.
    best_stair_score = 0.0
    min_stair_ratio = 1.0
    for ch_hist in (hist_r, hist_g, hist_b):
        chi2 = 0.0
        df = 0
        within_pair = 0.0
        cross_pair = 0.0
        for k in range(128):
            h0 = float(ch_hist[2 * k])
            h1 = float(ch_hist[2 * k + 1])
            s = h0 + h1
            if s >= 12.0:
                exp = 0.5 * s
                d0 = h0 - exp
                d1 = h1 - exp
                chi2 += (d0 * d0) / exp + (d1 * d1) / exp
                df += 1
            within_pair += abs(h1 - h0)
            if k + 1 < 128:
                h2 = float(ch_hist[2 * k + 2])
                cross_pair += abs(h2 - h1)
        if df >= 36 and cross_pair > 200.0:
            reduced_chi2 = chi2 / df
            stair_ratio = within_pair / (cross_pair + 1e-9)
            if stair_ratio < min_stair_ratio:
                min_stair_ratio = stair_ratio
            if reduced_chi2 <= 1.55 and stair_ratio < 0.62:
                s_score = linear_ramp(0.62 - stair_ratio, 0.0, 0.28)
                if s_score > best_stair_score:
                    best_stair_score = s_score

    lsb_score = clamp(max(low_entropy_score, periodic_lsb_score, best_stair_score), 0.0, 1.0)
    return (entropy, max_lsb_ac, min_stair_ratio, lsb_score)
