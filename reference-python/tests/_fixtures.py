"""Shared deterministic media, container, and acoustic test fixtures (stdlib only).

Matches the exact deterministic synthesis generators in `verishield-media/src/lib.rs`
and `verishield-voice/src/lib.rs` so parity and adversarial tests are 100% reproducible.
"""

from __future__ import annotations

import math
import struct
import zlib

from verishield_py.provenance import zlib_compress_stored

# ---------------------------------------------------------------------------
# Deterministic PRNGs (matching Rust test suites)
# ---------------------------------------------------------------------------


class Lcg64:
    """Exact 64-bit LCG matching `verishield-media/src/lib.rs`."""

    MASK = (1 << 64) - 1

    def __init__(self, seed: int) -> None:
        self.state = ((seed * 6364136223846793005) + 1442695040888963407) & self.MASK

    def next_u64(self) -> int:
        self.state = ((self.state * 6364136223846793005) + 1442695040888963407) & self.MASK
        return self.state

    def next_f64(self) -> float:
        return (self.next_u64() >> 11) / float(1 << 53)

    def gaussian(self, sigma: float) -> float:
        u1 = max(self.next_f64(), 1e-12)
        u2 = self.next_f64()
        return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2) * sigma


class XorShift64:
    """Exact Xorshift64 PRNG matching `verishield-voice/src/lib.rs`."""

    MASK = (1 << 64) - 1

    def __init__(self, seed: int) -> None:
        self.state = (0x9E3779B97F4A7C15 if seed == 0 else seed) & self.MASK

    def next_u64(self) -> int:
        x = self.state
        x = (x ^ (x << 13)) & self.MASK
        x = (x ^ (x >> 7)) & self.MASK
        x = (x ^ (x << 17)) & self.MASK
        self.state = x
        return x

    def uniform(self) -> float:
        return ((self.next_u64() >> 11) / float(1 << 53)) * 2.0 - 1.0

    def gaussian(self) -> float:
        s = sum(self.uniform() for _ in range(6))
        return s * math.sqrt(0.5)


# ---------------------------------------------------------------------------
# Realistic Image & Container Fixtures
# ---------------------------------------------------------------------------


def make_authentic_photo(w: int, h: int, seed: int, noise_sigma: float) -> bytes:
    """Generates a multi-scale natural camera photograph with CMOS shot noise."""
    rng = Lcg64(seed)
    modes = []
    for _ in range(28):
        fx = (rng.next_f64() * 6.0 + 0.4) * (1.0 if rng.next_f64() < 0.5 else -1.0)
        fy = (rng.next_f64() * 6.0 + 0.4) * (1.0 if rng.next_f64() < 0.5 else -1.0)
        freq = math.hypot(fx, fy)
        amp = (24.0 / (freq**1.35 + 0.4)) * (0.5 + rng.next_f64())
        phase = rng.next_f64() * 2.0 * math.pi
        modes.append((fx, fy, amp, phase))

    edge_x = w * (0.28 + 0.44 * rng.next_f64())
    edge_y = h * (0.28 + 0.44 * rng.next_f64())
    obj_r = min(w, h) * (0.18 + 0.12 * rng.next_f64())

    out = bytearray(w * h * 4)
    idx = 0
    two_pi = 2.0 * math.pi
    for y in range(h):
        yn = y / float(h)
        dy = y - edge_y
        dy2 = dy * dy
        for x in range(w):
            xn = x / float(w)
            base = 115.0 + 30.0 * (xn - 0.5) - 22.0 * (yn - 0.5)
            for fx, fy, amp, phase in modes:
                base += amp * math.sin(two_pi * (fx * xn + fy * yn) + phase)
            dist = math.sqrt((x - edge_x) ** 2 + dy2)
            if dist < obj_r:
                base += 28.0 * (1.0 - (dist / obj_r) ** 4)
            shared_n = rng.gaussian(noise_sigma * 0.78) if noise_sigma > 0.0 else 0.0
            rn = rng.gaussian(noise_sigma * 0.45) if noise_sigma > 0.0 else 0.0
            gn = rng.gaussian(noise_sigma * 0.38) if noise_sigma > 0.0 else 0.0
            bn = rng.gaussian(noise_sigma * 0.48) if noise_sigma > 0.0 else 0.0
            r = int(max(0.0, min(255.0, base + 14.0 * (xn - 0.3) + shared_n + rn)))
            g = int(max(0.0, min(255.0, base + 4.0 * (yn - 0.4) + shared_n + gn)))
            b = int(max(0.0, min(255.0, base - 12.0 * (xn - 0.6) + shared_n + bn)))
            out[idx] = r
            out[idx + 1] = g
            out[idx + 2] = b
            out[idx + 3] = 255
            idx += 4
    return bytes(out)


def box_blur_rgba(rgba: bytes, w: int, h: int, radius: int) -> bytes:
    """Separable 2-pass box blur (exact equivalent of 2D square box blur, much faster)."""
    # Horizontal pass
    tmp = bytearray(w * h * 4)
    k = 2 * radius + 1
    for y in range(h):
        row_off = y * w * 4
        for x in range(w):
            s0 = s1 = s2 = 0
            for dx in range(-radius, radius + 1):
                nx = min(w - 1, max(0, x + dx))
                off = row_off + nx * 4
                s0 += rgba[off]
                s1 += rgba[off + 1]
                s2 += rgba[off + 2]
            dst = row_off + x * 4
            tmp[dst] = s0 // k
            tmp[dst + 1] = s1 // k
            tmp[dst + 2] = s2 // k
            tmp[dst + 3] = 255
    # Vertical pass
    out = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            s0 = s1 = s2 = 0
            x4 = x * 4
            for dy in range(-radius, radius + 1):
                ny = min(h - 1, max(0, y + dy))
                off = ny * w * 4 + x4
                s0 += tmp[off]
                s1 += tmp[off + 1]
                s2 += tmp[off + 2]
            dst = y * w * 4 + x4
            out[dst] = s0 // k
            out[dst + 1] = s1 // k
            out[dst + 2] = s2 // k
            out[dst + 3] = 255
    return bytes(out)


def simulate_jpeg_quantization(rgba: bytes, w: int, h: int, quality: int) -> bytes:
    """Simulates real ISO/IEC 10918 8x8 block DCT quantization at quality `q` (10..98)."""
    std_q = (
        (16.0, 11.0, 10.0, 16.0, 24.0, 40.0, 51.0, 61.0),
        (12.0, 12.0, 14.0, 19.0, 26.0, 58.0, 60.0, 55.0),
        (14.0, 13.0, 16.0, 24.0, 40.0, 57.0, 69.0, 56.0),
        (14.0, 17.0, 22.0, 29.0, 51.0, 87.0, 80.0, 62.0),
        (18.0, 22.0, 37.0, 56.0, 68.0, 109.0, 103.0, 77.0),
        (24.0, 35.0, 55.0, 64.0, 81.0, 104.0, 113.0, 92.0),
        (49.0, 64.0, 78.0, 87.0, 103.0, 121.0, 120.0, 101.0),
        (72.0, 92.0, 95.0, 98.0, 112.0, 100.0, 103.0, 99.0),
    )
    q = max(10, min(98, quality))
    scale = (5000.0 / q) if q < 50 else (200.0 - 2.0 * q)
    qmat = [
        [max(1.0, min(255.0, math.floor((std_q[u][v] * scale + 50.0) / 100.0))) for v in range(8)]
        for u in range(8)
    ]
    cmat = [
        [
            (math.sqrt(1.0 / 8.0) if u == 0 else math.sqrt(2.0 / 8.0))
            * math.cos((2 * x + 1) * u * math.pi / 16.0)
            for x in range(8)
        ]
        for u in range(8)
    ]

    out = bytearray(rgba)
    bx = w // 8
    by = h // 8
    for ch in range(3):
        ch_scale = 1.0 if ch == 1 else 1.25
        for by_i in range(by):
            y0 = by_i * 8
            for bx_i in range(bx):
                x0 = bx_i * 8
                tmp = [[0.0] * 8 for _ in range(8)]
                for r in range(8):
                    row_off = (y0 + r) * w * 4 + x0 * 4 + ch
                    vals = [rgba[row_off + c * 4] - 128.0 for c in range(8)]
                    for v in range(8):
                        cv = cmat[v]
                        tmp[r][v] = sum(vals[c] * cv[c] for c in range(8))
                coeff = [[0.0] * 8 for _ in range(8)]
                for u in range(8):
                    cu = cmat[u]
                    for v in range(8):
                        acc = sum(cu[r] * tmp[r][v] for r in range(8))
                        step = max(1.0, qmat[u][v] * ch_scale)
                        coeff[u][v] = round(acc / step) * step
                # Separable inverse DCT (cols then rows)
                itmp = [[0.0] * 8 for _ in range(8)]
                for r in range(8):
                    for v in range(8):
                        itmp[r][v] = sum(cmat[u][r] * coeff[u][v] for u in range(8))
                for r in range(8):
                    row_off = (y0 + r) * w * 4 + x0 * 4 + ch
                    for c in range(8):
                        acc = sum(itmp[r][v] * cmat[v][c] for v in range(8))
                        out[row_off + c * 4] = int(max(0.0, min(255.0, round(acc + 128.0))))
    return bytes(out)


def make_authentic_bokeh_portrait(w: int, h: int, seed: int) -> bytes:
    """Authentic DSLR/iPhone portrait with smooth radial optical bokeh falloff."""
    sharp = make_authentic_photo(w, h, seed, 3.8)
    blur1 = box_blur_rgba(sharp, w, h, 1)
    blur2 = box_blur_rgba(blur1, w, h, 2)
    blur3 = box_blur_rgba(blur2, w, h, 3)

    out = bytearray(w * h * 4)
    cx = w * 0.5
    cy = h * 0.5
    max_r = math.hypot(cx, cy)
    for y in range(h):
        dy = y - cy
        for x in range(w):
            r = math.hypot(x - cx, dy) / max_r
            t = max(0.0, min(1.0, (r - 0.18) / 0.65))
            off = (y * w + x) * 4
            for ch in range(3):
                s0, s1, s2, s3 = sharp[off + ch], blur1[off + ch], blur2[off + ch], blur3[off + ch]
                if t < 0.33:
                    u = t / 0.33
                    val = s0 * (1.0 - u) + s1 * u
                elif t < 0.66:
                    u = (t - 0.33) / 0.33
                    val = s1 * (1.0 - u) + s2 * u
                else:
                    u = (t - 0.66) / 0.34
                    val = s2 * (1.0 - u) + s3 * u
                out[off + ch] = int(max(0.0, min(255.0, round(val))))
            out[off + 3] = 255
    return bytes(out)


def make_flat_ui_screenshot(w: int, h: int) -> bytes:
    out = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            off = (y * w + x) * 4
            if y < 14:
                r, g, b = (25, 118, 210)
            elif 24 < y < 60 and 10 < x < w - 10:
                if y in (36, 46) and 18 < x < w - 28 and (x % 7 != 0):
                    r, g, b = (33, 37, 41)
                else:
                    r, g, b = (255, 255, 255)
            elif 80 < y < 104 and 24 < x < w - 24:
                r, g, b = (46, 125, 50)
            else:
                r, g, b = (244, 246, 249)
            out[off] = r
            out[off + 1] = g
            out[off + 2] = b
            out[off + 3] = 255
    return bytes(out)


def make_blue_sky_gradient(w: int, h: int) -> bytes:
    out = bytearray(w * h * 4)
    idx = 0
    for y in range(h):
        t = y / float(h - 1)
        r = int(round(75.0 + 95.0 * t))
        g = int(round(145.0 + 70.0 * t))
        b = int(round(225.0 + 25.0 * t))
        row = bytes([r, g, b, 255]) * w
        out[idx : idx + w * 4] = row
        idx += w * 4
    return bytes(out)


def embed_dwt_synthid_watermark(base: bytes, w: int, h: int, strength: float) -> bytes:
    out = bytearray(base)
    for y in range(h):
        by = (y // 4) % 3
        sub_y = (y % 4) // 2
        for x in range(w):
            bx = (x // 4) % 3
            sub_x = (x % 4) // 2
            hh2_sign = 1.0 if sub_x == sub_y else -1.0
            key_sign = 1.0 if (bx + by) % 2 == 0 else -1.0
            delta = strength * hh2_sign * key_sign
            off = (y * w + x) * 4
            for ch in range(3):
                out[off + ch] = int(max(0.0, min(255.0, round(out[off + ch] + delta))))
    return bytes(out)


def embed_dct_midband_watermark(base: bytes, w: int, h: int, strength: float) -> bytes:
    out = bytearray(base)
    for y in range(h):
        r = float(y % 8)
        c3y = math.cos((2.0 * r + 1.0) * 3.0 * math.pi / 16.0)
        c2y = math.cos((2.0 * r + 1.0) * 2.0 * math.pi / 16.0)
        for x in range(w):
            c = float(x % 8)
            c2x = math.cos((2.0 * c + 1.0) * 2.0 * math.pi / 16.0)
            c3x = math.cos((2.0 * c + 1.0) * 3.0 * math.pi / 16.0)
            delta = strength * (c3y * c2x + c2y * c3x)
            off = (y * w + x) * 4
            for ch in range(3):
                out[off + ch] = int(max(0.0, min(255.0, round(out[off + ch] + delta))))
    return bytes(out)


def embed_gan_checkerboard(base: bytes, w: int, h: int, strength: float) -> bytes:
    out = bytearray(base)
    for y in range(h):
        for x in range(w):
            sign = 1.0 if (x + y) % 2 == 0 else -1.0
            off = (y * w + x) * 4
            for ch in range(3):
                out[off + ch] = int(max(0.0, min(255.0, round(out[off + ch] + strength * sign))))
    return bytes(out)


def embed_vqvae_16x16_grid(base: bytes, w: int, h: int, strength: float) -> bytes:
    out = bytearray(base)
    two_pi_16 = 2.0 * math.pi / 16.0
    for y in range(h):
        hy = (
            math.cos(3.0 * y * two_pi_16)
            + 0.75 * math.cos(5.0 * y * two_pi_16)
            + 0.55 * math.cos(7.0 * y * two_pi_16)
        )
        c3y = math.cos(3.0 * y * two_pi_16)
        c5y = math.cos(5.0 * y * two_pi_16)
        for x in range(w):
            c3x = math.cos(3.0 * x * two_pi_16)
            c5x = math.cos(5.0 * x * two_pi_16)
            hx = c3x + 0.75 * c5x + 0.55 * math.cos(7.0 * x * two_pi_16)
            diag = c3x * c3y + 0.75 * c5x * c5y
            delta = strength * (0.45 * (hx + hy) + 0.55 * diag)
            off = (y * w + x) * 4
            for ch in range(3):
                out[off + ch] = int(max(0.0, min(255.0, round(out[off + ch] + delta))))
    return bytes(out)


def make_synthetic_oversmoothed_diffusion(w: int, h: int, seed: int) -> bytes:
    clean = make_authentic_photo(w, h, seed, 0.0)
    b1 = box_blur_rgba(clean, w, h, 2)
    return box_blur_rgba(b1, w, h, 2)


def make_localized_face_swap(
    w: int, h: int, seed: int, cx_frac: float = 0.28, cy_frac: float = 0.28
) -> bytes:
    bg = bytearray(make_authentic_photo(w, h, seed, 6.5))
    synth_face = make_synthetic_oversmoothed_diffusion(w, h, seed + 77)
    x0 = int(w * cx_frac)
    y0 = int(h * cy_frac)
    pw = (w * 7) // 16
    ph = (h * 7) // 16
    for y in range(y0, min(h, y0 + ph)):
        row_s = (y * w + x0) * 4
        row_e = (y * w + min(w, x0 + pw)) * 4
        bg[row_s:row_e] = synth_face[row_s:row_e]
    return bytes(bg)


def build_test_png(
    rgba: bytes, w: int, h: int, extra_chunks: list[tuple[bytes, bytes]] | None = None
) -> bytes:
    out = bytearray(b"\x89PNG\r\n\x1a\n")

    def push_chunk(ctype: bytes, data: bytes) -> None:
        out.extend(struct.pack(">I", len(data)))
        out.extend(ctype)
        out.extend(data)
        out.extend(struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    push_chunk(b"IHDR", ihdr)
    for ctype, payload in extra_chunks or []:
        push_chunk(ctype, payload)
    row_bytes = w * 4
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        raw.extend(rgba[y * row_bytes : (y + 1) * row_bytes])
    push_chunk(b"IDAT", zlib_compress_stored(bytes(raw)))
    push_chunk(b"IEND", b"")
    return bytes(out)


def build_c2pa_jumbf(label: str, assertion_json: str) -> bytes:
    uuid = bytes(
        [
            0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10,
            0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
        ]
    )
    jumd_payload = uuid + b"\x03" + label.encode("utf-8") + b"\x00"
    jumd = struct.pack(">I4s", 8 + len(jumd_payload), b"jumd") + jumd_payload
    cbor_b = assertion_json.encode("utf-8")
    cbor = struct.pack(">I4s", 8 + len(cbor_b), b"cbor") + cbor_b
    inner = jumd + cbor
    return struct.pack(">I4s", 8 + len(inner), b"jumb") + inner


def wrap_jpeg_segments(segments: list[tuple[int, bytes]]) -> bytes:
    out = bytearray(b"\xff\xd8")
    for marker, payload in segments:
        out.append(0xFF)
        out.append(marker)
        out.extend(struct.pack(">H", len(payload) + 2))
        out.extend(payload)
    out.extend(b"\xff\xd9")
    return bytes(out)


def build_webp(chunks: list[tuple[bytes, bytes]]) -> bytes:
    body = bytearray(b"WEBP")
    for fourcc, data in chunks:
        body.extend(fourcc)
        body.extend(struct.pack("<I", len(data)))
        body.extend(data)
        if len(data) % 2 == 1:
            body.append(0)
    return b"RIFF" + struct.pack("<I", len(body)) + bytes(body)


# ---------------------------------------------------------------------------
# Realistic Acoustic Voice Fixtures (matching `verishield-voice/src/lib.rs`)
# ---------------------------------------------------------------------------


def apply_telephony_bandpass(pcm: list[float], sr: float = 16_000.0) -> list[float]:
    out = list(pcm)
    rc_lp = 1.0 / (2.0 * math.pi * 3100.0)
    dt = 1.0 / sr
    alpha_lp = dt / (rc_lp + dt)
    for _ in range(4):
        y = 0.0
        for i, s in enumerate(out):
            y += alpha_lp * (s - y)
            out[i] = y
    rc_hp = 1.0 / (2.0 * math.pi * 300.0)
    alpha_hp = rc_hp / (rc_hp + dt)
    prev_x = 0.0
    prev_y = 0.0
    for i, x in enumerate(out):
        y = alpha_hp * (prev_y + x - prev_x)
        prev_x = x
        prev_y = y
        out[i] = y
    return out


def synth_human_voice(
    seed: int,
    duration_sec: float,
    base_f0: float,
    jitter_rel: float,
    shimmer_rel: float,
    breath_noise: float,
    room_noise: float,
    tremor_hz: float,
    telephony: bool,
) -> list[float]:
    sr = 16_000.0
    n = int(duration_sec * sr)
    rng = XorShift64(seed)
    out = [0.0] * n
    phase = 0.0
    cycle_f0 = base_f0
    cycle_amp = 1.0
    pause_start = int(n * 0.42)
    pause_end = int(n * 0.52)
    two_pi = 2.0 * math.pi

    for i in range(n):
        t = i / sr
        if pause_start <= i < pause_end:
            env = 0.0
        else:
            if i < 240:
                ramp = i / 240.0
            elif i + 240 > n:
                ramp = (n - i) / 240.0
            elif i < pause_start and pause_start - i < 160:
                ramp = (pause_start - i) / 160.0
            elif i >= pause_end and i - pause_end < 160:
                ramp = (i - pause_end) / 160.0
            else:
                ramp = 1.0
            env = ramp * (0.65 + 0.35 * math.sin(two_pi * 3.6 * t))

        intonation = (
            1.0
            + 0.09 * math.sin(two_pi * 1.4 * t + float(seed))
            + (0.035 * math.sin(two_pi * tremor_hz * t) if tremor_hz > 0.0 else 0.0)
        )
        phase += two_pi * (cycle_f0 * intonation) / sr
        if phase >= two_pi:
            phase -= two_pi
            j = max(-0.12, min(0.12, rng.gaussian() * jitter_rel))
            cycle_f0 = max(75.0, min(380.0, base_f0 * (1.0 + j)))
            sh = max(-0.35, min(0.35, rng.gaussian() * shimmer_rel))
            cycle_amp = max(0.45, min(1.65, 1.0 + sh))

        f1_shift = 1.0 + 0.35 * math.sin(two_pi * 2.3 * t)
        f2_shift = 1.0 + 0.45 * math.cos(two_pi * 3.1 * t + 0.7)
        voiced = 0.0
        cur_f0 = cycle_f0 * intonation
        for h in range(1, 15):
            hf = h * cur_f0
            if hf > 7600.0:
                break
            g1 = math.exp(-(((hf - 620.0 * f1_shift) / 280.0) ** 2))
            g2 = math.exp(-(((hf - 1850.0 * f2_shift) / 520.0) ** 2))
            g3 = math.exp(-(((hf - 3200.0) / 850.0) ** 2)) * 0.45
            weight = (1.0 / (h**0.85)) * (0.25 + 0.9 * g1 + 0.7 * g2 + g3)
            voiced += weight * math.sin(h * phase + 0.15 * h)

        sample = env * (0.19 * cycle_amp * voiced + rng.gaussian() * breath_noise) + rng.gaussian() * room_noise
        out[i] = max(-0.98, min(0.98, sample))

    if telephony:
        out = apply_telephony_bandpass(out, sr)
        for i in range(n):
            out[i] = max(-0.98, min(0.98, out[i] + rng.gaussian() * 0.004))

    # Quantize to IEEE-754 float32 identically to Rust `Vec<f32>` for exact cross-language parity!
    packed = struct.pack(f"<{n}f", *out)
    return list(struct.unpack(f"<{n}f", packed))


def synth_cloned_voice(
    seed: int,
    duration_sec: float,
    base_f0: float,
    telephony: bool,
    digital_zero_gate: bool,
    subtle_jitter: float = 0.0,
    telephony_noise: float = 0.0,
) -> list[float]:
    sr = 16_000.0
    n = int(duration_sec * sr)
    rng = XorShift64(seed)
    out = [0.0] * n
    phase = 0.0
    pause_start = int(n * 0.44)
    pause_end = int(n * 0.54)
    two_pi = 2.0 * math.pi

    for i in range(n):
        t = i / sr
        if digital_zero_gate and pause_start <= i < pause_end:
            out[i] = 0.0
            continue
        smooth_int = 1.0 + 0.05 * math.sin(two_pi * 0.9 * t)
        micro = (rng.gaussian() * subtle_jitter) if subtle_jitter > 0.0 else 0.0
        inst_f0 = base_f0 * (smooth_int + micro)
        phase += two_pi * inst_f0 / sr

        voiced = 0.0
        for h in range(1, 13):
            hf = h * inst_f0
            if hf > 5200.0:
                break
            voiced += (1.0 / (h**0.95)) * math.sin(h * phase)

        env = 0.85 + 0.12 * math.sin(two_pi * 2.0 * t)
        out[i] = max(-0.98, min(0.98, env * 0.24 * voiced + rng.gaussian() * 0.0025))

    if telephony:
        out = apply_telephony_bandpass(out, sr)
        if telephony_noise > 0.0:
            for i in range(n):
                out[i] = max(-0.98, min(0.98, out[i] + rng.gaussian() * telephony_noise))
        if digital_zero_gate:
            for i in range(pause_start, pause_end):
                out[i] = 0.0

    packed = struct.pack(f"<{n}f", *out)
    return list(struct.unpack(f"<{n}f", packed))


def synth_elevenlabs_breathy_clone(
    seed: int,
    duration_sec: float,
    base_f0: float,
    hop_rate_hz: float,
    mod_depth: float,
    breath_noise: float,
    subtle_jitter: float,
    telephony: bool,
) -> list[float]:
    sr = 16_000.0
    n = int(duration_sec * sr)
    rng = XorShift64(seed)
    out = [0.0] * n
    phase = 0.0
    cycle_f0 = base_f0
    pause_start = int(n * 0.44)
    pause_end = int(n * 0.52)
    two_pi = 2.0 * math.pi

    for i in range(n):
        t = i / sr
        if pause_start <= i < pause_end:
            env = 0.0
        else:
            if i < 200:
                ramp = i / 200.0
            elif i + 200 > n:
                ramp = (n - i) / 200.0
            elif i < pause_start and pause_start - i < 160:
                ramp = (pause_start - i) / 160.0
            elif i >= pause_end and i - pause_end < 160:
                ramp = (i - pause_end) / 160.0
            else:
                ramp = 1.0
            env = ramp * (0.72 + 0.28 * math.sin(two_pi * 3.2 * t))

        intonation = 1.0 + 0.07 * math.sin(two_pi * 1.3 * t + float(seed) * 0.3)
        phase += two_pi * (cycle_f0 * intonation) / sr
        if phase >= two_pi:
            phase -= two_pi
            j = max(-0.04, min(0.04, rng.gaussian() * subtle_jitter))
            cycle_f0 = max(75.0, min(380.0, base_f0 * (1.0 + j)))

        codec_ripple = 1.0 + mod_depth * math.sin(two_pi * hop_rate_hz * t)
        f1_shift = 1.0 + 0.18 * math.sin(two_pi * 2.1 * t)
        voiced = 0.0
        cur_f0 = cycle_f0 * intonation
        for h in range(1, 19):
            hf = h * cur_f0
            if hf > 7200.0:
                break
            g1 = math.exp(-(((hf - 580.0 * f1_shift) / 260.0) ** 2))
            g2 = math.exp(-(((hf - 1650.0) / 480.0) ** 2))
            g_brill = math.exp(-(((hf - 3250.0) / 950.0) ** 2)) * 0.38
            weight = (1.0 / (h**0.90)) * (0.22 + 0.85 * g1 + 0.55 * g2 + g_brill)
            voiced += weight * math.sin(h * phase + 0.1 * h)

        synth_breath = rng.gaussian() * breath_noise
        synth_room = rng.gaussian() * 0.006
        sample = env * codec_ripple * (0.21 * voiced + synth_breath) + synth_room
        out[i] = max(-0.98, min(0.98, sample))

    if telephony:
        out = apply_telephony_bandpass(out, sr)
        for i in range(n):
            out[i] = max(-0.98, min(0.98, out[i] + rng.gaussian() * 0.004))

    packed = struct.pack(f"<{n}f", *out)
    return list(struct.unpack(f"<{n}f", packed))
