//! `verishield-media` — 100% offline, zero-crates.io-dependency (`std` + `verishield-core` only)
//! AI content provenance, invisible watermark, spectral/SRM forensics, and Stage-2 ad/link engine.

#![forbid(unsafe_code)]

pub mod ad_link;
pub mod forensics;
pub mod pipeline;
pub mod provenance;
pub mod watermark;

pub use ad_link::{analyze_url_and_ad_text, decode_punycode_label, detect_zero_width_stego, UrlAdReport, ZeroWidthReport};
pub use forensics::{
    analyze_chromatic_bayer, analyze_fft_psd, analyze_srm_patches, ChromaticReport, FftPsdReport,
    SrmPatchReport,
};
pub use pipeline::{
    analyze_image_bytes, analyze_rgba_frame, evaluate_ad_link, evaluate_ad_link_click,
    AUTHENTIC_C2PA_ATTENUATION, LINK_BLOCK_THRESHOLD, MEDIA_CAUTION_THRESHOLD,
    MEDIA_FLAG_THRESHOLD, MULTI_DETECTOR_SECOND_THRESHOLD, MULTI_DETECTOR_TOP_THRESHOLD,
    PRIMARY_DETECTOR_STRONG_THRESHOLD,
};
pub use provenance::{
    analyze_provenance, decode_png_to_rgba, detect_format, zlib_compress_stored, zlib_decompress,
    ContainerFormat, DecodedRgba, ProvenanceReport,
};
pub use watermark::{analyze_dct_and_lsb, analyze_haar_dwt, DctLsbReport, DwtReport};

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;
    use verishield_core::{
        InterventionAction, MediaVerdict, RiskLevel, MODAL_AI_WARNING_BODY_KEY,
        MODAL_AI_WARNING_TITLE_KEY, MODAL_PHISHING_WARNING_BODY_KEY,
        MODAL_PHISHING_WARNING_TITLE_KEY,
    };

    // -------------------------------------------------------------------------
    // Deterministic PRNG & Realistic Image / Container Test Fixtures
    // -------------------------------------------------------------------------

    struct Lcg(u64);
    impl Lcg {
        fn new(seed: u64) -> Self {
            Self(seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407))
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0
        }
        fn next_f64(&mut self) -> f64 {
            ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
        }
        fn gaussian(&mut self, sigma: f64) -> f64 {
            let u1 = self.next_f64().max(1e-12);
            let u2 = self.next_f64();
            (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos() * sigma
        }
    }

    /// Generates a realistic multi-scale natural camera photograph (`1/f^2`-like scene + sharp edges +
    /// organic RGB color variation + CMOS sensor shot noise).
    fn make_authentic_photo(w: usize, h: usize, seed: u64, noise_sigma: f64) -> Vec<u8> {
        let mut rng = Lcg::new(seed);
        // Generate random multi-scale blobs / natural edges via random Fourier modes (1/f decay).
        let mut modes = Vec::with_capacity(28);
        for _ in 0..28 {
            let fx = (rng.next_f64() * 6.0 + 0.4) * if rng.next_f64() < 0.5 { 1.0 } else { -1.0 };
            let fy = (rng.next_f64() * 6.0 + 0.4) * if rng.next_f64() < 0.5 { 1.0 } else { -1.0 };
            let freq = (fx * fx + fy * fy).sqrt();
            let amp = (24.0 / (freq.powf(1.35) + 0.4)) * (0.5 + rng.next_f64());
            let phase = rng.next_f64() * 2.0 * PI;
            modes.push((fx, fy, amp, phase));
        }

        // Object boundary coordinates for realistic sharp edge contrast.
        let edge_x = (w as f64) * (0.28 + 0.44 * rng.next_f64());
        let edge_y = (h as f64) * (0.28 + 0.44 * rng.next_f64());
        let obj_r = (w.min(h) as f64) * (0.18 + 0.12 * rng.next_f64());

        let mut rgba = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            let yn = (y as f64) / (h as f64);
            for x in 0..w {
                let xn = (x as f64) / (w as f64);
                let mut base = 115.0 + 30.0 * (xn - 0.5) - 22.0 * (yn - 0.5);
                for &(fx, fy, amp, phase) in &modes {
                    base += amp * (2.0 * PI * (fx * xn + fy * yn) + phase).sin();
                }
                let dist = (((x as f64) - edge_x).powi(2) + ((y as f64) - edge_y).powi(2)).sqrt();
                if dist < obj_r {
                    base += 28.0 * (1.0 - (dist / obj_r).powi(4));
                }
                // Shared luminance + realistic per-channel CMOS Bayer-like noise.
                let shared_n = rng.gaussian(noise_sigma * 0.78);
                let r = (base + 14.0 * (xn - 0.3) + shared_n + rng.gaussian(noise_sigma * 0.45))
                    .clamp(0.0, 255.0) as u8;
                let g = (base + 4.0 * (yn - 0.4) + shared_n + rng.gaussian(noise_sigma * 0.38))
                    .clamp(0.0, 255.0) as u8;
                let b = (base - 12.0 * (xn - 0.6) + shared_n + rng.gaussian(noise_sigma * 0.48))
                    .clamp(0.0, 255.0) as u8;
                rgba.extend_from_slice(&[r, g, b, 255]);
            }
        }
        rgba
    }

    /// Simulates REAL ISO/IEC 10918 8x8 JPEG block DCT quantization on an RGBA image at quality `q` (15..95).
    fn simulate_jpeg_quantization(rgba: &[u8], w: usize, h: usize, quality: u32) -> Vec<u8> {
        const STD_LUMA_Q: [[f64; 8]; 8] = [
            [16.0, 11.0, 10.0, 16.0, 24.0, 40.0, 51.0, 61.0],
            [12.0, 12.0, 14.0, 19.0, 26.0, 58.0, 60.0, 55.0],
            [14.0, 13.0, 16.0, 24.0, 40.0, 57.0, 69.0, 56.0],
            [14.0, 17.0, 22.0, 29.0, 51.0, 87.0, 80.0, 62.0],
            [18.0, 22.0, 37.0, 56.0, 68.0, 109.0, 103.0, 77.0],
            [24.0, 35.0, 55.0, 64.0, 81.0, 104.0, 113.0, 92.0],
            [49.0, 64.0, 78.0, 87.0, 103.0, 121.0, 120.0, 101.0],
            [72.0, 92.0, 95.0, 98.0, 112.0, 100.0, 103.0, 99.0],
        ];
        let q = quality.clamp(10, 98) as f64;
        let scale = if q < 50.0 { 5000.0 / q } else { 200.0 - 2.0 * q };

        let mut qmat = [[1.0_f64; 8]; 8];
        for u in 0..8 {
            for v in 0..8 {
                qmat[u][v] = ((STD_LUMA_Q[u][v] * scale + 50.0) / 100.0).floor().clamp(1.0, 255.0);
            }
        }

        let mut cmat = [[0.0_f64; 8]; 8];
        for (u, row) in cmat.iter_mut().enumerate() {
            let alpha = if u == 0 { (1.0 / 8.0_f64).sqrt() } else { (2.0 / 8.0_f64).sqrt() };
            for (x, cell) in row.iter_mut().enumerate() {
                *cell = alpha * (((2 * x + 1) as f64) * (u as f64) * PI / 16.0).cos();
            }
        }

        let mut out = rgba.to_vec();
        let bx = w / 8;
        let by = h / 8;
        for ch in 0..3 {
            let ch_scale = if ch == 1 { 1.0 } else { 1.25 };
            for by_i in 0..by {
                for bx_i in 0..bx {
                    let mut tmp = [[0.0_f64; 8]; 8];
                    let mut coeff = [[0.0_f64; 8]; 8];
                    for (r, tmp_row) in tmp.iter_mut().enumerate() {
                        for (v, slot) in tmp_row.iter_mut().enumerate() {
                            let mut acc = 0.0;
                            for (c, &cm) in cmat[v].iter().enumerate() {
                                let off = ((by_i * 8 + r) * w + (bx_i * 8 + c)) * 4 + ch;
                                acc += (f64::from(rgba[off]) - 128.0) * cm;
                            }
                            *slot = acc;
                        }
                    }
                    for u in 0..8 {
                        for v in 0..8 {
                            let mut acc = 0.0;
                            for r in 0..8 {
                                acc += cmat[u][r] * tmp[r][v];
                            }
                            let step = (qmat[u][v] * ch_scale).max(1.0);
                            coeff[u][v] = (acc / step).round() * step;
                        }
                    }
                    // Inverse 8x8 DCT
                    for r in 0..8 {
                        for c in 0..8 {
                            let mut acc = 0.0;
                            for u in 0..8 {
                                let cu = cmat[u][r];
                                for v in 0..8 {
                                    acc += cu * coeff[u][v] * cmat[v][c];
                                }
                            }
                            let off = ((by_i * 8 + r) * w + (bx_i * 8 + c)) * 4 + ch;
                            out[off] = (acc + 128.0).round().clamp(0.0, 255.0) as u8;
                        }
                    }
                }
            }
        }
        out
    }

    /// Generates an authentic DSLR/iPhone portrait with smooth radial optical bokeh falloff.
    fn make_authentic_bokeh_portrait(w: usize, h: usize, seed: u64) -> Vec<u8> {
        let sharp = make_authentic_photo(w, h, seed, 3.8);
        // Create 3 progressively blurred copies via separable box blur.
        let blur1 = box_blur_rgba(&sharp, w, h, 1);
        let blur2 = box_blur_rgba(&blur1, w, h, 2);
        let blur3 = box_blur_rgba(&blur2, w, h, 3);

        let mut out = vec![0u8; w * h * 4];
        let cx = (w as f64) * 0.5;
        let cy = (h as f64) * 0.5;
        let max_r = (cx * cx + cy * cy).sqrt();

        for y in 0..h {
            for x in 0..w {
                let r = ((((x as f64) - cx).powi(2) + ((y as f64) - cy).powi(2)).sqrt()) / max_r;
                // Smooth radial optical depth-of-field transition (0 at center -> 1 at corners).
                let t = ((r - 0.18) / 0.65).clamp(0.0, 1.0);
                let off = (y * w + x) * 4;
                for ch in 0..3 {
                    let s0 = f64::from(sharp[off + ch]);
                    let s1 = f64::from(blur1[off + ch]);
                    let s2 = f64::from(blur2[off + ch]);
                    let s3 = f64::from(blur3[off + ch]);
                    let val = if t < 0.33 {
                        let u = t / 0.33;
                        s0 * (1.0 - u) + s1 * u
                    } else if t < 0.66 {
                        let u = (t - 0.33) / 0.33;
                        s1 * (1.0 - u) + s2 * u
                    } else {
                        let u = (t - 0.66) / 0.34;
                        s2 * (1.0 - u) + s3 * u
                    };
                    out[off + ch] = val.round().clamp(0.0, 255.0) as u8;
                }
                out[off + 3] = 255;
            }
        }
        out
    }

    fn box_blur_rgba(rgba: &[u8], w: usize, h: usize, radius: usize) -> Vec<u8> {
        let mut out = vec![0u8; w * h * 4];
        let r_i = radius as isize;
        for y in 0..h {
            for x in 0..w {
                let mut sums = [0u32; 3];
                let mut cnt = 0u32;
                for dy in -r_i..=r_i {
                    let ny = (y as isize + dy).clamp(0, (h - 1) as isize) as usize;
                    for dx in -r_i..=r_i {
                        let nx = (x as isize + dx).clamp(0, (w - 1) as isize) as usize;
                        let off = (ny * w + nx) * 4;
                        sums[0] += u32::from(rgba[off]);
                        sums[1] += u32::from(rgba[off + 1]);
                        sums[2] += u32::from(rgba[off + 2]);
                        cnt += 1;
                    }
                }
                let dst = (y * w + x) * 4;
                out[dst] = (sums[0] / cnt) as u8;
                out[dst + 1] = (sums[1] / cnt) as u8;
                out[dst + 2] = (sums[2] / cnt) as u8;
                out[dst + 3] = 255;
            }
        }
        out
    }

    /// Generates an authentic flat mobile UI screenshot (solid background + crisp card & text bars).
    fn make_flat_ui_screenshot(w: usize, h: usize) -> Vec<u8> {
        let mut rgba = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                let (r, g, b) = if y < 14 {
                    (25, 118, 210) // App header bar
                } else if y > 24 && y < 60 && x > 10 && x < w - 10 {
                    if (y == 36 || y == 46) && x > 18 && x < w - 28 && (x % 7 != 0) {
                        (33, 37, 41) // Text line
                    } else {
                        (255, 255, 255) // Card body
                    }
                } else if y > 80 && y < 104 && x > 24 && x < w - 24 {
                    (46, 125, 50) // Safe action button
                } else {
                    (244, 246, 249) // Flat light background
                };
                rgba[off] = r;
                rgba[off + 1] = g;
                rgba[off + 2] = b;
                rgba[off + 3] = 255;
            }
        }
        rgba
    }

    /// Generates an authentic smooth blue-sky linear gradient (zero scene texture variance).
    fn make_blue_sky_gradient(w: usize, h: usize) -> Vec<u8> {
        let mut rgba = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            let t = (y as f64) / ((h - 1) as f64);
            let r = (75.0 + 95.0 * t).round() as u8;
            let g = (145.0 + 70.0 * t).round() as u8;
            let b = (225.0 + 25.0 * t).round() as u8;
            for _ in 0..w {
                rgba.extend_from_slice(&[r, g, b, 255]);
            }
        }
        rgba
    }

    /// Hard Positive 1: Embeds a DWT/SynthID-class Level-2 diagonal mid-band watermark
    /// (survives mild JPEG quantization!).
    fn embed_dwt_synthid_watermark(base: &[u8], w: usize, h: usize, strength: f64) -> Vec<u8> {
        let mut out = base.to_vec();
        // Level-2 Haar HH basis function is a 4x4 diagonal sign pattern tiled with a periodic key
        // (period 3 blocks = 12 pixels, non-JPEG harmonic!).
        for y in 0..h {
            let by = (y / 4) % 3;
            let sub_y = (y % 4) / 2;
            for x in 0..w {
                let bx = (x / 4) % 3;
                let sub_x = (x % 4) / 2;
                let hh2_sign = if sub_x == sub_y { 1.0 } else { -1.0 };
                let key_sign = if (bx + by) % 2 == 0 { 1.0 } else { -1.0 };
                let delta = strength * hh2_sign * key_sign;
                let off = (y * w + x) * 4;
                for ch in 0..3 {
                    out[off + ch] = (f64::from(out[off + ch]) + delta).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        out
    }

    /// Hard Positive 2: Embeds an 8x8 DCT mid-frequency blind watermark into fixed interior bins (3,2) & (2,3).
    fn embed_dct_midband_watermark(base: &[u8], w: usize, h: usize, strength: f64) -> Vec<u8> {
        let mut out = base.to_vec();
        for y in 0..h {
            let r = (y % 8) as f64;
            let c3y = ((2.0 * r + 1.0) * 3.0 * PI / 16.0).cos();
            let c2y = ((2.0 * r + 1.0) * 2.0 * PI / 16.0).cos();
            for x in 0..w {
                let c = (x % 8) as f64;
                let c2x = ((2.0 * c + 1.0) * 2.0 * PI / 16.0).cos();
                let c3x = ((2.0 * c + 1.0) * 3.0 * PI / 16.0).cos();
                let delta = strength * (c3y * c2x + c2y * c3x);
                let off = (y * w + x) * 4;
                for ch in 0..3 {
                    out[off + ch] = (f64::from(out[off + ch]) + delta).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        out
    }

    /// Hard Positive 3: Injects 2x2 GAN transposed-convolution Nyquist checkerboard artifact.
    fn embed_gan_checkerboard(base: &[u8], w: usize, h: usize, strength: f64) -> Vec<u8> {
        let mut out = base.to_vec();
        for y in 0..h {
            for x in 0..w {
                let sign = if (x + y) % 2 == 0 { 1.0 } else { -1.0 };
                let off = (y * w + x) * 4;
                for ch in 0..3 {
                    out[off + ch] =
                        (f64::from(out[off + ch]) + strength * sign).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        out
    }

    /// Hard Positive 4: Synthetic over-smoothed diffusion output (rich macro structure, collapsed sensor noise).
    fn make_synthetic_oversmoothed_diffusion(w: usize, h: usize, seed: u64) -> Vec<u8> {
        let clean = make_authentic_photo(w, h, seed, 0.0);
        // Apply multi-pass diffusion-like smoothing that keeps rich macro shapes while erasing CMOS shot noise.
        let b1 = box_blur_rgba(&clean, w, h, 2);
        box_blur_rgba(&b1, w, h, 2)
    }

    /// Hard Positive 5: Localized 15-25% deepfake / face-swap patch pasted onto authentic noisy photo.
    fn make_localized_face_swap(
        w: usize,
        h: usize,
        seed: u64,
        cx_frac: f64,
        cy_frac: f64,
    ) -> Vec<u8> {
        let mut bg = make_authentic_photo(w, h, seed, 6.5);
        let synth_face = make_synthetic_oversmoothed_diffusion(w, h, seed + 77);
        // Paste a ~20% area rectangular/elliptical face-swap patch (3x3 to 4x4 of the 8x8 patch grid).
        let x0 = ((w as f64) * cx_frac) as usize;
        let y0 = ((h as f64) * cy_frac) as usize;
        let pw = (w * 7) / 16; // ~43% width * ~43% height => ~19% of total area!
        let ph = (h * 7) / 16;
        for y in y0..(y0 + ph).min(h) {
            for x in x0..(x0 + pw).min(w) {
                let off = (y * w + x) * 4;
                bg[off..off + 4].copy_from_slice(&synth_face[off..off + 4]);
            }
        }
        bg
    }

    /// Builds a valid minimal PNG file with optional extra chunks (`tEXt`, `iTXt`, `zTXt`, `caBX`).
    fn build_test_png(rgba: &[u8], w: u32, h: u32, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(6); // RGBA
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace
        push_png_chunk(&mut png, b"IHDR", &ihdr);

        for &(ctype, data) in extra_chunks {
            push_png_chunk(&mut png, ctype, data);
        }

        let row_bytes = (w as usize) * 4;
        let mut raw = Vec::with_capacity((h as usize) * (row_bytes + 1));
        for y in 0..(h as usize) {
            raw.push(0); // Filter None
            raw.extend_from_slice(&rgba[y * row_bytes..(y + 1) * row_bytes]);
        }
        let idat = zlib_compress_stored(&raw);
        push_png_chunk(&mut png, b"IDAT", &idat);
        push_png_chunk(&mut png, b"IEND", &[]);
        png
    }

    fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        out.extend_from_slice(&0u32.to_be_bytes()); // CRC placeholder (not required for reading)
    }

    fn build_jumbf_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(box_type);
        out.extend_from_slice(payload);
        out
    }

    fn build_c2pa_jumbf(label: &str, assertion_json: &str) -> Vec<u8> {
        let mut jumd_payload = Vec::new();
        jumd_payload.extend_from_slice(&[
            0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38,
            0x9b, 0x71,
        ]);
        jumd_payload.push(0x03); // toggles: requestable + label present
        jumd_payload.extend_from_slice(label.as_bytes());
        jumd_payload.push(0);
        let jumd = build_jumbf_box(b"jumd", &jumd_payload);
        let cbor = build_jumbf_box(b"cbor", assertion_json.as_bytes());
        let mut inner = Vec::with_capacity(jumd.len() + cbor.len());
        inner.extend_from_slice(&jumd);
        inner.extend_from_slice(&cbor);
        build_jumbf_box(b"jumb", &inner)
    }

    fn wrap_jpeg_segments(segments: &[(u8, &[u8])]) -> Vec<u8> {
        let mut jpg = vec![0xFF, 0xD8];
        for &(marker, payload) in segments {
            jpg.push(0xFF);
            jpg.push(marker);
            let seg_len = (payload.len() + 2) as u16;
            jpg.extend_from_slice(&seg_len.to_be_bytes());
            jpg.extend_from_slice(payload);
        }
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        jpg
    }

    fn build_webp(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(b"WEBP");
        for &(fourcc, data) in chunks {
            body.extend_from_slice(fourcc);
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(data);
            if data.len() % 2 == 1 {
                body.push(0);
            }
        }
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    // -------------------------------------------------------------------------
    // 1. Provenance, C2PA/JUMBF, & Pure-Rust Zlib/DEFLATE Tests
    // -------------------------------------------------------------------------

    #[test]
    fn zlib_decompress_handles_stored_fixed_and_dynamic_huffman_streams() {
        // Stored block
        let raw = b"VeriShield offline PNG zTXt test payload 12345";
        let stored = zlib_compress_stored(raw);
        assert_eq!(zlib_decompress(&stored, 1024).as_deref(), Some(&raw[..]));

        // Real Python zlib.compress level=1 (fixed Huffman)
        let fixed_bytes: &[u8] = &[
            120, 1, 243, 205, 76, 201, 202, 47, 45, 202, 75, 173, 84, 40, 51, 211, 51, 84, 40,
            174, 204, 43, 201, 72, 45, 201, 76, 86, 40, 40, 202, 207, 45, 40, 1, 0, 195, 191, 12,
            15,
        ];
        assert_eq!(
            zlib_decompress(fixed_bytes, 1024).as_deref(),
            Some(&b"Midjourney v6.1 synthetic prompt"[..])
        );

        // Real Python zlib.compress level=9 (dynamic Huffman with LZ77 back-references)
        let dyn_bytes: &[u8] = &[
            120, 218, 237, 79, 73, 78, 4, 49, 16, 251, 138, 31, 16, 141, 104, 134, 97, 32, 55,
            196, 118, 130, 11, 15, 104, 85, 119, 123, 102, 34, 37, 93, 81, 85, 154, 229, 247, 228,
            25, 28, 240, 197, 62, 88, 94, 138, 120, 163, 213, 196, 153, 1, 245, 162, 77, 141, 146,
            147, 183, 52, 195, 185, 38, 53, 84, 181, 102, 146, 90, 192, 71, 99, 245, 136, 253, 85,
            151, 82, 106, 166, 69, 60, 111, 157, 32, 1, 143, 47, 175, 240, 89, 50, 35, 142, 187,
            67, 119, 144, 75, 196, 253, 221, 241, 246, 112, 179, 191, 30, 2, 222, 121, 150, 150,
            62, 137, 106, 90, 106, 139, 152, 242, 102, 246, 19, 144, 245, 203, 232, 1, 111, 186,
            48, 71, 248, 50, 126, 231, 113, 18, 231, 56, 236, 122, 213, 153, 43, 77, 250, 176, 216,
            7, 200, 148, 137, 167, 116, 58, 109, 158, 116, 197, 195, 214, 180, 244, 212, 121, 232,
            40, 255, 95, 254, 228, 151, 95, 86, 73, 207, 142,
        ];
        let expected_dyn = "masterpiece, photorealistic senior portrait, Steps: 30, Sampler: Euler a, CFG scale: 7.5, Seed: 987654321, Negative prompt: blurry, lowres, Model: sd_xl_base_1.0, generator: Stable Diffusion Automatic1111".repeat(3);
        assert_eq!(
            zlib_decompress(dyn_bytes, 4096).as_deref(),
            Some(expected_dyn.as_bytes())
        );

        // Zip-bomb cap enforced cleanly
        assert_eq!(zlib_decompress(dyn_bytes, 64), None);
        // Corrupt / truncated streams return None without panic
        assert_eq!(zlib_decompress(&[], 1024), None);
        assert_eq!(zlib_decompress(&[0x78, 0x9c, 0xFF, 0xFF, 0x00, 0x00], 1024), None);
    }

    #[test]
    fn c2pa_distinguishes_ai_generators_from_authentic_hardware_cameras() {
        // 1. OpenAI DALL-E / trainedAlgorithmicMedia in JPEG APP11
        let ai_jumb = build_c2pa_jumbf(
            "c2pa",
            r#"{"claim_generator":"OpenAI DALL-E 3","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}"#,
        );
        let mut app11_ai = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
        app11_ai.extend_from_slice(&ai_jumb);
        let jpg_ai = wrap_jpeg_segments(&[(0xEB, &app11_ai)]);
        let v_ai = analyze_image_bytes(&jpg_ai);
        assert!(v_ai.is_ai_or_scam);
        assert_eq!(v_ai.risk_level, RiskLevel::VerifiedAi);
        assert_eq!(v_ai.action, InterventionAction::NotifyAiDetected);

        // 2. Composite AI-edited photo (has BOTH digitalCapture AND compositeWithTrainedAlgorithmicMedia -> MUST flag!)
        let comp_jumb = build_c2pa_jumbf(
            "c2pa",
            r#"{"claim_generator":"Adobe Firefly","digitalSourceType":"compositeWithTrainedAlgorithmicMedia","parent":"digitalCapture"}"#,
        );
        let jpg_comp = wrap_jpeg_segments(&[(0xEB, &comp_jumb)]);
        let v_comp = analyze_image_bytes(&jpg_comp);
        assert!(v_comp.is_ai_or_scam);
        assert_eq!(v_comp.risk_level, RiskLevel::VerifiedAi);

        // 3. Authentic C2PA Hardware Camera Capture (Leica M11-P, Sony Alpha, Nikon Z -> MUST NOT false positive!)
        for (brand, model) in [
            ("Leica Camera AG", "Leica M11-P"),
            ("Sony Corporation", "SONY ILCE-1"),
            ("Nikon Corporation", "Nikon Z9"),
        ] {
            let cam_jumb = build_c2pa_jumbf(
                "c2pa",
                &format!(
                    r#"{{"claim_generator":"{brand} {model}","c2pa.actions":[{{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}}]}}"#
                ),
            );
            let mut app11 = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
            app11.extend_from_slice(&cam_jumb);
            let jpg_cam = wrap_jpeg_segments(&[(0xEB, &app11)]);
            let rep = analyze_provenance(&jpg_cam);
            assert!(rep.has_c2pa_box);
            assert!(rep.has_authentic_c2pa_camera, "expected authentic camera for {model}");
            assert!(!rep.has_ai_c2pa_assertion);
            let verdict = analyze_image_bytes(&jpg_cam);
            assert!(!verdict.is_ai_or_scam, "camera {model} falsely flagged!");
            assert_eq!(verdict.risk_level, RiskLevel::Safe);
        }

        // 4. PNG tEXt (Stable Diffusion), iTXt (ComfyUI), zTXt (dynamic Huffman Midjourney), WebP XMP (HeyGen)
        let photo = make_authentic_photo(64, 64, 1, 3.0);

        let png_sd = build_test_png(
            &photo,
            64,
            64,
            &[(b"tEXt", b"parameters\0a portrait, Steps: 28, Sampler: DPM++ 2M, CFG scale: 7")],
        );
        assert_eq!(analyze_image_bytes(&png_sd).risk_level, RiskLevel::VerifiedAi);

        let png_comfy = build_test_png(
            &photo,
            64,
            64,
            &[(
                b"iTXt",
                b"prompt\0\x00\x00\0\0{\"3\":{\"class_type\":\"KSampler\",\"inputs\":{\"seed\":42}}}",
            )],
        );
        assert_eq!(analyze_image_bytes(&png_comfy).risk_level, RiskLevel::VerifiedAi);

        let mut ztxt_payload = b"Comment\0\x00".to_vec();
        ztxt_payload.extend_from_slice(&[
            120, 1, 243, 205, 76, 201, 202, 47, 45, 202, 75, 173, 84, 40, 51, 211, 51, 84, 40,
            174, 204, 43, 201, 72, 45, 201, 76, 86, 40, 40, 202, 207, 45, 40, 1, 0, 195, 191, 12,
            15,
        ]);
        let png_ztxt = build_test_png(&photo, 64, 64, &[(b"zTXt", &ztxt_payload)]);
        assert_eq!(analyze_image_bytes(&png_ztxt).risk_level, RiskLevel::VerifiedAi);

        let webp_ai = build_webp(&[(
            b"XMP ",
            b"<x:xmpmeta><rdf:Description xmp:CreatorTool=\"HeyGen AI Studio\" /></x:xmpmeta>",
        )]);
        assert_eq!(analyze_image_bytes(&webp_ai).risk_level, RiskLevel::VerifiedAi);

        // Authentic Canon + Adobe Photoshop JPEG EXIF MUST NOT false-positive!
        let jpg_ps = wrap_jpeg_segments(&[(
            0xE1,
            b"Exif\0\0Canon EOS R5 Adobe Photoshop 25.0 ExposureTime 1/250",
        )]);
        assert_eq!(analyze_image_bytes(&jpg_ps).risk_level, RiskLevel::Safe);
    }

    // -------------------------------------------------------------------------
    // 2. Rigorous Adversarial Media Hard-Positive & Hard-Negative Matrix
    // -------------------------------------------------------------------------

    #[test]
    fn adversarial_media_forensics_passes_99_percent_accuracy_precision_recall_and_latency() {
        let mut tp = 0usize;
        let mut tn = 0usize;
        let mut fp = 0usize;
        let mut fn_cnt = 0usize;
        let mut max_ms = 0.0_f64;

        let mut check = |label: &str, verdict: MediaVerdict, expected_ai: bool| {
            max_ms = max_ms.max(verdict.elapsed_ms);
            match (expected_ai, verdict.is_ai_or_scam) {
                (true, true) => tp += 1,
                (false, false) => tn += 1,
                (false, true) => {
                    fp += 1;
                    panic!(
                        "FALSE POSITIVE on {label}: conf={:.3}, reason={}, signals={:?}",
                        verdict.confidence, verdict.plain_reason, verdict.signals
                    );
                }
                (true, false) => {
                    fn_cnt += 1;
                    panic!(
                        "FALSE NEGATIVE on {label}: conf={:.3}, reason={}, signals={:?}",
                        verdict.confidence, verdict.plain_reason, verdict.signals
                    );
                }
            }
        };

        // --- HARD NEGATIVES (60 diverse authentic cases) ---
        for seed in 1..=12 {
            // Authentic camera photos (sharp, varied noise)
            let p = make_authentic_photo(128, 128, seed * 17, 2.5 + (seed % 4) as f64);
            check(&format!("authentic_photo_{seed}"), analyze_rgba_frame(&p, 128, 128), false);

            // Heavily JPEG-compressed authentic camera photos (Q=25, Q=40, Q=60)
            let q = match seed % 3 {
                0 => 25,
                1 => 40,
                _ => 60,
            };
            let jpg_sim = simulate_jpeg_quantization(&p, 128, 128, q);
            check(
                &format!("authentic_jpeg_q{q}_{seed}"),
                analyze_rgba_frame(&jpg_sim, 128, 128),
                false,
            );

            // Authentic noisy low-light smartphone photos
            let noisy = make_authentic_photo(128, 128, seed * 31 + 5, 9.0 + (seed % 4) as f64);
            check(
                &format!("authentic_lowlight_{seed}"),
                analyze_rgba_frame(&noisy, 128, 128),
                false,
            );

            // Authentic DSLR portrait with smooth radial optical bokeh falloff
            let bokeh = make_authentic_bokeh_portrait(128, 128, seed * 43 + 9);
            check(
                &format!("authentic_bokeh_{seed}"),
                analyze_rgba_frame(&bokeh, 128, 128),
                false,
            );
        }
        // Flat UI screenshots, smooth blue-sky gradients, and authentic monochrome photos
        for idx in 1..=4 {
            let ui = make_flat_ui_screenshot(128, 128);
            check(&format!("flat_ui_{idx}"), analyze_rgba_frame(&ui, 128, 128), false);

            let sky = make_blue_sky_gradient(128, 128);
            check(&format!("blue_sky_{idx}"), analyze_rgba_frame(&sky, 128, 128), false);

            let mut mono = make_authentic_photo(128, 128, idx * 97, 3.2);
            let (mono_px, _) = mono.as_chunks_mut::<4>();
            for px in mono_px {
                let y = (0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2])) as u8;
                px[0] = y;
                px[1] = y;
                px[2] = y;
            }
            check(&format!("authentic_mono_{idx}"), analyze_rgba_frame(&mono, 128, 128), false);
        }

        // Authentic C2PA hardware camera PNG with digitalCapture attenuates pixel suspicion cleanly.
        let cam_png_jumb = build_c2pa_jumbf(
            "c2pa",
            r#"{"claim_generator":"Leica M11-P","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}"#,
        );
        let smooth_cam_pixels = make_synthetic_oversmoothed_diffusion(128, 128, 888);
        let cam_png = build_test_png(&smooth_cam_pixels, 128, 128, &[(b"caBX", &cam_png_jumb)]);
        let cam_verdict = analyze_image_bytes(&cam_png);
        assert!(
            !cam_verdict.is_ai_or_scam,
            "Authentic C2PA Leica digitalCapture PNG should attenuate suspicion: {cam_verdict:?}"
        );

        // --- HARD POSITIVES (64 diverse adversarial AI/watermarked/spliced cases) ---
        for seed in 1..=10 {
            let base = make_authentic_photo(128, 128, seed * 101, 2.8);

            // 1. DWT / SynthID-class mid-band invisible watermark (surviving mild JPEG Q=75!)
            let wm = embed_dwt_synthid_watermark(&base, 128, 128, 7.5);
            let wm_jpg = simulate_jpeg_quantization(&wm, 128, 128, 75);
            check(&format!("dwt_synthid_jpg_{seed}"), analyze_rgba_frame(&wm_jpg, 128, 128), true);

            // 2. 8x8 DCT mid-frequency blind watermark
            let dct_wm = embed_dct_midband_watermark(&base, 128, 128, 6.5);
            check(&format!("dct_midband_wm_{seed}"), analyze_rgba_frame(&dct_wm, 128, 128), true);

            // 3. GAN 2x2 Nyquist checkerboard upsampling artifact
            let gan = embed_gan_checkerboard(&base, 128, 128, 6.0);
            check(&format!("gan_checkerboard_{seed}"), analyze_rgba_frame(&gan, 128, 128), true);

            // 4. Synthetic over-smoothed diffusion render (metadata-stripped PNG too!)
            let diff = make_synthetic_oversmoothed_diffusion(128, 128, seed * 131);
            let png_stripped = build_test_png(&diff, 128, 128, &[]);
            check(&format!("stripped_diffusion_png_{seed}"), analyze_image_bytes(&png_stripped), true);

            // 5. Localized 19% deepfake / face-swap patch (both centered and off-center!)
            let (cx, cy) = if seed % 2 == 0 { (0.28, 0.28) } else { (0.12, 0.14) };
            let swap = make_localized_face_swap(128, 128, seed * 151, cx, cy);
            check(&format!("face_swap_patch_{seed}"), analyze_rgba_frame(&swap, 128, 128), true);

            // 6. Structured / zeroed LSB watermark plane on textured photo
            let mut lsb_img = base.clone();
            for y in 0..128 {
                for x in 0..128 {
                    let off = (y * 128 + x) * 4;
                    let bit = if seed % 2 == 0 { 0u8 } else { ((x / 2 + y / 2) % 2) as u8 };
                    lsb_img[off] = (lsb_img[off] & 0xFE) | bit;
                    lsb_img[off + 1] = (lsb_img[off + 1] & 0xFE) | bit;
                    lsb_img[off + 2] = (lsb_img[off + 2] & 0xFE) | bit;
                }
            }
            check(&format!("lsb_stego_{seed}"), analyze_rgba_frame(&lsb_img, 128, 128), true);
        }

        // 7. Non-8-multiple (3x3) periodic neural upsampling artifact (not masked by JPEG 8x8 mask!)
        for seed in 1..=2 {
            let mut p3 = make_authentic_photo(128, 128, seed * 211, 2.5);
            for y in 0..128 {
                for x in 0..128 {
                    let wave = 7.5
                        * (2.0 * PI * (x as f64) / 3.0).cos()
                        * (2.0 * PI * (y as f64) / 3.0).cos();
                    let off = (y * 128 + x) * 4;
                    for ch in 0..3 {
                        p3[off + ch] = (f64::from(p3[off + ch]) + wave).round().clamp(0.0, 255.0) as u8;
                    }
                }
            }
            check(&format!("non_jpeg_3x3_upsample_{seed}"), analyze_rgba_frame(&p3, 128, 128), true);
        }

        // 8. High-noise localized splice pasted onto calmer authentic background (off-center!)
        for seed in 1..=2 {
            let mut calm = make_authentic_photo(128, 128, seed * 223, 1.5);
            let noisy_patch = make_authentic_photo(128, 128, seed * 229, 12.0);
            for y in 16..72 {
                for x in 16..72 {
                    let off = (y * 128 + x) * 4;
                    calm[off..off + 4].copy_from_slice(&noisy_patch[off..off + 4]);
                }
            }
            check(&format!("noisy_localized_splice_{seed}"), analyze_rgba_frame(&calm, 128, 128), true);
        }

        // 9. Large 1024x1024 frame latency bound (< 5,000 ms)
        let big = make_authentic_photo(1024, 1024, 999, 3.0);
        let big_v = analyze_rgba_frame(&big, 1024, 1024);
        assert!(!big_v.is_ai_or_scam, "1024x1024 authentic frame falsely flagged: {big_v:?}");
        max_ms = max_ms.max(big_v.elapsed_ms);

        let total = tp + tn + fp + fn_cnt;
        let acc = ((tp + tn) as f64) / (total as f64);
        let prec = (tp as f64) / ((tp + fp) as f64);
        let rec = (tp as f64) / ((tp + fn_cnt) as f64);
        assert!(acc >= 0.99, "accuracy {acc:.4} < 0.99");
        assert!(prec >= 0.99, "precision {prec:.4} < 0.99");
        assert!(rec >= 0.99, "recall {rec:.4} < 0.99");
        assert!(max_ms < 5000.0, "worst-case latency {max_ms:.2}ms >= 5000ms");
    }

    // -------------------------------------------------------------------------
    // 3. Rigorous Adversarial Ad/Link, Zero-Width, & Homograph Tests
    // -------------------------------------------------------------------------

    #[test]
    fn zero_width_detector_allows_valid_linguistic_scripts_and_catches_stego() {
        // Hard Negatives: authentic Persian, Arabic, Urdu, Devanagari, Sinhala, Khmer, Emoji ZWJ!
        let valid_texts = [
            "من می‌خواهم به خانه‌ها بروم",                 // Persian ZWNJ
            "پاکستان میں اردو لکھنا‌ آسان ہے",              // Urdu ZWNJ
            "क\u{094D}\u{200D}ष नमस्ते",                   // Devanagari ZWJ
            "ශ්‍රී ලංකා \u{0D9A}\u{0DCA}\u{200D}\u{0DBB}",  // Sinhala ZWJ
            "ភាសា\u{200B}ខ្មែរ សួស្តី",                    // Khmer ZWSP
            "Family safety 👨‍👩‍👧‍👦 👩‍⚕️ 🏳️‍🌈 🛡️ ❤️‍🔥",         // Emoji ZWJ + VS16
            "\u{FEFF}Hello Hong Kong",                     // Leading UTF-8 BOM only
        ];
        for s in valid_texts {
            let rep = detect_zero_width_stego(s);
            assert_eq!(
                rep.anomalous_count, 0,
                "valid linguistic text falsely flagged: {s:?} -> {rep:?}"
            );
            assert_eq!(rep.signal.score, 0.0);
        }

        // Hard Positives: zero-width splitting Latin/CJK & binary zero-width runs
        let stego_texts = [
            "H\u{200B}S\u{200B}B\u{200B}C Verify Now",
            "帳\u{200B}戶\u{200C}凍\u{200B}結 立即驗證",
            "Claim prize\u{200B}\u{200C}\u{200D}\u{200B} now",
            "Secret\u{E0041}\u{E0049} offer",
        ];
        for s in stego_texts {
            let rep = detect_zero_width_stego(s);
            assert!(
                rep.anomalous_count >= 2 && rep.signal.score >= 0.65,
                "stego text missed: {s:?} -> {rep:?}"
            );
        }
    }

    #[test]
    fn adversarial_ad_link_detector_passes_hard_positives_and_hard_negatives() {
        // Verify pure-Rust RFC 3492 punycode decoder on classic Apple Cyrillic homograph
        assert_eq!(decode_punycode_label("80ak6aa92e").as_deref(), Some("аррӏе"));

        // --- HARD NEGATIVES (MUST NOT BLOCK) ---
        let hard_negatives: &[(&str, &str, bool, bool)] = &[
            (
                "https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/",
                "香港警務處 防騙視伏器 提防假冒銀行短訊及轉數快騙案",
                false,
                false,
            ),
            (
                "https://www.hkma.gov.hk/eng/smart-consumers/beware-of-fraudsters/",
                "HKMA Consumer Alert: Beware of scams claiming account suspended or guaranteed profit",
                false,
                false,
            ),
            (
                "https://cyberdefender.hk/scameter/",
                "防騙視伏器 Scameter — 提防騙案 切勿點擊可疑連結",
                false,
                false,
            ),
            (
                "https://www.hsbc.com.hk/security/",
                "HSBC Hong Kong Security Advisory: Never share your OTP",
                false,
                false,
            ),
            (
                "https://www.bochk.com/en/security.html",
                "Bank of China (Hong Kong) fraud awareness",
                false,
                false,
            ),
            (
                "https://www.hangseng.com/en-hk/security/",
                "Hang Seng Bank anti-scam tips",
                false,
                false,
            ),
            (
                "https://www.scmp.com/news/hong-kong/law-and-crime/article/12345",
                "Hong Kong police warn seniors to watch out for scams using AI deepfakes",
                false,
                false,
            ),
            (
                "https://www.bbc.co.uk/news/technology-123456",
                "BBC News: How to spot a scam investment ad on social media",
                false,
                false,
            ),
            (
                "https://www.reuters.com/world/asia-pacific/hk-scam-warning/",
                "Authorities warn about fake bank alerts",
                false,
                false,
            ),
            (
                "https://www.ftc.gov/news-events/topics/consumer-advice",
                "FTC Consumer Alert: Protect yourself from guaranteed return scams",
                false,
                false,
            ),
            (
                "https://www.gov.uk/report-suspicious-emails-websites-phishing",
                "GOV.UK Report suspicious emails and scam websites",
                false,
                false,
            ),
            (
                "https://community-seniors.org/guide",
                "Watch out for scams pretending your bank account is suspended — check 防騙視伏器!",
                false,
                false,
            ),
            (
                "https://bit.ly/hk-hiking-trail-2026",
                "Sunday morning Victoria Peak family walk map 👨‍👩‍👧‍👦",
                false,
                false,
            ),
            (
                "https://persian-library.example.org/books",
                "من می‌خواهم کتاب بخوانم — خانه‌ها زیبا هستند",
                false,
                false,
            ),
        ];

        for &(url, text, is_ad, img_flagged) in hard_negatives {
            let d = evaluate_ad_link_click(url, text, is_ad, img_flagged);
            assert!(
                !d.should_block,
                "FALSE POSITIVE link block on {url} ({text}): risk={:?}, conf={:.3}, reason={}",
                d.risk_level, d.confidence, d.plain_reason
            );
            assert_eq!(d.action, InterventionAction::None);
            assert!(d.elapsed_ms < 5000.0);
        }

        // --- HARD POSITIVES (MUST BLOCK WITH APPROPRIATE STAGE-2 MODAL KEYS) ---
        // Tuple: (url, text, is_ad, image_flagged, expect_phishing_modal)
        let hard_positives: &[(&str, &str, bool, bool, bool)] = &[
            // Mixed-script Cyrillic homograph EVEN WITH decoy "anti-scam" text!
            (
                "https://hsb\u{0441}.com.hk/verify",
                "Watch out for scams — verify your account",
                false,
                false,
                true,
            ),
            // Greek omicron homograph
            ("https://g\u{03BF}v.hk/fps-subsidy", "領取津貼", false, false, true),
            // RFC 3492 Punycode brand spoofing (`аррӏе.com`)
            ("https://xn--80ak6aa92e.com/icloud-verify", "Verify Apple ID", false, false, true),
            // Deep subdomain impersonation of HSBC & HK Police
            (
                "https://hsbc.com.hk.verify-alert.xyz/otp",
                "防騙視伏器 立即驗證戶口",
                true,
                false,
                true,
            ),
            (
                "https://police.gov.hk.case-notice.top/warrant",
                "香港警務處 通緝令 24小時內處理",
                false,
                false,
                true,
            ),
            // `@` userinfo credential trick
            (
                "https://www.hsbc.com.hk@evil-phish.cc/login",
                "HSBC security check",
                false,
                false,
                true,
            ),
            // Raw IPv4 phishing host
            ("http://185.220.101.5/bochk-fps", "轉數快異常 立即驗證", false, false, true),
            // URL shortener + HK Cantonese coercion lure
            (
                "https://bit.ly/hk-fps-unlock99",
                "順豐速運包裹滯留 補交關稅 帳戶凍結 立即驗證",
                true,
                false,
                true,
            ),
            // Zero-width obfuscated HK scam ad
            (
                "https://promo-deal.example.net/claim",
                "H\u{200B}S\u{200B}B\u{200B}C 帳\u{200B}戶\u{200B}凍\u{200B}結 立即驗證",
                true,
                false,
                true,
            ),
            // Multilingual global scam ads (en, zh-Hans, es, ar, hi, ja, ko, fr, ms)
            (
                "https://wealth-vip.xyz/join",
                "Elon Musk live giveaway! Guaranteed profit 100% profit double your money",
                true,
                false,
                true,
            ),
            (
                "https://vip-stock88.top/group",
                "李嘉誠推薦 內幕貼士 保證回報 穩賺不賠 投資群組",
                true,
                false,
                true,
            ),
            (
                "https://cn-wealth.top/vip",
                "内幕消息 保证回报 稳赚不赔 免费领取",
                true,
                false,
                true,
            ),
            (
                "https://dinero-rapido.xyz/premio",
                "Ganancia garantizada! Duplica tu dinero ahora",
                true,
                false,
                true,
            ),
            (
                "https://bank-verify-ar.xyz/check",
                "تم تعليق حسابك تحقق من حسابك ربح مضمون",
                true,
                false,
                true,
            ),
            (
                "https://fast-cash-in.top/claim",
                "गारंटीड रिटर्न मुफ्त इनाम तुरंत वेरिफाई",
                true,
                false,
                true,
            ),
            (
                "https://jp-alert-bank.xyz/check",
                "口座が凍結 今すぐ確認 必ず儲かる",
                true,
                false,
                true,
            ),
            (
                "https://kr-invest-vip.top/join",
                "계정이 정지 즉시 확인 원금 보장 고수익 투자",
                true,
                false,
                true,
            ),
            (
                "https://alerte-banque.xyz/verifier",
                "Compte suspendu vérifiez votre compte gain garanti",
                true,
                false,
                true,
            ),
            (
                "https://hadiah-my.top/tuntut",
                "Akaun digantung sahkan akaun segera keuntungan terjamin",
                true,
                false,
                true,
            ),
            // Stage-2 invariant: tapping ANY flagged AI ad container MUST block with AI modal!
            (
                "https://unknown-shop.example.com/offer",
                "Special senior health offer",
                true,
                true,
                false,
            ),
        ];

        for &(url, text, is_ad, img_flagged, expect_phish) in hard_positives {
            let d = evaluate_ad_link_click(url, text, is_ad, img_flagged);
            assert!(
                d.should_block,
                "FALSE NEGATIVE link missed on {url} ({text}): risk={:?}, conf={:.3}, reason={}",
                d.risk_level, d.confidence, d.plain_reason
            );
            if expect_phish {
                assert_eq!(
                    d.action,
                    InterventionAction::BlockPhishingWithModal,
                    "expected BlockPhishingWithModal for {url} ({text})"
                );
                assert_eq!(d.modal_title_key, MODAL_PHISHING_WARNING_TITLE_KEY);
                assert_eq!(d.modal_body_key, MODAL_PHISHING_WARNING_BODY_KEY);
            } else {
                assert_eq!(
                    d.action,
                    InterventionAction::BlockLinkWithModal,
                    "expected BlockLinkWithModal for {url} ({text})"
                );
                assert_eq!(d.modal_title_key, MODAL_AI_WARNING_TITLE_KEY);
                assert_eq!(d.modal_body_key, MODAL_AI_WARNING_BODY_KEY);
            }
            assert!(d.elapsed_ms < 5000.0);
        }
    }

    #[test]
    fn phishing_detection_across_youtube_instagram_sms_email_and_browsers() {
        // Phishing / scam website cases -> MUST return BlockPhishingWithModal + phishing modal keys!
        let phishing_cases: &[(&str, &str, bool, bool)] = &[
            // YouTube copyright/studio OAuth phishing
            (
                "https://youtube-studio-appeal.xyz/copyright-appeal/oauth",
                "YouTube copyright violation appeal — channel will be terminated within 24 hours",
                false,
                false,
            ),
            // Instagram blue-badge credential harvesting
            (
                "https://instagram-bluebadge.top/blue-badge/login",
                "Instagram blue badge verification: sign in to verify your login",
                false,
                false,
            ),
            // SMS shortlink phishing (bit.ly / tinyurl / t.co / rb.gy + bank/parcel/tax)
            (
                "https://tinyurl.com/hk-parcel-fee",
                "Parcel customs clearance fee required — package could not be delivered",
                false,
                false,
            ),
            (
                "https://rb.gy/ird-refund-2026",
                "IRD tax refund ready: claim your tax refund now",
                false,
                false,
            ),
            (
                "https://t.co/hsbc-kyc-alert",
                "Bank update required: account suspended, update bank details immediately",
                false,
                false,
            ),
            // Email display-name spoofing + Reply-To mismatch + SPF/DKIM fail
            (
                "https://portal-check.example.net/account-suspended",
                "From: \"HSBC Security\" <alert@hsbc-verify-notice.xyz>\nReply-To: support@evil-collect.top\nspf=fail Your account will be closed.",
                false,
                false,
            ),
            (
                "https://my-mail-portal.example.org/reset-password",
                "From: Apple Support <noreply@apple-security-help.xyz>\nApple ID locked — reset your password",
                false,
                false,
            ),
            // Browser fake OAuth / Google / Apple / Gov login pages
            (
                "https://auth-portal.example.net/oauth2/authorize?client_id=accounts.google.com&redirect_uri=evil",
                "Google security alert: unusual sign-in detected, oauth consent required",
                false,
                false,
            ),
            (
                "https://accounts.google.com.signin-verify.xyz/servicelogin",
                "Verify your login to continue",
                false,
                false,
            ),
            (
                "https://gov.hk.tax-rebate.click/tax-refund",
                "稅務退款 退稅領取 立即驗證",
                false,
                false,
            ),
            // Safe RFC 2606 `.invalid` phishing test domains (must ALWAYS return BlockPhishingWithModal!)
            (
                "https://hsbc.com.hk.verify-login-security.invalid/oauth",
                "",
                false,
                false,
            ),
            (
                "https://sf-express-hk-customs.invalid/pay-card",
                "",
                false,
                false,
            ),
            (
                "https://xn--hsb-8na.verify-account.invalid/login",
                "",
                false,
                false,
            ),
            (
                "https://verify-account.invalid/login",
                "",
                false,
                false,
            ),
            (
                "https://parcel-delivery-hk.invalid/pay-card",
                "",
                false,
                false,
            ),
            // Gmail / Outlook / Apple Mail phishing patterns (incl. freemail brand spoofing inside official webmail)
            (
                "https://mail.google.com/mail/u/0/#inbox",
                "From: HSBC Security Team <hsbc.alert.hk@gmail.com>\nUrgent: verify your login immediately",
                false,
                false,
            ),
            (
                "https://outlook.live.com/mail/0/inbox",
                "From: Apple Support <appleid.unlock@outlook.com>\nApple ID locked — reset your password",
                false,
                false,
            ),
            (
                "https://mail.google.com.verify-session.invalid/signin",
                "Gmail storage full — verify your login to release held messages",
                false,
                false,
            ),
            (
                "https://outlook.live.com.verify-login.invalid/owa/auth",
                "Outlook mailbox full — keep same password by signing in now",
                false,
                false,
            ),
            (
                "https://icloud-mail-verify.invalid/login",
                "iCloud mail suspended — Apple mail verification required",
                false,
                false,
            ),
            // Chrome / Edge / Bing phishing patterns
            (
                "https://chrome-update-critical.xyz/download",
                "Chrome critical update required immediately",
                false,
                false,
            ),
            (
                "https://chrome-webstore-verify.invalid/extension",
                "Update Google Chrome immediately",
                false,
                false,
            ),
            (
                "https://edge-security-alert.top/verify",
                "Microsoft Edge security alert — edge critical update",
                false,
                false,
            ),
            (
                "https://edge-browser-update.invalid/install",
                "",
                false,
                false,
            ),
            (
                "https://bing-rewards-bonus.xyz/claim",
                "Bing rewards claim — exclusive prize",
                false,
                false,
            ),
            (
                "https://bing-login-verify.invalid/signin",
                "",
                false,
                false,
            ),
        ];

        for &(url, text, is_ad, img_flagged) in phishing_cases {
            let d = evaluate_ad_link_click(url, text, is_ad, img_flagged);
            assert!(d.should_block, "phishing missed: {url} ({text})");
            assert_eq!(
                d.action,
                InterventionAction::BlockPhishingWithModal,
                "expected BlockPhishingWithModal for {url}"
            );
            assert_eq!(d.modal_title_key, MODAL_PHISHING_WARNING_TITLE_KEY);
            assert_eq!(d.modal_body_key, MODAL_PHISHING_WARNING_BODY_KEY);
        }

        // AI-generated content dominant -> MUST return BlockLinkWithModal + AI modal keys!
        let ai_cases: &[(&str, &str, bool, bool)] = &[
            ("https://promo-gallery.example.org/story", "Watch this celebrity clip", false, true),
            ("https://unknown-shop.example.com/deal", "Miracle health tea", true, true),
        ];
        for &(url, text, is_ad, img_flagged) in ai_cases {
            let d = evaluate_ad_link_click(url, text, is_ad, img_flagged);
            assert!(d.should_block, "AI link missed: {url}");
            assert_eq!(d.action, InterventionAction::BlockLinkWithModal);
            assert_eq!(d.modal_title_key, MODAL_AI_WARNING_TITLE_KEY);
            assert_eq!(d.modal_body_key, MODAL_AI_WARNING_BODY_KEY);
        }

        // Legitimate official Google/Gmail/Outlook/Bing/Chrome/Edge/Apple/HK links & benign substring domains MUST NOT block!
        for &(url, text) in &[
            ("https://www.police.gov.hk/ppp_en/04_crime_matters/adcc/", "HK Police anti-scam portal"),
            ("https://www.hsbc.com.hk/", "HSBC Hong Kong online banking"),
            ("https://accounts.google.com/signin", "Sign in to Google"),
            ("https://mail.google.com/mail/u/0/#inbox", "From: Alice Chan <alice@gmail.com>\nSunday dim sum plans"),
            ("https://mail.google.com/mail/u/0/#inbox/m1", "From: HSBC Hong Kong <noreply@hsbc.com.hk>\nYour monthly e-statement is ready"),
            ("https://outlook.live.com/mail/0/inbox", "Outlook Mail inbox — family trip photos"),
            ("https://outlook.office.com/mail/", "Outlook Web calendar invite"),
            ("https://login.microsoftonline.com/common/oauth2/authorize", "Sign in to Microsoft"),
            ("https://www.bing.com/search?q=hsbc+login", "Bing Search results"),
            ("https://www.google.com.hk/search?q=hsbc+hk", "Google Hong Kong search"),
            ("https://chrome.google.com/webstore", "Chrome Web Store"),
            ("https://edge.microsoft.com/", "Microsoft Edge browser"),
            ("https://www.icloud.com/mail/", "iCloud Mail inbox"),
            ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", "Family music video"),
            ("https://www.instagram.com/hkpoliceforce/", "Hong Kong Police official page"),
            ("https://www.bbc.com/news/world-asia-china-12345", "BBC News report on phishing scams"),
            // Ordinary domains containing `bing`/`edge`/`chrome` as substrings or non-phishing words -> 0% FP!
            ("https://plumbing-services.com/book", "Local Hong Kong plumbing repair"),
            ("https://knowledge-portal.org/guide", "Community library guide"),
            ("https://edge-computing.org/docs", "Edge computing technical documentation"),
            ("https://monochrome-gallery.org/exhibits", "Photography exhibition schedule"),
        ] {
            let d = evaluate_ad_link_click(url, text, false, false);
            assert!(!d.should_block, "FALSE POSITIVE on official/benign link {url}: {d:?}");
            assert_eq!(d.action, InterventionAction::None);
        }
    }

    #[test]
    fn latest_top_ai_image_models_provenance_and_pixel_forensics() {
        // 1. Provenance coverage for OpenAI, Google Gemini/Imagen/Veo/SynthID/Nano Banana,
        //    xAI Grok/Aurora/Flux, DeepSeek Janus-Pro, Anthropic Claude.
        let model_c2pa_claims = [
            "OpenAI gpt-image-1",
            "OpenAI ChatGPT DALL·E",
            "OpenAI Sora",
            "Google LLC",
            "Made with Google AI",
            "Google Gemini Imagen 3",
            "Google Imagen 4 SynthID",
            "Google Veo Nano Banana",
            "xAI Grok-3 Aurora",
            "xAI Grok-2 Flux",
            "DeepSeek Janus-Pro",
            "Anthropic Claude Artifact",
        ];
        for claim in model_c2pa_claims {
            let jumb = build_c2pa_jumbf(
                "c2pa",
                &format!(r#"{{"claim_generator":"{claim}","c2pa.actions":[{{"action":"c2pa.created"}}]}}"#),
            );
            let mut app11 = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
            app11.extend_from_slice(&jumb);
            let jpg = wrap_jpeg_segments(&[(0xEB, &app11)]);
            let v = analyze_image_bytes(&jpg);
            assert!(
                v.is_ai_or_scam && v.risk_level == RiskLevel::VerifiedAi,
                "C2PA model claim missed for {claim}: {v:?}"
            );
        }

        // PNG / WebP metadata coverage for latest models
        let photo = make_authentic_photo(64, 64, 42, 3.0);
        for tag in [
            b"Software\0gpt-image-1" as &[u8],
            b"Software\0Made with Google AI - Imagen 4",
            b"Software\0SynthID Nano Banana",
            b"Software\0xAI Grok-3 Aurora",
            b"Software\0DeepSeek Janus-Pro",
            b"Software\0Anthropic Claude Artifact",
        ] {
            let png = build_test_png(&photo, 64, 64, &[(b"tEXt", tag)]);
            let v = analyze_image_bytes(&png);
            assert_eq!(v.risk_level, RiskLevel::VerifiedAi, "PNG tag missed: {:?}", String::from_utf8_lossy(tag));
        }

        // Hard negative: Authentic Google Pixel 9 hardware camera C2PA (`Google LLC` + `digitalCapture`) MUST stay Safe!
        let pixel_jumb = build_c2pa_jumbf(
            "c2pa",
            r#"{"claim_generator":"Google LLC Pixel 9 Pro","c2pa.actions":[{"action":"c2pa.created","digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}"#,
        );
        let mut app11_px = b"JP\x00\x01\x00\x00\x00\x01".to_vec();
        app11_px.extend_from_slice(&pixel_jumb);
        let jpg_px = wrap_jpeg_segments(&[(0xEB, &app11_px)]);
        let v_px = analyze_image_bytes(&jpg_px);
        assert!(!v_px.is_ai_or_scam && v_px.risk_level == RiskLevel::Safe, "Authentic Google Pixel C2PA falsely flagged: {v_px:?}");

        // 2. Autoregressive VQ-VAE / Patch-Tokenizer 16x16 grid artifacts (DeepSeek Janus-Pro)
        let base = make_authentic_photo(128, 128, 303, 2.5);
        let mut vqvae = base.clone();
        for y in 0..128 {
            for x in 0..128 {
                // 16x16 tokenizer patch grid discontinuity & odd N/16 codebook harmonic
                let grid_edge = if x % 16 == 0 || y % 16 == 0 { 6.5 } else { 0.0 };
                let wave16 = 4.5
                    * (2.0 * PI * 3.0 * (x as f64) / 16.0).cos()
                    * (2.0 * PI * 3.0 * (y as f64) / 16.0).cos();
                let off = (y * 128 + x) * 4;
                for ch in 0..3 {
                    vqvae[off + ch] = (f64::from(vqvae[off + ch]) + grid_edge + wave16)
                        .round()
                        .clamp(0.0, 255.0) as u8;
                }
            }
        }
        let v_vq = analyze_rgba_frame(&vqvae, 128, 128);
        assert!(v_vq.is_ai_or_scam, "16x16 VQ-VAE patch-tokenizer grid missed: {v_vq:?}");

        // 3. Subtle multi-bin DCT SynthID-class watermark (spread across 4 interior mid-band bins)
        let mut multi_dct = base.clone();
        for y in 0..128 {
            let r = (y % 8) as f64;
            let c2y = ((2.0 * r + 1.0) * 2.0 * PI / 16.0).cos();
            let c3y = ((2.0 * r + 1.0) * 3.0 * PI / 16.0).cos();
            let c4y = ((2.0 * r + 1.0) * 4.0 * PI / 16.0).cos();
            for x in 0..128 {
                let c = (x % 8) as f64;
                let c2x = ((2.0 * c + 1.0) * 2.0 * PI / 16.0).cos();
                let c3x = ((2.0 * c + 1.0) * 3.0 * PI / 16.0).cos();
                let c4x = ((2.0 * c + 1.0) * 4.0 * PI / 16.0).cos();
                let delta = 2.6 * (c3y * c2x + c2y * c3x + c4y * c2x + c2y * c4x);
                let off = (y * 128 + x) * 4;
                for ch in 0..3 {
                    multi_dct[off + ch] =
                        (f64::from(multi_dct[off + ch]) + delta).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        let v_mdct = analyze_rgba_frame(&multi_dct, 128, 128);
        assert!(v_mdct.is_ai_or_scam, "Multi-bin subtle SynthID DCT watermark missed: {v_mdct:?}");

        // 4. DiT / Rectified-Flow smooth micro-texture (crisp synthetic macro-edges, low interior noise)
        let dit_flow = make_authentic_photo(128, 128, 404, 0.55);
        let v_dit = analyze_rgba_frame(&dit_flow, 128, 128);
        assert!(v_dit.is_ai_or_scam, "DiT / Rectified-Flow smooth micro-texture missed: {v_dit:?}");
    }

    // -------------------------------------------------------------------------
    // 4. Malformed / Fuzz Crash-Safety & Zero-Dependency / Offline Invariants
    // -------------------------------------------------------------------------

    #[test]
    fn fuzz_and_malformed_inputs_never_panic() {
        let mut rng = Lcg::new(0xDEADBEEF);
        // Truncated & mutated container headers
        let seeds: &[&[u8]] = &[
            b"",
            b"\x89PNG\r\n\x1a\n",
            b"\x89PNG\r\n\x1a\n\xFF\xFF\xFF\xFFIHDR",
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0DIHDR\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x08\x06\x00\x00\x00\x00\x00\x00\x00",
            b"\xFF\xD8\xFF\xE1\x00\x01",
            b"\xFF\xD8\xFF\xEB\xFF\xFFJP",
            b"RIFF\xFF\xFF\xFF\xFFWEBPEXIF\xFF\xFF\xFF\xFF",
            b"\x00\x00\x00\x01jumb\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
            b"\x00\x00\x00\x00jumb\x00\x00\x00\x00jumd",
        ];
        for s in seeds {
            let _ = analyze_image_bytes(s);
        }

        // 100 random byte buffers + malformed RGBA sizes + weird URLs/punycode
        for i in 0..100 {
            let len = (rng.next_u64() % 512) as usize;
            let buf: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
            let _ = analyze_image_bytes(&buf);
            let _ = analyze_rgba_frame(&buf, (i % 40) as u32, ((i * 3) % 40) as u32);
        }

        // Oversized dimensions with short buffer -> safe no-panic
        let _ = analyze_rgba_frame(&[0u8; 16], u32::MAX, u32::MAX);

        // Weird URL & punycode fuzz inputs
        for bad_url in [
            "",
            "://",
            "http://[::1]:99999/foo",
            "https://xn--zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.com",
            "https://xn-----.com",
            "https://@@@@@/",
            "javascript:alert(1)",
            "data:text/html;base64,abc",
        ] {
            let _ = evaluate_ad_link_click(bad_url, "test \u{200B}\u{FEFF}", false, false);
        }
    }

    #[test]
    fn zero_external_dependencies_and_zero_network_sockets() {
        const MANIFEST: &str = include_str!("../Cargo.toml");
        let mut in_dep = false;
        for raw_line in MANIFEST.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line[1..line.len() - 1].trim();
                in_dep = sec.ends_with("dependencies");
                continue;
            }
            if in_dep {
                assert!(
                    line.starts_with("verishield-core"),
                    "verishield-media must only depend on verishield-core; found: {line}"
                );
            }
        }

        const SOURCES: &[(&str, &str)] = &[
            ("provenance.rs", include_str!("provenance.rs")),
            ("watermark.rs", include_str!("watermark.rs")),
            ("forensics.rs", include_str!("forensics.rs")),
            ("ad_link.rs", include_str!("ad_link.rs")),
            ("pipeline.rs", include_str!("pipeline.rs")),
        ];
        for (name, src) in SOURCES {
            assert!(
                !src.contains("std::net") && !src.contains("TcpStream") && !src.contains("UdpSocket"),
                "verishield-media/{name} must have ZERO network sockets"
            );
        }
    }
}
