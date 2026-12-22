//! Offline C2PA / JUMBF provenance parser, container metadata scanner (PNG/JPEG/WebP),
//! pure-Rust RFC 1950/1951 zlib/DEFLATE decoder, and PNG RGBA pixel extractor.

use verishield_core::DetectionSignal;

/// Maximum decompressed size for metadata chunks (`zTXt`/`iTXt`) to defeat zip bombs.
const MAX_METADATA_INFLATE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum decompressed size for PNG `IDAT` pixel streams (`<= 32 MiB`).
const MAX_PNG_INFLATE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum PNG dimensions decoded into RGBA pixels.
const MAX_PNG_DIM: u32 = 4096;
/// Maximum JUMBF box recursion depth.
const MAX_JUMBF_DEPTH: usize = 16;
/// Maximum JUMBF boxes visited per container.
const MAX_JUMBF_BOXES: usize = 4096;

/// C2PA Manifest Store JUMBF UUID: `63327061-0011-0010-8000-00aa00389b71` ("c2pa" prefix).
const C2PA_MANIFEST_UUID: [u8; 16] = [
    0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

/// Detected image container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerFormat {
    Png,
    Jpeg,
    WebP,
    IsoBmff,
    Unknown,
}

/// Structured output of provenance and container metadata inspection.
#[derive(Debug, Clone, PartialEq)]
pub struct ProvenanceReport {
    pub format: ContainerFormat,
    pub has_c2pa_box: bool,
    pub has_ai_c2pa_assertion: bool,
    pub has_ai_metadata: bool,
    pub has_authentic_c2pa_camera: bool,
    pub has_authentic_camera_exif: bool,
    pub matched_ai_markers: Vec<String>,
    pub matched_camera_markers: Vec<String>,
    pub signal: DetectionSignal,
}

/// Decoded RGBA frame extracted from an encoded container (currently PNG).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRgba {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Inspects raw image/container bytes for C2PA/JUMBF manifests and PNG/JPEG/WebP AI or camera metadata.
///
/// Guaranteed never to panic on truncated, corrupt, or adversarial byte sequences.
pub fn analyze_provenance(bytes: &[u8]) -> ProvenanceReport {
    let format = detect_format(bytes);
    let mut c2pa_blobs: Vec<Vec<u8>> = Vec::new();
    let mut text_entries: Vec<(String, String)> = Vec::new();
    let mut raw_exif_blobs: Vec<&[u8]> = Vec::new();

    match format {
        ContainerFormat::Png => {
            scan_png_metadata(bytes, &mut c2pa_blobs, &mut text_entries, &mut raw_exif_blobs);
        }
        ContainerFormat::Jpeg => {
            scan_jpeg_metadata(bytes, &mut c2pa_blobs, &mut text_entries, &mut raw_exif_blobs);
        }
        ContainerFormat::WebP => {
            scan_webp_metadata(bytes, &mut c2pa_blobs, &mut text_entries, &mut raw_exif_blobs);
        }
        ContainerFormat::IsoBmff => {
            c2pa_blobs.push(bytes.to_vec());
        }
        ContainerFormat::Unknown => {
            // Still scan for embedded raw JUMBF boxes if caller passed an extracted JUMBF payload.
            if find_subslice(bytes, b"jumb").is_some() || find_subslice(bytes, b"jumd").is_some() {
                c2pa_blobs.push(bytes.to_vec());
            }
        }
    }

    let mut has_c2pa_box = false;
    let mut has_ai_c2pa_assertion = false;
    let mut has_authentic_c2pa_camera = false;
    let mut matched_ai_markers: Vec<String> = Vec::new();
    let mut matched_camera_markers: Vec<String> = Vec::new();

    // 1. Parse all extracted C2PA / JUMBF boxes.
    let mut visited_boxes = 0usize;
    for blob in &c2pa_blobs {
        parse_jumbf_boxes(
            blob,
            0,
            &mut visited_boxes,
            &mut has_c2pa_box,
            &mut has_ai_c2pa_assertion,
            &mut has_authentic_c2pa_camera,
            &mut matched_ai_markers,
            &mut matched_camera_markers,
        );
    }

    // 2. Scan extracted container metadata text entries (PNG tEXt/iTXt/zTXt, JPEG APP1/COM, WebP XMP/EXIF).
    let mut has_ai_metadata = false;
    let mut has_authentic_camera_exif = false;

    for (key, value) in &text_entries {
        let key_lc = key.to_ascii_lowercase();
        let val_lc = value.to_ascii_lowercase();

        // Check XMP/text embedded C2PA or IPTC digitalSourceType claims.
        if let Some(m) = match_c2pa_ai_source_type(&val_lc) {
            has_ai_metadata = true;
            push_unique(&mut matched_ai_markers, format!("metadata:{m}"));
        }

        // Stable Diffusion Automatic1111/Forge/Fooocus `parameters` chunk.
        if key_lc == "parameters"
            && (val_lc.contains("steps:")
                || val_lc.contains("sampler:")
                || val_lc.contains("cfg scale:")
                || val_lc.contains("negative prompt:"))
        {
            has_ai_metadata = true;
            push_unique(&mut matched_ai_markers, "stable_diffusion_parameters".to_string());
        }

        // ComfyUI JSON graph stored in PNG `prompt` / `workflow` chunks.
        if (key_lc == "prompt" || key_lc == "workflow")
            && ((val_lc.contains("\"class_type\"") && val_lc.contains("\"inputs\""))
                || val_lc.contains("ksampler")
                || val_lc.contains("cliptextencode")
                || val_lc.contains("checkpointloadersimple"))
        {
            has_ai_metadata = true;
            push_unique(&mut matched_ai_markers, "comfyui_workflow".to_string());
        }

        // Known AI generator names & explicit AI disclosure tags.
        for (marker, label) in AI_GENERATOR_SIGNATURES {
            if val_lc.contains(marker) || key_lc.contains(marker) {
                has_ai_metadata = true;
                push_unique(&mut matched_ai_markers, format!("generator:{label}"));
            }
        }
        // Google LLC in XMP/metadata without Pixel hardware camera / digitalCapture context.
        if (val_lc.contains("google llc") || key_lc.contains("google llc"))
            && !val_lc.contains("digitalcapture")
            && !val_lc.contains("pixel")
        {
            has_ai_metadata = true;
            push_unique(&mut matched_ai_markers, "generator:Google AI".to_string());
        }

        // Authentic hardware camera indicators in XMP/EXIF text.
        if val_lc.contains("digitalcapture") && !val_lc.contains("trainedalgorithmicmedia") {
            has_authentic_camera_exif = true;
            push_unique(&mut matched_camera_markers, "xmp:digitalCapture".to_string());
        }
        if let Some(cam) = match_authentic_camera_make(&val_lc) {
            if has_camera_exposure_context(&val_lc) {
                has_authentic_camera_exif = true;
                push_unique(&mut matched_camera_markers, format!("camera:{cam}"));
            }
        }
    }

    // 3. Scan raw binary EXIF payloads for camera makes/models or injected AI generator tags.
    for exif in raw_exif_blobs {
        let ascii = extract_ascii_runs(exif);
        let lc = ascii.to_ascii_lowercase();
        if let Some(m) = match_c2pa_ai_source_type(&lc) {
            has_ai_metadata = true;
            push_unique(&mut matched_ai_markers, format!("exif:{m}"));
        }
        for (marker, label) in AI_GENERATOR_SIGNATURES {
            if lc.contains(marker) {
                has_ai_metadata = true;
                push_unique(&mut matched_ai_markers, format!("exif_generator:{label}"));
            }
        }
        if lc.contains("google llc")
            && !lc.contains("digitalcapture")
            && !lc.contains("pixel")
            && !has_camera_exposure_context(&lc)
        {
            has_ai_metadata = true;
            push_unique(&mut matched_ai_markers, "exif_generator:Google AI".to_string());
        }
        if let Some(cam) = match_authentic_camera_make(&lc) {
            has_authentic_camera_exif = true;
            push_unique(&mut matched_camera_markers, format!("exif_camera:{cam}"));
        }
    }

    // AI assertions ALWAYS supersede authentic camera assertions (e.g., AI-inpainted camera photo).
    if has_ai_c2pa_assertion || has_ai_metadata {
        has_authentic_c2pa_camera = false;
    }

    let (score, weight, detail) = if has_ai_c2pa_assertion {
        (
            1.0,
            1.0,
            format!(
                "Verified C2PA generative-AI provenance ({})",
                matched_ai_markers.join(", ")
            ),
        )
    } else if has_ai_metadata {
        (
            0.98,
            0.95,
            format!(
                "Container AI generator metadata detected ({})",
                matched_ai_markers.join(", ")
            ),
        )
    } else if has_authentic_c2pa_camera {
        (
            0.0,
            0.85,
            format!(
                "Authentic C2PA hardware camera capture ({})",
                matched_camera_markers.join(", ")
            ),
        )
    } else if has_authentic_camera_exif {
        (
            0.0,
            0.35,
            format!(
                "Authentic camera EXIF metadata ({})",
                matched_camera_markers.join(", ")
            ),
        )
    } else {
        (
            0.0,
            0.0,
            "No C2PA or generator provenance metadata present".to_string(),
        )
    };

    ProvenanceReport {
        format,
        has_c2pa_box,
        has_ai_c2pa_assertion,
        has_ai_metadata,
        has_authentic_c2pa_camera,
        has_authentic_camera_exif,
        matched_ai_markers,
        matched_camera_markers,
        signal: DetectionSignal::new("c2pa_provenance", "provenance", score, weight, detail),
    }
}

/// Detects the container format from magic header bytes.
pub fn detect_format(bytes: &[u8]) -> ContainerFormat {
    if bytes.len() >= 8 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        ContainerFormat::Png
    } else if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        ContainerFormat::Jpeg
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        ContainerFormat::WebP
    } else if bytes.len() >= 8
        && (&bytes[4..8] == b"ftyp" || &bytes[4..8] == b"jumb" || &bytes[4..8] == b"jP  ")
    {
        ContainerFormat::IsoBmff
    } else {
        ContainerFormat::Unknown
    }
}

/// Decodes a standard 8-bit non-interlaced PNG into RGBA pixels (zero external dependencies).
///
/// Returns `None` on non-PNG, unsupported interlace/bit-depth, corrupt, or oversized inputs.
pub fn decode_png_to_rgba(bytes: &[u8]) -> Option<DecodedRgba> {
    if detect_format(bytes) != ContainerFormat::Png {
        return None;
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut color_type = 0u8;
    let mut has_ihdr = false;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > bytes.len() {
            break;
        }
        let data = &bytes[data_start..data_end];
        match chunk_type {
            b"IHDR" if len >= 13 => {
                width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                let bit_depth = data[8];
                color_type = data[9];
                let compression = data[10];
                let filter = data[11];
                let interlace = data[12];
                if width == 0
                    || height == 0
                    || width > MAX_PNG_DIM
                    || height > MAX_PNG_DIM
                    || bit_depth != 8
                    || compression != 0
                    || filter != 0
                    || interlace != 0
                {
                    return None;
                }
                has_ihdr = true;
            }
            b"PLTE" => {
                let (triples, _) = data.as_chunks::<3>();
                palette = triples.to_vec();
            }
            b"tRNS" => {
                trns = data.to_vec();
            }
            b"IDAT" => {
                if idat.len().saturating_add(data.len()) > MAX_PNG_INFLATE_BYTES {
                    return None;
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if !has_ihdr || idat.is_empty() {
        return None;
    }

    let bpp: usize = match color_type {
        0 => 1, // Grayscale
        2 => 3, // RGB
        3 => 1, // Indexed
        4 => 2, // Grayscale + Alpha
        6 => 4, // RGBA
        _ => return None,
    };

    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.checked_mul(bpp)?;
    let expected_raw = h.checked_mul(row_bytes.checked_add(1)?)?;
    if expected_raw > MAX_PNG_INFLATE_BYTES {
        return None;
    }

    let raw = zlib_decompress(&idat, expected_raw)?;
    if raw.len() != expected_raw {
        return None;
    }

    let mut prev_row = vec![0u8; row_bytes];
    let mut cur_row = vec![0u8; row_bytes];
    let mut rgba = Vec::with_capacity(w.checked_mul(h)?.checked_mul(4)?);

    for y in 0..h {
        let row_start = y * (row_bytes + 1);
        let filter = raw[row_start];
        let src = &raw[row_start + 1..row_start + 1 + row_bytes];
        match filter {
            0 => cur_row.copy_from_slice(src),
            1 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { cur_row[i - bpp] } else { 0 };
                    cur_row[i] = src[i].wrapping_add(left);
                }
            }
            2 => {
                for i in 0..row_bytes {
                    cur_row[i] = src[i].wrapping_add(prev_row[i]);
                }
            }
            3 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { u16::from(cur_row[i - bpp]) } else { 0 };
                    let up = u16::from(prev_row[i]);
                    cur_row[i] = src[i].wrapping_add(((left + up) >> 1) as u8);
                }
            }
            4 => {
                for i in 0..row_bytes {
                    let a = if i >= bpp { cur_row[i - bpp] } else { 0 };
                    let b = prev_row[i];
                    let c = if i >= bpp { prev_row[i - bpp] } else { 0 };
                    cur_row[i] = src[i].wrapping_add(paeth_predictor(a, b, c));
                }
            }
            _ => return None,
        }

        match color_type {
            0 => {
                for &g in &cur_row {
                    rgba.extend_from_slice(&[g, g, g, 255]);
                }
            }
            2 => {
                let (pixels, _) = cur_row.as_chunks::<3>();
                for &[r, g, b] in pixels {
                    rgba.extend_from_slice(&[r, g, b, 255]);
                }
            }
            3 => {
                for &idx in &cur_row {
                    let rgb = palette.get(idx as usize).copied().unwrap_or([0, 0, 0]);
                    let a = trns.get(idx as usize).copied().unwrap_or(255);
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                }
            }
            4 => {
                let (pixels, _) = cur_row.as_chunks::<2>();
                for &[g, a] in pixels {
                    rgba.extend_from_slice(&[g, g, g, a]);
                }
            }
            6 => rgba.extend_from_slice(&cur_row),
            _ => return None,
        }

        std::mem::swap(&mut prev_row, &mut cur_row);
    }

    Some(DecodedRgba {
        width,
        height,
        rgba,
    })
}

// -----------------------------------------------------------------------------
// Container Scanners (PNG, JPEG, WebP)
// -----------------------------------------------------------------------------

fn scan_png_metadata<'a>(
    bytes: &'a [u8],
    c2pa_blobs: &mut Vec<Vec<u8>>,
    text_entries: &mut Vec<(String, String)>,
    raw_exif_blobs: &mut Vec<&'a [u8]>,
) {
    let mut pos = 8usize;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        if data_end + 4 > bytes.len() {
            break;
        }
        let data = &bytes[data_start..data_end];

        match chunk_type {
            b"tEXt" => {
                if let Some(nul) = data.iter().position(|&b| b == 0) {
                    let kw = String::from_utf8_lossy(&data[..nul]).into_owned();
                    let val = String::from_utf8_lossy(&data[nul + 1..]).into_owned();
                    text_entries.push((kw, val));
                }
            }
            b"zTXt" => {
                if let Some(nul) = data.iter().position(|&b| b == 0) {
                    if nul + 2 <= data.len() && data[nul + 1] == 0 {
                        let kw = String::from_utf8_lossy(&data[..nul]).into_owned();
                        if let Some(inflated) =
                            zlib_decompress(&data[nul + 2..], MAX_METADATA_INFLATE_BYTES)
                        {
                            let val = String::from_utf8_lossy(&inflated).into_owned();
                            text_entries.push((kw, val));
                        }
                    }
                }
            }
            b"iTXt" => {
                if let Some(nul1) = data.iter().position(|&b| b == 0) {
                    let kw = String::from_utf8_lossy(&data[..nul1]).into_owned();
                    if nul1 + 3 <= data.len() {
                        let comp_flag = data[nul1 + 1];
                        let comp_method = data[nul1 + 2];
                        let rest = &data[nul1 + 3..];
                        // Skip language_tag\0 and translated_keyword\0.
                        if let Some(nul2) = rest.iter().position(|&b| b == 0) {
                            let rest2 = &rest[nul2 + 1..];
                            if let Some(nul3) = rest2.iter().position(|&b| b == 0) {
                                let text_bytes = &rest2[nul3 + 1..];
                                if comp_flag == 0 {
                                    text_entries.push((
                                        kw,
                                        String::from_utf8_lossy(text_bytes).into_owned(),
                                    ));
                                } else if comp_flag == 1 && comp_method == 0 {
                                    if let Some(inflated) =
                                        zlib_decompress(text_bytes, MAX_METADATA_INFLATE_BYTES)
                                    {
                                        text_entries.push((
                                            kw,
                                            String::from_utf8_lossy(&inflated).into_owned(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            b"caBX" | b"JUMB" | b"jumb" => {
                c2pa_blobs.push(data.to_vec());
            }
            b"eXIf" => {
                raw_exif_blobs.push(data);
            }
            b"IEND" => break,
            _ => {}
        }

        pos = data_end + 4;
    }
}

fn scan_jpeg_metadata<'a>(
    bytes: &'a [u8],
    c2pa_blobs: &mut Vec<Vec<u8>>,
    text_entries: &mut Vec<(String, String)>,
    raw_exif_blobs: &mut Vec<&'a [u8]>,
) {
    let mut pos = 2usize; // Skip SOI (0xFF 0xD8)
    let mut app11_reassembled: Vec<u8> = Vec::new();

    while pos + 2 <= bytes.len() {
        // Seek marker prefix 0xFF.
        if bytes[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;

        // Standalone markers without length field.
        if marker == 0xD9 {
            break; // EOI
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if pos + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 {
            break;
        }
        let payload_start = pos + 2;
        let payload_end = payload_start.saturating_add(seg_len - 2).min(bytes.len());
        let payload = &bytes[payload_start..payload_end];

        match marker {
            0xE1 => {
                // APP1: EXIF or XMP
                if let Some(exif) = payload.strip_prefix(b"Exif\0\0") {
                    raw_exif_blobs.push(exif);
                } else if let Some(xmp) = payload.strip_prefix(b"http://ns.adobe.com/xap/1.0/\0") {
                    text_entries.push((
                        "xmp".to_string(),
                        String::from_utf8_lossy(xmp).into_owned(),
                    ));
                } else if let Some(xmp_ext) =
                    payload.strip_prefix(b"http://ns.adobe.com/xmp/extension/\0")
                {
                    text_entries.push((
                        "xmp_ext".to_string(),
                        String::from_utf8_lossy(xmp_ext).into_owned(),
                    ));
                } else {
                    raw_exif_blobs.push(payload);
                }
            }
            0xEB => {
                // APP11: JPEG XT / C2PA JUMBF container
                if payload.len() >= 8 && &payload[0..2] == b"JP" {
                    let box_part = &payload[8..];
                    if app11_reassembled.len().saturating_add(box_part.len())
                        <= MAX_METADATA_INFLATE_BYTES
                    {
                        app11_reassembled.extend_from_slice(box_part);
                    }
                } else {
                    c2pa_blobs.push(payload.to_vec());
                }
            }
            0xFE => {
                // COM: JPEG Comment
                text_entries.push((
                    "comment".to_string(),
                    String::from_utf8_lossy(payload).into_owned(),
                ));
            }
            0xDA => {
                // SOS: Entropy-coded scan follows; stop segment walking.
                break;
            }
            _ => {}
        }

        pos = payload_end;
    }

    if !app11_reassembled.is_empty() {
        c2pa_blobs.push(app11_reassembled);
    }
}

fn scan_webp_metadata<'a>(
    bytes: &'a [u8],
    c2pa_blobs: &mut Vec<Vec<u8>>,
    text_entries: &mut Vec<(String, String)>,
    raw_exif_blobs: &mut Vec<&'a [u8]>,
) {
    let mut pos = 12usize; // Skip RIFF + file_size + WEBP
    while pos + 8 <= bytes.len() {
        let fourcc = &bytes[pos..pos + 4];
        let size =
            u32::from_le_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]])
                as usize;
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(size) else {
            break;
        };
        if data_end > bytes.len() {
            break;
        }
        let data = &bytes[data_start..data_end];
        match fourcc {
            b"EXIF" => raw_exif_blobs.push(data),
            b"XMP " => text_entries.push((
                "xmp".to_string(),
                String::from_utf8_lossy(data).into_owned(),
            )),
            b"C2PA" | b"JUMB" | b"jumb" => c2pa_blobs.push(data.to_vec()),
            _ => {}
        }
        // RIFF chunks are padded to even byte offsets.
        let padded = size.saturating_add(size & 1);
        let Some(next) = data_start.checked_add(padded) else {
            break;
        };
        pos = next;
    }
}

// -----------------------------------------------------------------------------
// C2PA / JUMBF ISO-BMFF Box Parser
// -----------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn parse_jumbf_boxes(
    data: &[u8],
    depth: usize,
    visited: &mut usize,
    has_c2pa_box: &mut bool,
    has_ai_c2pa: &mut bool,
    has_auth_cam_c2pa: &mut bool,
    ai_markers: &mut Vec<String>,
    cam_markers: &mut Vec<String>,
) {
    if depth > MAX_JUMBF_DEPTH || *visited >= MAX_JUMBF_BOXES || data.len() < 8 {
        return;
    }

    let mut pos = 0usize;
    let mut parsed_any_box = false;

    while pos + 8 <= data.len() && *visited < MAX_JUMBF_BOXES {
        let raw_size =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let box_type = &data[pos + 4..pos + 8];
        let (header_len, box_len) = if raw_size == 0 {
            (8usize, data.len() - pos)
        } else if raw_size == 1 {
            if pos + 16 > data.len() {
                break;
            }
            let ext = u64::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            let Ok(ext_usize) = usize::try_from(ext) else {
                break;
            };
            (16usize, ext_usize)
        } else {
            (8usize, raw_size as usize)
        };

        if box_len < header_len || pos.saturating_add(box_len) > data.len() {
            break;
        }

        // Only treat as valid ISO-BMFF box if type is printable ASCII.
        if !box_type.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
            break;
        }

        parsed_any_box = true;
        *visited += 1;
        let payload = &data[pos + header_len..pos + box_len];

        match box_type {
            b"jumb" => {
                // JUMBF superbox: inspect description box and recurse into nested boxes.
                parse_jumbf_boxes(
                    payload,
                    depth + 1,
                    visited,
                    has_c2pa_box,
                    has_ai_c2pa,
                    has_auth_cam_c2pa,
                    ai_markers,
                    cam_markers,
                );
            }
            b"jumd" => {
                // JUMBF Description Box: 16-byte UUID + 1-byte toggles + optional null-terminated label.
                if payload.len() >= 17 {
                    let uuid = &payload[..16];
                    let toggles = payload[16];
                    if uuid == C2PA_MANIFEST_UUID || &uuid[0..4] == b"c2pa" || &uuid[0..2] == b"c2"
                    {
                        *has_c2pa_box = true;
                    }
                    if (toggles & 0x02) != 0 && payload.len() > 17 {
                        let rest = &payload[17..];
                        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        let label = String::from_utf8_lossy(&rest[..end]).to_ascii_lowercase();
                        if label.starts_with("c2pa") || label.contains("c2pa.") {
                            *has_c2pa_box = true;
                        }
                    }
                }
            }
            b"cbor" | b"json" | b"bfdb" | b"xml " | b"c2cl" | b"c2as" | b"c2ma" | b"c2cs" => {
                inspect_c2pa_payload_bytes(
                    payload,
                    has_c2pa_box,
                    has_ai_c2pa,
                    has_auth_cam_c2pa,
                    ai_markers,
                    cam_markers,
                );
            }
            b"meta" | b"uuid" | b"moov" | b"udta" => {
                // Container superboxes in ISO-BMFF that may wrap a `jumb` box.
                if let Some(off) = find_subslice(payload, b"jumb") {
                    if off >= 4 {
                        parse_jumbf_boxes(
                            &payload[off - 4..],
                            depth + 1,
                            visited,
                            has_c2pa_box,
                            has_ai_c2pa,
                            has_auth_cam_c2pa,
                            ai_markers,
                            cam_markers,
                        );
                    }
                }
            }
            _ => {
                // Check if an unrecognized container box carries nested `jumb` or C2PA assertion text.
                if payload.len() >= 16 && find_subslice(payload, b"c2pa").is_some() {
                    inspect_c2pa_payload_bytes(
                        payload,
                        has_c2pa_box,
                        has_ai_c2pa,
                        has_auth_cam_c2pa,
                        ai_markers,
                        cam_markers,
                    );
                }
            }
        }

        pos += box_len;
    }

    // Fallback: if data started with wrapper bytes before the first `jumb` box (e.g. non-standard APP11).
    if !parsed_any_box {
        if let Some(off) = find_subslice(data, b"jumb") {
            if off >= 4 && depth < MAX_JUMBF_DEPTH {
                parse_jumbf_boxes(
                    &data[off - 4..],
                    depth + 1,
                    visited,
                    has_c2pa_box,
                    has_ai_c2pa,
                    has_auth_cam_c2pa,
                    ai_markers,
                    cam_markers,
                );
            }
        }
    }
}

fn inspect_c2pa_payload_bytes(
    payload: &[u8],
    has_c2pa_box: &mut bool,
    has_ai_c2pa: &mut bool,
    has_auth_cam_c2pa: &mut bool,
    ai_markers: &mut Vec<String>,
    cam_markers: &mut Vec<String>,
) {
    let text = extract_ascii_runs(payload);
    let lc = text.to_ascii_lowercase();

    if lc.contains("c2pa.actions")
        || lc.contains("c2pa.claim")
        || lc.contains("c2pa.assertions")
        || lc.contains("digitalsourcetype")
    {
        *has_c2pa_box = true;
    }

    if let Some(m) = match_c2pa_ai_source_type(&lc) {
        *has_c2pa_box = true;
        *has_ai_c2pa = true;
        push_unique(ai_markers, format!("c2pa:{m}"));
    }

    if *has_c2pa_box {
        for (marker, label) in C2PA_AI_CLAIM_GENERATORS {
            if lc.contains(marker) {
                *has_ai_c2pa = true;
                push_unique(ai_markers, format!("c2pa_generator:{label}"));
            }
        }
        // Google LLC in C2PA without authentic Pixel / digitalCapture camera assertion.
        if lc.contains("google llc") && !lc.contains("digitalcapture") && !lc.contains("pixel") {
            *has_ai_c2pa = true;
            push_unique(ai_markers, "c2pa_generator:Google AI".to_string());
        }
    }

    // Authentic C2PA hardware camera capture assertions (must NOT be paired with AI assertions).
    let has_digital_capture = lc.contains("digitalcapture");
    let cam_match = match_authentic_camera_make(&lc);
    if *has_c2pa_box && !*has_ai_c2pa && (has_digital_capture || cam_match.is_some()) {
        if has_digital_capture {
            *has_auth_cam_c2pa = true;
            push_unique(cam_markers, "c2pa:digitalCapture".to_string());
        }
        if let Some(cam) = cam_match {
            *has_auth_cam_c2pa = true;
            push_unique(cam_markers, format!("c2pa_camera:{cam}"));
        }
    }
}

const C2PA_AI_CLAIM_GENERATORS: &[(&str, &str)] = &[
    // OpenAI
    ("openai", "OpenAI"),
    ("chatgpt", "OpenAI ChatGPT"),
    ("gpt-image-1", "OpenAI GPT-Image-1"),
    ("gpt-image", "OpenAI GPT-Image"),
    ("dall-e", "DALL-E"),
    ("dall·e", "DALL-E"),
    ("dall e", "DALL-E"),
    ("sora", "OpenAI Sora"),
    // Google Gemini / Imagen / Veo / SynthID
    ("made with google ai", "Google AI"),
    ("gemini", "Google Gemini"),
    ("imagen 4", "Google Imagen 4"),
    ("imagen 3", "Google Imagen 3"),
    ("google imagen", "Google Imagen"),
    ("imagen", "Google Imagen"),
    ("google veo", "Google Veo"),
    ("veo", "Google Veo"),
    ("synthid", "Google SynthID"),
    ("nano banana", "Google Nano Banana"),
    // xAI Grok / Aurora / Flux
    ("xai", "xAI Grok"),
    ("grok-3", "xAI Grok-3"),
    ("grok-2", "xAI Grok-2"),
    ("grok", "xAI Grok"),
    ("aurora", "xAI Aurora"),
    ("flux.1", "Flux"),
    ("flux", "Flux"),
    ("black forest labs", "Black Forest Labs Flux"),
    // DeepSeek
    ("deepseek", "DeepSeek"),
    ("janus-pro", "DeepSeek Janus-Pro"),
    ("janus pro", "DeepSeek Janus-Pro"),
    ("janus", "DeepSeek Janus"),
    // Anthropic Claude
    ("anthropic", "Anthropic Claude"),
    ("claude artifact", "Anthropic Claude Artifact"),
    ("claude", "Anthropic Claude"),
    // Existing major generators
    ("adobe firefly", "Adobe Firefly"),
    ("firefly", "Adobe Firefly"),
    ("midjourney", "Midjourney"),
    ("runwayml", "Runway"),
    ("runway gen", "Runway"),
    ("stability ai", "Stability AI"),
    ("stable diffusion", "Stable Diffusion"),
    ("comfyui", "ComfyUI"),
    ("novelai", "NovelAI"),
    ("invokeai", "InvokeAI"),
    ("heygen", "HeyGen"),
    ("synthesia", "Synthesia"),
    ("bing image creator", "Bing Image Creator"),
    ("ideogram", "Ideogram"),
    ("leonardo.ai", "Leonardo.Ai"),
];

const AI_GENERATOR_SIGNATURES: &[(&str, &str)] = &[
    // OpenAI
    ("openai", "OpenAI"),
    ("chatgpt", "OpenAI ChatGPT"),
    ("gpt-image-1", "OpenAI GPT-Image-1"),
    ("gpt-image", "OpenAI GPT-Image"),
    ("dall-e", "DALL-E"),
    ("dall·e", "DALL-E"),
    ("dall e", "DALL-E"),
    ("sora", "OpenAI Sora"),
    // Google Gemini / Imagen / Veo / SynthID
    ("made with google ai", "Google AI"),
    ("gemini", "Google Gemini"),
    ("imagen 4", "Google Imagen 4"),
    ("imagen 3", "Google Imagen 3"),
    ("google imagen", "Google Imagen"),
    ("imagen", "Google Imagen"),
    ("google veo", "Google Veo"),
    ("veo", "Google Veo"),
    ("synthid", "Google SynthID"),
    ("nano banana", "Google Nano Banana"),
    // xAI Grok / Aurora / Flux
    ("xai", "xAI Grok"),
    ("grok-3", "xAI Grok-3"),
    ("grok-2", "xAI Grok-2"),
    ("grok", "xAI Grok"),
    ("aurora", "xAI Aurora"),
    ("flux.1", "Flux"),
    ("flux", "Flux"),
    ("black forest labs", "Black Forest Labs Flux"),
    // DeepSeek
    ("deepseek", "DeepSeek"),
    ("janus-pro", "DeepSeek Janus-Pro"),
    ("janus pro", "DeepSeek Janus-Pro"),
    ("janus", "DeepSeek Janus"),
    // Anthropic Claude
    ("anthropic", "Anthropic Claude"),
    ("claude artifact", "Anthropic Claude Artifact"),
    ("claude", "Anthropic Claude"),
    // Existing major generators
    ("stable diffusion", "Stable Diffusion"),
    ("stability ai", "Stability AI"),
    ("automatic1111", "Stable Diffusion A1111"),
    ("comfyui", "ComfyUI"),
    ("novelai", "NovelAI"),
    ("invokeai", "InvokeAI"),
    ("midjourney", "Midjourney"),
    ("adobe firefly", "Adobe Firefly"),
    ("runwayml", "Runway"),
    ("runway gen", "Runway"),
    ("heygen", "HeyGen"),
    ("synthesia", "Synthesia"),
    ("fooocus", "Fooocus"),
    ("ideogram", "Ideogram"),
    ("leonardo.ai", "Leonardo.Ai"),
    ("ai_generated", "AI Disclosure Tag"),
    ("made_with_ai", "AI Disclosure Tag"),
    ("generated by ai", "AI Disclosure Tag"),
];

const AUTHENTIC_CAMERA_MAKES: &[(&str, &str)] = &[
    ("leica", "Leica"),
    ("sony", "Sony"),
    ("nikon", "Nikon"),
    ("canon", "Canon"),
    ("fujifilm", "Fujifilm"),
    ("hasselblad", "Hasselblad"),
    ("olympus", "Olympus"),
    ("om digital", "OM System"),
    ("panasonic", "Panasonic"),
    ("phase one", "Phase One"),
    ("pentax", "Pentax"),
    ("ricoh", "Ricoh"),
    ("iphone", "Apple iPhone"),
    ("pixel ", "Google Pixel"),
    ("truepic", "Truepic"),
];

fn match_c2pa_ai_source_type(lc: &str) -> Option<&'static str> {
    if lc.contains("compositewithtrainedalgorithmicmedia") {
        Some("compositeWithTrainedAlgorithmicMedia")
    } else if lc.contains("trainedalgorithmicmedia") {
        Some("trainedAlgorithmicMedia")
    } else if lc.contains("trainedalgorithmicdata") {
        Some("trainedAlgorithmicData")
    } else if lc.contains("compositesynthetic") {
        Some("compositeSynthetic")
    } else if lc.contains("algorithmicmedia") {
        Some("algorithmicMedia")
    } else {
        None
    }
}

fn match_authentic_camera_make(lc: &str) -> Option<&'static str> {
    for &(needle, name) in AUTHENTIC_CAMERA_MAKES {
        if lc.contains(needle) {
            return Some(name);
        }
    }
    None
}

fn has_camera_exposure_context(lc: &str) -> bool {
    lc.contains("exif")
        || lc.contains("fnumber")
        || lc.contains("exposuretime")
        || lc.contains("isospeed")
        || lc.contains("focallength")
        || lc.contains("lensmodel")
        || lc.contains("datetimeoriginal")
        || lc.contains("digitalcapture")
}

fn extract_ascii_runs(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().min(4096));
    let mut prev_space = true;
    for &b in bytes.iter().take(256 * 1024) {
        if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a_i = i32::from(a);
    let b_i = i32::from(b);
    let c_i = i32::from(c);
    let p = a_i + b_i - c_i;
    let pa = (p - a_i).abs();
    let pb = (p - b_i).abs();
    let pc = (p - c_i).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

// -----------------------------------------------------------------------------
// Pure-Rust RFC 1950 (zlib) + RFC 1951 (DEFLATE) Decompressor
// -----------------------------------------------------------------------------

/// Decompresses an RFC 1950 zlib-wrapped RFC 1951 DEFLATE stream safely.
///
/// Enforces `max_output` to prevent zip-bomb memory exhaustion and never panics on malformed data.
pub fn zlib_decompress(data: &[u8], max_output: usize) -> Option<Vec<u8>> {
    if data.len() < 6 {
        return None;
    }
    let cmf = data[0];
    let flg = data[1];
    // CM must be 8 (DEFLATE), CINFO <= 7 (<= 32 KiB window), and (CMF*256 + FLG) % 31 == 0.
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 {
        return None;
    }
    if !(u16::from(cmf) * 256 + u16::from(flg)).is_multiple_of(31) {
        return None;
    }
    let fdict = (flg & 0x20) != 0;
    let start = if fdict { 6 } else { 2 };
    if data.len() < start + 4 {
        return None;
    }

    let mut reader = BitReader::new(&data[start..data.len() - 4]);
    let mut out = Vec::new();
    let mut is_final = false;

    while !is_final {
        is_final = reader.read_bits(1)? != 0;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                // Stored (uncompressed) block
                reader.align_to_byte();
                let len = reader.read_u16_le()? as usize;
                let nlen = reader.read_u16_le()?;
                if (len as u16) != !nlen {
                    return None;
                }
                if out.len().checked_add(len)? > max_output {
                    return None;
                }
                let slice = reader.read_bytes(len)?;
                out.extend_from_slice(slice);
            }
            1 => {
                // Fixed Huffman codes (RFC 1951 §3.2.6)
                let (lit_table, dist_table) = build_fixed_huffman()?;
                inflate_huffman_block(&mut reader, &lit_table, &dist_table, &mut out, max_output)?;
            }
            2 => {
                // Dynamic Huffman codes (RFC 1951 §3.2.7)
                let (lit_table, dist_table) = read_dynamic_huffman(&mut reader)?;
                inflate_huffman_block(&mut reader, &lit_table, &dist_table, &mut out, max_output)?;
            }
            _ => return None,
        }
    }

    // Verify RFC 1950 Adler-32 checksum.
    let expected_adler = u32::from_be_bytes([
        data[data.len() - 4],
        data[data.len() - 3],
        data[data.len() - 2],
        data[data.len() - 1],
    ]);
    if adler32(&out) != expected_adler {
        return None;
    }

    Some(out)
}

/// Wraps `data` in a valid RFC 1950 zlib stream using uncompressed DEFLATE stored blocks + Adler-32.
/// Useful for deterministic zero-dependency test fixture generation (e.g. PNG `zTXt` & `IDAT`).
pub fn zlib_compress_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    // Standard zlib header: CMF = 0x78 (DEFLATE, 32K window), FLG = 0x01 (check bits valid).
    out.push(0x78);
    out.push(0x01);

    if data.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    } else {
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(65535);
            let is_final = offset + chunk_len == data.len();
            out.push(u8::from(is_final));
            let len16 = chunk_len as u16;
            out.extend_from_slice(&len16.to_le_bytes());
            out.extend_from_slice(&(!len16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bit(&mut self) -> Option<u32> {
        if self.bit_count == 0 {
            let b = *self.data.get(self.byte_pos)?;
            self.byte_pos += 1;
            self.bit_buf = u32::from(b);
            self.bit_count = 8;
        }
        let bit = self.bit_buf & 1;
        self.bit_buf >>= 1;
        self.bit_count -= 1;
        Some(bit)
    }

    fn read_bits(&mut self, count: u8) -> Option<u32> {
        while self.bit_count < count {
            let b = *self.data.get(self.byte_pos)?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let mask = if count == 32 {
            u32::MAX
        } else {
            (1u32 << count) - 1
        };
        let val = self.bit_buf & mask;
        self.bit_buf >>= count;
        self.bit_count -= count;
        Some(val)
    }

    fn align_to_byte(&mut self) {
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let bytes = self.read_bytes(2)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.byte_pos.checked_add(len)?;
        let slice = self.data.get(self.byte_pos..end)?;
        self.byte_pos = end;
        Some(slice)
    }
}

const MAX_HUFFMAN_BITS: usize = 15;

struct HuffmanTable {
    counts: [u16; MAX_HUFFMAN_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn build(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; MAX_HUFFMAN_BITS + 1];
        for &len in lengths {
            let l = len as usize;
            if l > MAX_HUFFMAN_BITS {
                return None;
            }
            if l > 0 {
                counts[l] = counts[l].checked_add(1)?;
            }
        }

        // Check tree is not over-subscribed.
        let mut left: i32 = 1;
        for &c in counts.iter().skip(1) {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return None;
            }
        }

        let mut offsets = [0usize; MAX_HUFFMAN_BITS + 1];
        let mut total = 0usize;
        for l in 1..=MAX_HUFFMAN_BITS {
            offsets[l] = total;
            total += counts[l] as usize;
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }

        Some(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        let mut code: u32 = 0;
        let mut first: u32 = 0;
        let mut index: usize = 0;
        for &cnt in self.counts.iter().skip(1) {
            code = (code << 1) | reader.read_bit()?;
            let count = u32::from(cnt);
            if code < first + count {
                return self.symbols.get(index + (code - first) as usize).copied();
            }
            index += count as usize;
            first = (first + count) << 1;
        }
        None
    }
}

fn build_fixed_huffman() -> Option<(HuffmanTable, HuffmanTable)> {
    let mut lit_lengths = [0u8; 288];
    lit_lengths[0..=143].fill(8);
    lit_lengths[144..=255].fill(9);
    lit_lengths[256..=279].fill(7);
    lit_lengths[280..=287].fill(8);
    let dist_lengths = [5u8; 32];
    Some((
        HuffmanTable::build(&lit_lengths)?,
        HuffmanTable::build(&dist_lengths)?,
    ))
}

fn read_dynamic_huffman(reader: &mut BitReader<'_>) -> Option<(HuffmanTable, HuffmanTable)> {
    const CODE_LEN_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 || hclen > 19 {
        return None;
    }

    let mut code_len_lengths = [0u8; 19];
    for &idx in CODE_LEN_ORDER.iter().take(hclen) {
        code_len_lengths[idx] = reader.read_bits(3)? as u8;
    }
    let code_len_table = HuffmanTable::build(&code_len_lengths)?;

    let total_codes = hlit + hdist;
    let mut lengths = Vec::with_capacity(total_codes);
    while lengths.len() < total_codes {
        let sym = code_len_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last()?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total_codes {
                    return None;
                }
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total_codes {
                    return None;
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total_codes {
                    return None;
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return None,
        }
    }

    let lit_table = HuffmanTable::build(&lengths[..hlit])?;
    let dist_table = HuffmanTable::build(&lengths[hlit..])?;
    Some((lit_table, dist_table))
}

fn inflate_huffman_block(
    reader: &mut BitReader<'_>,
    lit_table: &HuffmanTable,
    dist_table: &HuffmanTable,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Option<()> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        let sym = lit_table.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_output {
                    return None;
                }
                out.push(sym as u8);
            }
            256 => return Some(()),
            257..=285 => {
                let len_idx = (sym - 257) as usize;
                let extra_len = reader.read_bits(LEN_EXTRA[len_idx])? as usize;
                let match_len = LEN_BASE[len_idx] + extra_len;

                let dist_sym = dist_table.decode(reader)? as usize;
                if dist_sym >= 30 {
                    return None;
                }
                let extra_dist = reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                let dist = DIST_BASE[dist_sym] + extra_dist;
                if dist == 0 || dist > out.len() {
                    return None;
                }
                if out.len().checked_add(match_len)? > max_output {
                    return None;
                }
                for _ in 0..match_len {
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
            _ => return None,
        }
    }
}
