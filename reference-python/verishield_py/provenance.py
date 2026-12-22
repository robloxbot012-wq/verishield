"""Offline C2PA / JUMBF provenance parser, container scanner, and PNG RGBA decoder.

1-to-1 educational Python 3.12 stdlib mirror of
`core-rust/crates/verishield-media/src/provenance.rs`.

Binary Container Layouts Audited Offline
----------------------------------------

1. **ISO-BMFF / JUMBF Superbox (`jumb`) & C2PA Manifest Store**::

    +------------------+------------------+-----------------------------------+
    | Box Size (4B BE) | Type: "jumb" (4B)| Nested Child Boxes ...            |
    +------------------+------------------+-----------------------------------+
        (If Size == 1, an 8-byte extended size follows Type;
         if Size == 0, box extends to end of buffer.)

        Inside a C2PA `jumb` superbox:
        +-----------+--------+------------------------------------------------+
        | Size (4B) | "jumd" | 16B UUID ("c2pa"...) | 1B toggles | label\0    |
        +-----------+--------+------------------------------------------------+
        | Size (4B) | "cbor" / "json" / "bfdb" / "c2cl" / "c2as" ...          |
        |           | -> Assertions: `trainedAlgorithmicMedia` (AI) vs        |
        |           |    `digitalCapture` + Leica/Sony/Nikon (Real Camera)    |
        +-----------+---------------------------------------------------------+

2. **PNG Chunk Stream (`\\x89PNG\\r\\n\\x1a\\n`)**::

    +----------------+---------------+-----------------------+--------------+
    | Length (4B BE) | Type (4B)     | Chunk Data (Length B) | CRC-32 (4B)  |
    +----------------+---------------+-----------------------+--------------+
    Scanned metadata chunks:
      - `tEXt`: keyword\\0text (e.g. Stable Diffusion `parameters`)
      - `zTXt`: keyword\\0\\x00<zlib-deflated-text>
      - `iTXt`: keyword\\0comp_flag(1B)comp_method(1B)lang\\0trans\\0<text>
      - `caBX` / `JUMB` / `jumb`: Embedded C2PA JUMBF superbox
      - `eXIf`: Raw TIFF/EXIF binary block
      - `IHDR` + `PLTE` + `tRNS` + `IDAT`: Decoded directly to RGBA8888

3. **JPEG Segment Stream (`0xFF 0xD8` SOI .. `0xFF 0xDA` SOS)**::

    +--------+--------+----------------+------------------------------------+
    | 0xFF   | Marker | SegLen (2B BE) | Payload (SegLen - 2 bytes)         |
    +--------+--------+----------------+------------------------------------+
    Scanned markers:
      - `0xE1` (APP1): `Exif\\0\\0...` or `http://ns.adobe.com/xap/1.0/\\0...`
      - `0xEB` (APP11): JPEG XT C2PA (`"JP"` + 6B box-instance header + JUMBF)
      - `0xFE` (COM): Plaintext comment string

4. **WebP RIFF Container (`RIFF` <size LE> `WEBP`)**::

    +---------------+----------------+-----------------------+--------------+
    | FourCC (4B)   | Size (4B LE)   | Payload (Size B)      | Pad (0..1B)  |
    +---------------+----------------+-----------------------+--------------+
    Scanned chunks: `EXIF`, `XMP `, `C2PA`, `JUMB`, `jumb`
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from enum import Enum

from .core import DetectionSignal

# ---------------------------------------------------------------------------
# Safety Limits & C2PA Constants (matching `provenance.rs`)
# ---------------------------------------------------------------------------

MAX_METADATA_INFLATE_BYTES: int = 2 * 1024 * 1024
MAX_PNG_INFLATE_BYTES: int = 32 * 1024 * 1024
MAX_PNG_DIM: int = 4096
MAX_JUMBF_DEPTH: int = 16
MAX_JUMBF_BOXES: int = 4096

#: C2PA Manifest Store JUMBF UUID: `63327061-0011-0010-8000-00aa00389b71` ("c2pa" prefix).
C2PA_MANIFEST_UUID: bytes = bytes(
    [
        0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10,
        0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
    ]
)

C2PA_AI_CLAIM_GENERATORS: tuple[tuple[str, str], ...] = (
    # OpenAI
    ("openai", "OpenAI"),
    ("chatgpt", "OpenAI ChatGPT"),
    ("gpt-image-1", "OpenAI GPT-Image-1"),
    ("gpt-image", "OpenAI GPT-Image"),
    ("dall-e", "DALL-E"),
    ("dall·e", "DALL-E"),
    ("dall e", "DALL-E"),
    ("sora", "OpenAI Sora"),
    # Google Gemini / Imagen / Veo / SynthID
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
    # xAI Grok / Aurora / Flux
    ("xai", "xAI Grok"),
    ("grok-3", "xAI Grok-3"),
    ("grok-2", "xAI Grok-2"),
    ("grok", "xAI Grok"),
    ("aurora", "xAI Aurora"),
    ("flux.1", "Flux"),
    ("flux", "Flux"),
    ("black forest labs", "Black Forest Labs Flux"),
    # DeepSeek
    ("deepseek", "DeepSeek"),
    ("janus-pro", "DeepSeek Janus-Pro"),
    ("janus pro", "DeepSeek Janus-Pro"),
    ("janus", "DeepSeek Janus"),
    # Anthropic Claude
    ("anthropic", "Anthropic Claude"),
    ("claude artifact", "Anthropic Claude Artifact"),
    ("claude", "Anthropic Claude"),
    # Existing major generators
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
)

AI_GENERATOR_SIGNATURES: tuple[tuple[str, str], ...] = (
    # OpenAI
    ("openai", "OpenAI"),
    ("chatgpt", "OpenAI ChatGPT"),
    ("gpt-image-1", "OpenAI GPT-Image-1"),
    ("gpt-image", "OpenAI GPT-Image"),
    ("dall-e", "DALL-E"),
    ("dall·e", "DALL-E"),
    ("dall e", "DALL-E"),
    ("sora", "OpenAI Sora"),
    # Google Gemini / Imagen / Veo / SynthID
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
    # xAI Grok / Aurora / Flux
    ("xai", "xAI Grok"),
    ("grok-3", "xAI Grok-3"),
    ("grok-2", "xAI Grok-2"),
    ("grok", "xAI Grok"),
    ("aurora", "xAI Aurora"),
    ("flux.1", "Flux"),
    ("flux", "Flux"),
    ("black forest labs", "Black Forest Labs Flux"),
    # DeepSeek
    ("deepseek", "DeepSeek"),
    ("janus-pro", "DeepSeek Janus-Pro"),
    ("janus pro", "DeepSeek Janus-Pro"),
    ("janus", "DeepSeek Janus"),
    # Anthropic Claude
    ("anthropic", "Anthropic Claude"),
    ("claude artifact", "Anthropic Claude Artifact"),
    ("claude", "Anthropic Claude"),
    # Existing major generators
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
)

AUTHENTIC_CAMERA_MAKES: tuple[tuple[str, str], ...] = (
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
)


class ContainerFormat(str, Enum):
    """Detected binary image container format."""

    PNG = "png"
    JPEG = "jpeg"
    WEBP = "webp"
    ISO_BMFF = "iso_bmff"
    UNKNOWN = "unknown"


@dataclass
class ProvenanceReport:
    """Structured output of C2PA/JUMBF and container metadata inspection."""

    format: ContainerFormat
    has_c2pa_box: bool
    has_ai_c2pa_assertion: bool
    has_ai_metadata: bool
    has_authentic_c2pa_camera: bool
    has_authentic_camera_exif: bool
    matched_ai_markers: list[str] = field(default_factory=list)
    matched_camera_markers: list[str] = field(default_factory=list)
    signal: DetectionSignal = field(
        default_factory=lambda: DetectionSignal.new(
            "c2pa_provenance", "provenance", 0.0, 0.0, ""
        )
    )


@dataclass
class DecodedRgba:
    """Decoded 8-bit RGBA8888 pixel frame extracted from an encoded PNG."""

    width: int
    height: int
    rgba: bytes


# ---------------------------------------------------------------------------
# Public Entry Points
# ---------------------------------------------------------------------------


def detect_format(data: bytes) -> ContainerFormat:
    """Detects the image container format from leading magic header bytes."""
    n = len(data)
    if n >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return ContainerFormat.PNG
    if n >= 2 and data[0] == 0xFF and data[1] == 0xD8:
        return ContainerFormat.JPEG
    if n >= 12 and data[0:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ContainerFormat.WEBP
    if n >= 8 and data[4:8] in (b"ftyp", b"jumb", b"jP  "):
        return ContainerFormat.ISO_BMFF
    return ContainerFormat.UNKNOWN


def analyze_provenance(data: bytes) -> ProvenanceReport:
    """Inspects raw image/container bytes for C2PA/JUMBF manifests and metadata.

    Distinguishes verified generative-AI assertions (`trainedAlgorithmicMedia`,
    `compositeWithTrainedAlgorithmicMedia`, Stable Diffusion/ComfyUI/Midjourney tags)
    from authentic hardware-signed camera captures (`digitalCapture`, Leica/Sony/Nikon).
    AI assertions always supersede camera assertions (catching AI-inpainted photos).
    """
    fmt = detect_format(data)
    c2pa_blobs: list[bytes] = []
    text_entries: list[tuple[str, str]] = []
    raw_exif_blobs: list[bytes] = []

    if fmt == ContainerFormat.PNG:
        _scan_png_metadata(data, c2pa_blobs, text_entries, raw_exif_blobs)
    elif fmt == ContainerFormat.JPEG:
        _scan_jpeg_metadata(data, c2pa_blobs, text_entries, raw_exif_blobs)
    elif fmt == ContainerFormat.WEBP:
        _scan_webp_metadata(data, c2pa_blobs, text_entries, raw_exif_blobs)
    elif fmt == ContainerFormat.ISO_BMFF:
        c2pa_blobs.append(data)
    else:
        if b"jumb" in data or b"jumd" in data:
            c2pa_blobs.append(data)

    state = _JumbfState()
    for blob in c2pa_blobs:
        _parse_jumbf_boxes(blob, 0, state)

    has_c2pa_box = state.has_c2pa_box
    has_ai_c2pa_assertion = state.has_ai_c2pa
    has_authentic_c2pa_camera = state.has_auth_cam_c2pa
    matched_ai_markers = state.ai_markers
    matched_camera_markers = state.cam_markers

    has_ai_metadata = False
    has_authentic_camera_exif = False

    # 2. Scan extracted container metadata text entries (PNG tEXt/iTXt/zTXt, JPEG APP1/COM, WebP XMP).
    for key, value in text_entries:
        key_lc = _ascii_lower(key)
        val_lc = _ascii_lower(value)

        source_match = _match_c2pa_ai_source_type(val_lc)
        if source_match is not None:
            has_ai_metadata = True
            _push_unique(matched_ai_markers, f"metadata:{source_match}")

        # Stable Diffusion Automatic1111/Forge/Fooocus `parameters` chunk.
        if key_lc == "parameters" and (
            "steps:" in val_lc
            or "sampler:" in val_lc
            or "cfg scale:" in val_lc
            or "negative prompt:" in val_lc
        ):
            has_ai_metadata = True
            _push_unique(matched_ai_markers, "stable_diffusion_parameters")

        # ComfyUI JSON graph stored in PNG `prompt` / `workflow` chunks.
        if key_lc in ("prompt", "workflow") and (
            ('"class_type"' in val_lc and '"inputs"' in val_lc)
            or "ksampler" in val_lc
            or "cliptextencode" in val_lc
            or "checkpointloadersimple" in val_lc
        ):
            has_ai_metadata = True
            _push_unique(matched_ai_markers, "comfyui_workflow")

        # Known AI generator names & explicit AI disclosure tags.
        for marker, label in AI_GENERATOR_SIGNATURES:
            if marker in val_lc or marker in key_lc:
                has_ai_metadata = True
                _push_unique(matched_ai_markers, f"generator:{label}")
        # Google LLC in XMP/metadata without Pixel hardware camera / digitalCapture context.
        if (
            ("google llc" in val_lc or "google llc" in key_lc)
            and "digitalcapture" not in val_lc
            and "pixel" not in val_lc
        ):
            has_ai_metadata = True
            _push_unique(matched_ai_markers, "generator:Google AI")

        # Authentic hardware camera indicators in XMP/EXIF text.
        if "digitalcapture" in val_lc and "trainedalgorithmicmedia" not in val_lc:
            has_authentic_camera_exif = True
            _push_unique(matched_camera_markers, "xmp:digitalCapture")
        cam = _match_authentic_camera_make(val_lc)
        if cam is not None and _has_camera_exposure_context(val_lc):
            has_authentic_camera_exif = True
            _push_unique(matched_camera_markers, f"camera:{cam}")

    # 3. Scan raw binary EXIF payloads for camera makes/models or injected AI generator tags.
    for exif in raw_exif_blobs:
        lc = _ascii_lower(_extract_ascii_runs(exif))
        source_match = _match_c2pa_ai_source_type(lc)
        if source_match is not None:
            has_ai_metadata = True
            _push_unique(matched_ai_markers, f"exif:{source_match}")
        for marker, label in AI_GENERATOR_SIGNATURES:
            if marker in lc:
                has_ai_metadata = True
                _push_unique(matched_ai_markers, f"exif_generator:{label}")
        if (
            "google llc" in lc
            and "digitalcapture" not in lc
            and "pixel" not in lc
            and not _has_camera_exposure_context(lc)
        ):
            has_ai_metadata = True
            _push_unique(matched_ai_markers, "exif_generator:Google AI")
        cam = _match_authentic_camera_make(lc)
        if cam is not None:
            has_authentic_camera_exif = True
            _push_unique(matched_camera_markers, f"exif_camera:{cam}")

    # AI assertions ALWAYS supersede authentic camera assertions (e.g. AI-inpainted photo).
    if has_ai_c2pa_assertion or has_ai_metadata:
        has_authentic_c2pa_camera = False

    if has_ai_c2pa_assertion:
        score, weight = 1.0, 1.0
        detail = f"Verified C2PA generative-AI provenance ({', '.join(matched_ai_markers)})"
    elif has_ai_metadata:
        score, weight = 0.98, 0.95
        detail = f"Container AI generator metadata detected ({', '.join(matched_ai_markers)})"
    elif has_authentic_c2pa_camera:
        score, weight = 0.0, 0.85
        detail = f"Authentic C2PA hardware camera capture ({', '.join(matched_camera_markers)})"
    elif has_authentic_camera_exif:
        score, weight = 0.0, 0.35
        detail = f"Authentic camera EXIF metadata ({', '.join(matched_camera_markers)})"
    else:
        score, weight = 0.0, 0.0
        detail = "No C2PA or generator provenance metadata present"

    return ProvenanceReport(
        format=fmt,
        has_c2pa_box=has_c2pa_box,
        has_ai_c2pa_assertion=has_ai_c2pa_assertion,
        has_ai_metadata=has_ai_metadata,
        has_authentic_c2pa_camera=has_authentic_c2pa_camera,
        has_authentic_camera_exif=has_authentic_camera_exif,
        matched_ai_markers=matched_ai_markers,
        matched_camera_markers=matched_camera_markers,
        signal=DetectionSignal.new("c2pa_provenance", "provenance", score, weight, detail),
    )


def decode_png_to_rgba(data: bytes) -> DecodedRgba | None:
    """Decodes a standard 8-bit non-interlaced PNG into RGBA8888 pixels (stdlib only).

    Supports all 5 PNG color types (Grayscale 0, RGB 2, Indexed 3, Grayscale+Alpha 4,
    RGBA 6) and all 5 PNG scanline filters (None, Sub, Up, Average, Paeth).
    Returns `None` safely on non-PNG, interlaced, corrupt, or oversized inputs.
    """
    if detect_format(data) != ContainerFormat.PNG:
        return None

    pos = 8
    n = len(data)
    width = 0
    height = 0
    color_type = 0
    has_ihdr = False
    palette: list[tuple[int, int, int]] = []
    trns = b""
    idat = bytearray()

    while pos + 12 <= n:
        chunk_len = struct.unpack_from(">I", data, pos)[0]
        chunk_type = data[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + chunk_len
        if data_end + 4 > n:
            break
        chunk = data[data_start:data_end]

        if chunk_type == b"IHDR" and chunk_len >= 13:
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack_from(
                ">IIBBBBB", chunk, 0
            )
            if (
                width == 0
                or height == 0
                or width > MAX_PNG_DIM
                or height > MAX_PNG_DIM
                or bit_depth != 8
                or comp != 0
                or filt != 0
                or interlace != 0
            ):
                return None
            has_ihdr = True
        elif chunk_type == b"PLTE":
            palette = [
                (chunk[i], chunk[i + 1], chunk[i + 2])
                for i in range(0, (len(chunk) // 3) * 3, 3)
            ]
        elif chunk_type == b"tRNS":
            trns = chunk
        elif chunk_type == b"IDAT":
            if len(idat) + len(chunk) > MAX_PNG_INFLATE_BYTES:
                return None
            idat.extend(chunk)
        elif chunk_type == b"IEND":
            break

        pos = data_end + 4

    if not has_ihdr or not idat:
        return None

    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    bpp = bpp_map.get(color_type)
    if bpp is None:
        return None

    row_bytes = width * bpp
    expected_raw = height * (row_bytes + 1)
    if expected_raw > MAX_PNG_INFLATE_BYTES:
        return None

    raw = zlib_decompress(bytes(idat), expected_raw)
    if raw is None or len(raw) != expected_raw:
        return None

    prev_row = bytearray(row_bytes)
    cur_row = bytearray(row_bytes)
    rgba = bytearray(width * height * 4)
    dst_pos = 0
    stride = row_bytes + 1

    for y in range(height):
        row_start = y * stride
        filt = raw[row_start]
        src = raw[row_start + 1 : row_start + stride]

        if filt == 0:
            cur_row[:] = src
        elif filt == 1:
            for i in range(row_bytes):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (src[i] + left) & 0xFF
        elif filt == 2:
            for i in range(row_bytes):
                cur_row[i] = (src[i] + prev_row[i]) & 0xFF
        elif filt == 3:
            for i in range(row_bytes):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (src[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif filt == 4:
            for i in range(row_bytes):
                a = cur_row[i - bpp] if i >= bpp else 0
                b = prev_row[i]
                c = prev_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (src[i] + _paeth_predictor(a, b, c)) & 0xFF
        else:
            return None

        if color_type == 6:
            rgba[dst_pos : dst_pos + row_bytes] = cur_row
            dst_pos += row_bytes
        elif color_type == 2:
            for i in range(0, row_bytes, 3):
                rgba[dst_pos] = cur_row[i]
                rgba[dst_pos + 1] = cur_row[i + 1]
                rgba[dst_pos + 2] = cur_row[i + 2]
                rgba[dst_pos + 3] = 255
                dst_pos += 4
        elif color_type == 0:
            for g in cur_row:
                rgba[dst_pos] = g
                rgba[dst_pos + 1] = g
                rgba[dst_pos + 2] = g
                rgba[dst_pos + 3] = 255
                dst_pos += 4
        elif color_type == 4:
            for i in range(0, row_bytes, 2):
                g = cur_row[i]
                rgba[dst_pos] = g
                rgba[dst_pos + 1] = g
                rgba[dst_pos + 2] = g
                rgba[dst_pos + 3] = cur_row[i + 1]
                dst_pos += 4
        elif color_type == 3:
            pal_len = len(palette)
            trns_len = len(trns)
            for idx in cur_row:
                r, g, b = palette[idx] if idx < pal_len else (0, 0, 0)
                a = trns[idx] if idx < trns_len else 255
                rgba[dst_pos] = r
                rgba[dst_pos + 1] = g
                rgba[dst_pos + 2] = b
                rgba[dst_pos + 3] = a
                dst_pos += 4

        prev_row, cur_row = cur_row, prev_row

    return DecodedRgba(width=width, height=height, rgba=bytes(rgba))


# ---------------------------------------------------------------------------
# Zip-Bomb-Safe RFC 1950 / 1951 Zlib Helpers
# ---------------------------------------------------------------------------


def zlib_decompress(data: bytes, max_output: int) -> bytes | None:
    """Safely decompresses an RFC 1950 zlib stream with strict zip-bomb cap.

    Mirrors `verishield_media::provenance::zlib_decompress`:
      - Validates CMF (`CM == 8`, `CINFO <= 7`) and header check `(CMF*256 + FLG) % 31 == 0`.
      - Enforces `max_output` so maliciously crafted PNG `zTXt`/`IDAT` streams cannot
        exhaust memory.
      - Verifies the trailing RFC 1950 Adler-32 checksum.
    """
    if len(data) < 6:
        return None
    cmf, flg = data[0], data[1]
    if (cmf & 0x0F) != 8 or (cmf >> 4) > 7:
        return None
    if (cmf * 256 + flg) % 31 != 0:
        return None
    try:
        decomp = zlib.decompressobj()
        out = decomp.decompress(data, max_output)
        if decomp.unconsumed_tail:
            return None
        tail = decomp.flush()
        if len(out) + len(tail) > max_output:
            return None
        out = out + tail
        if not decomp.eof:
            return None
    except zlib.error:
        return None

    expected_adler = struct.unpack_from(">I", data, len(data) - 4)[0]
    if (zlib.adler32(out) & 0xFFFFFFFF) != expected_adler:
        return None
    return out


def zlib_compress_stored(data: bytes) -> bytes:
    """Wraps `data` in a valid RFC 1950 zlib stream using uncompressed stored blocks.

    Matches `verishield_media::provenance::zlib_compress_stored` byte-for-byte,
    enabling deterministic cross-language PNG `zTXt`/`IDAT` test fixtures.
    """
    out = bytearray(b"\x78\x01")
    if not data:
        out.append(0x01)  # BFINAL=1, BTYPE=00
        out.extend(b"\x00\x00\xff\xff")
    else:
        offset = 0
        n = len(data)
        while offset < n:
            chunk_len = min(n - offset, 65535)
            is_final = 1 if (offset + chunk_len == n) else 0
            out.append(is_final)
            out.extend(struct.pack("<HH", chunk_len, (~chunk_len) & 0xFFFF))
            out.extend(data[offset : offset + chunk_len])
            offset += chunk_len
    out.extend(struct.pack(">I", zlib.adler32(data) & 0xFFFFFFFF))
    return bytes(out)


# ---------------------------------------------------------------------------
# Internal Container Scanners & JUMBF Parser
# ---------------------------------------------------------------------------


@dataclass
class _JumbfState:
    visited: int = 0
    has_c2pa_box: bool = False
    has_ai_c2pa: bool = False
    has_auth_cam_c2pa: bool = False
    ai_markers: list[str] = field(default_factory=list)
    cam_markers: list[str] = field(default_factory=list)


def _scan_png_metadata(
    data: bytes,
    c2pa_blobs: list[bytes],
    text_entries: list[tuple[str, str]],
    raw_exif_blobs: list[bytes],
) -> None:
    pos = 8
    n = len(data)
    while pos + 12 <= n:
        chunk_len = struct.unpack_from(">I", data, pos)[0]
        chunk_type = data[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + chunk_len
        if data_end + 4 > n:
            break
        chunk = data[data_start:data_end]

        if chunk_type == b"tEXt":
            nul = chunk.find(b"\x00")
            if nul != -1:
                kw = chunk[:nul].decode("utf-8", errors="replace")
                val = chunk[nul + 1 :].decode("utf-8", errors="replace")
                text_entries.append((kw, val))
        elif chunk_type == b"zTXt":
            nul = chunk.find(b"\x00")
            if nul != -1 and nul + 2 <= len(chunk) and chunk[nul + 1] == 0:
                kw = chunk[:nul].decode("utf-8", errors="replace")
                inflated = zlib_decompress(chunk[nul + 2 :], MAX_METADATA_INFLATE_BYTES)
                if inflated is not None:
                    text_entries.append((kw, inflated.decode("utf-8", errors="replace")))
        elif chunk_type == b"iTXt":
            nul1 = chunk.find(b"\x00")
            if nul1 != -1 and nul1 + 3 <= len(chunk):
                kw = chunk[:nul1].decode("utf-8", errors="replace")
                comp_flag = chunk[nul1 + 1]
                comp_method = chunk[nul1 + 2]
                rest = chunk[nul1 + 3 :]
                nul2 = rest.find(b"\x00")
                if nul2 != -1:
                    rest2 = rest[nul2 + 1 :]
                    nul3 = rest2.find(b"\x00")
                    if nul3 != -1:
                        text_bytes = rest2[nul3 + 1 :]
                        if comp_flag == 0:
                            text_entries.append(
                                (kw, text_bytes.decode("utf-8", errors="replace"))
                            )
                        elif comp_flag == 1 and comp_method == 0:
                            inflated = zlib_decompress(text_bytes, MAX_METADATA_INFLATE_BYTES)
                            if inflated is not None:
                                text_entries.append(
                                    (kw, inflated.decode("utf-8", errors="replace"))
                                )
        elif chunk_type in (b"caBX", b"JUMB", b"jumb"):
            c2pa_blobs.append(chunk)
        elif chunk_type == b"eXIf":
            raw_exif_blobs.append(chunk)
        elif chunk_type == b"IEND":
            break

        pos = data_end + 4


def _scan_jpeg_metadata(
    data: bytes,
    c2pa_blobs: list[bytes],
    text_entries: list[tuple[str, str]],
    raw_exif_blobs: list[bytes],
) -> None:
    pos = 2  # Skip SOI (0xFF 0xD8)
    n = len(data)
    app11_reassembled = bytearray()

    while pos + 2 <= n:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1

        if marker == 0xD9:  # EOI
            break
        if marker in (0x00, 0x01) or (0xD0 <= marker <= 0xD8):
            continue
        if pos + 2 > n:
            break
        seg_len = struct.unpack_from(">H", data, pos)[0]
        if seg_len < 2:
            break
        payload_start = pos + 2
        payload_end = min(payload_start + seg_len - 2, n)
        payload = data[payload_start:payload_end]

        if marker == 0xE1:  # APP1: EXIF or XMP
            if payload.startswith(b"Exif\x00\x00"):
                raw_exif_blobs.append(payload[6:])
            elif payload.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
                text_entries.append(
                    ("xmp", payload[29:].decode("utf-8", errors="replace"))
                )
            elif payload.startswith(b"http://ns.adobe.com/xmp/extension/\x00"):
                text_entries.append(
                    ("xmp_ext", payload[35:].decode("utf-8", errors="replace"))
                )
            else:
                raw_exif_blobs.append(payload)
        elif marker == 0xEB:  # APP11: JPEG XT / C2PA JUMBF container
            if len(payload) >= 8 and payload[:2] == b"JP":
                box_part = payload[8:]
                if len(app11_reassembled) + len(box_part) <= MAX_METADATA_INFLATE_BYTES:
                    app11_reassembled.extend(box_part)
            else:
                c2pa_blobs.append(payload)
        elif marker == 0xFE:  # COM: JPEG Comment
            text_entries.append(("comment", payload.decode("utf-8", errors="replace")))
        elif marker == 0xDA:  # SOS: Entropy-coded scan begins
            break

        pos = payload_end

    if app11_reassembled:
        c2pa_blobs.append(bytes(app11_reassembled))


def _scan_webp_metadata(
    data: bytes,
    c2pa_blobs: list[bytes],
    text_entries: list[tuple[str, str]],
    raw_exif_blobs: list[bytes],
) -> None:
    pos = 12  # Skip RIFF + file_size + WEBP
    n = len(data)
    while pos + 8 <= n:
        fourcc = data[pos : pos + 4]
        size = struct.unpack_from("<I", data, pos + 4)[0]
        data_start = pos + 8
        data_end = data_start + size
        if data_end > n:
            break
        chunk = data[data_start:data_end]
        if fourcc == b"EXIF":
            raw_exif_blobs.append(chunk)
        elif fourcc == b"XMP ":
            text_entries.append(("xmp", chunk.decode("utf-8", errors="replace")))
        elif fourcc in (b"C2PA", b"JUMB", b"jumb"):
            c2pa_blobs.append(chunk)
        pos = data_start + size + (size & 1)


def _parse_jumbf_boxes(data: bytes, depth: int, state: _JumbfState) -> None:
    if depth > MAX_JUMBF_DEPTH or state.visited >= MAX_JUMBF_BOXES or len(data) < 8:
        return

    pos = 0
    n = len(data)
    parsed_any_box = False

    while pos + 8 <= n and state.visited < MAX_JUMBF_BOXES:
        raw_size = struct.unpack_from(">I", data, pos)[0]
        box_type = data[pos + 4 : pos + 8]
        if raw_size == 0:
            header_len, box_len = 8, n - pos
        elif raw_size == 1:
            if pos + 16 > n:
                break
            header_len = 16
            box_len = struct.unpack_from(">Q", data, pos + 8)[0]
        else:
            header_len, box_len = 8, raw_size

        if box_len < header_len or pos + box_len > n:
            break
        if not all(0x20 <= b <= 0x7E for b in box_type):
            break

        parsed_any_box = True
        state.visited += 1
        payload = data[pos + header_len : pos + box_len]

        if box_type == b"jumb":
            _parse_jumbf_boxes(payload, depth + 1, state)
        elif box_type == b"jumd":
            if len(payload) >= 17:
                uuid = payload[:16]
                toggles = payload[16]
                if uuid == C2PA_MANIFEST_UUID or uuid[:4] == b"c2pa" or uuid[:2] == b"c2":
                    state.has_c2pa_box = True
                if (toggles & 0x02) != 0 and len(payload) > 17:
                    rest = payload[17:]
                    end = rest.find(b"\x00")
                    label_bytes = rest if end == -1 else rest[:end]
                    label = _ascii_lower(label_bytes.decode("utf-8", errors="replace"))
                    if label.startswith("c2pa") or "c2pa." in label:
                        state.has_c2pa_box = True
        elif box_type in (
            b"cbor",
            b"json",
            b"bfdb",
            b"xml ",
            b"c2cl",
            b"c2as",
            b"c2ma",
            b"c2cs",
        ):
            _inspect_c2pa_payload_bytes(payload, state)
        elif box_type in (b"meta", b"uuid", b"moov", b"udta"):
            off = payload.find(b"jumb")
            if off >= 4:
                _parse_jumbf_boxes(payload[off - 4 :], depth + 1, state)
        else:
            if len(payload) >= 16 and b"c2pa" in payload:
                _inspect_c2pa_payload_bytes(payload, state)

        pos += box_len

    if not parsed_any_box and depth < MAX_JUMBF_DEPTH:
        off = data.find(b"jumb")
        if off >= 4:
            _parse_jumbf_boxes(data[off - 4 :], depth + 1, state)


def _inspect_c2pa_payload_bytes(payload: bytes, state: _JumbfState) -> None:
    lc = _ascii_lower(_extract_ascii_runs(payload))
    if (
        "c2pa.actions" in lc
        or "c2pa.claim" in lc
        or "c2pa.assertions" in lc
        or "digitalsourcetype" in lc
    ):
        state.has_c2pa_box = True

    source_match = _match_c2pa_ai_source_type(lc)
    if source_match is not None:
        state.has_c2pa_box = True
        state.has_ai_c2pa = True
        _push_unique(state.ai_markers, f"c2pa:{source_match}")

    if state.has_c2pa_box:
        for marker, label in C2PA_AI_CLAIM_GENERATORS:
            if marker in lc:
                state.has_ai_c2pa = True
                _push_unique(state.ai_markers, f"c2pa_generator:{label}")
        # Google LLC in C2PA without authentic Pixel / digitalCapture camera assertion.
        if "google llc" in lc and "digitalcapture" not in lc and "pixel" not in lc:
            state.has_ai_c2pa = True
            _push_unique(state.ai_markers, "c2pa_generator:Google AI")

    has_digital_capture = "digitalcapture" in lc
    cam_match = _match_authentic_camera_make(lc)
    if state.has_c2pa_box and not state.has_ai_c2pa and (
        has_digital_capture or cam_match is not None
    ):
        if has_digital_capture:
            state.has_auth_cam_c2pa = True
            _push_unique(state.cam_markers, "c2pa:digitalCapture")
        if cam_match is not None:
            state.has_auth_cam_c2pa = True
            _push_unique(state.cam_markers, f"c2pa_camera:{cam_match}")


def _match_c2pa_ai_source_type(lc: str) -> str | None:
    if "compositewithtrainedalgorithmicmedia" in lc:
        return "compositeWithTrainedAlgorithmicMedia"
    if "trainedalgorithmicmedia" in lc:
        return "trainedAlgorithmicMedia"
    if "trainedalgorithmicdata" in lc:
        return "trainedAlgorithmicData"
    if "compositesynthetic" in lc:
        return "compositeSynthetic"
    if "algorithmicmedia" in lc:
        return "algorithmicMedia"
    return None


def _match_authentic_camera_make(lc: str) -> str | None:
    for needle, name in AUTHENTIC_CAMERA_MAKES:
        if needle in lc:
            return name
    return None


def _has_camera_exposure_context(lc: str) -> bool:
    return (
        "exif" in lc
        or "fnumber" in lc
        or "exposuretime" in lc
        or "isospeed" in lc
        or "focallength" in lc
        or "lensmodel" in lc
        or "datetimeoriginal" in lc
        or "digitalcapture" in lc
    )


def _extract_ascii_runs(data: bytes) -> str:
    limit = min(len(data), 256 * 1024)
    out: list[str] = []
    prev_space = True
    for i in range(limit):
        b = data[i]
        if 0x20 <= b <= 0x7E:
            out.append(chr(b))
            prev_space = False
        elif not prev_space:
            out.append(" ")
            prev_space = True
    return "".join(out)


def _ascii_lower(s: str) -> str:
    """Lowercases ASCII A-Z only, matching Rust `str::to_ascii_lowercase`."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _push_unique(items: list[str], item: str) -> None:
    if item not in items:
        items.append(item)


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c
