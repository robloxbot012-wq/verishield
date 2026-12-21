//! Pure-Rust, zero-dependency, no-panic RFC 4648 standard and URL-safe Base64 codec.

use std::fmt;

const STANDARD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Errors returned when decoding malformed Base64 input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base64Error {
    /// Input length modulo 4 is 1 (impossible in Base64).
    InvalidLength,
    /// Encountered a byte outside the selected Base64 alphabet.
    InvalidCharacter { byte: u8, index: usize },
    /// Padding character `=` appeared in an invalid position or non-multiple-of-4 string.
    InvalidPadding,
    /// Final quantum had non-zero unused trailing bits (RFC 4648 §3.5).
    NonCanonicalTrailingBits,
}

impl fmt::Display for Base64Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Base64Error::InvalidLength => write!(f, "invalid base64 length"),
            Base64Error::InvalidCharacter { byte, index } => {
                write!(f, "invalid base64 byte 0x{byte:02x} at index {index}")
            }
            Base64Error::InvalidPadding => write!(f, "invalid base64 padding"),
            Base64Error::NonCanonicalTrailingBits => {
                write!(f, "non-zero trailing bits in final base64 quantum")
            }
        }
    }
}

impl std::error::Error for Base64Error {}

/// Encodes `input` using RFC 4648 §4 standard Base64 (`+`, `/`) with `=` padding.
pub fn encode_standard(input: &[u8]) -> String {
    encode_with_alphabet(input, STANDARD_ALPHABET, true)
}

/// Encodes `input` using RFC 4648 §4 standard Base64 (`+`, `/`) without `=` padding.
pub fn encode_standard_no_pad(input: &[u8]) -> String {
    encode_with_alphabet(input, STANDARD_ALPHABET, false)
}

/// Convenience alias for [`encode_standard`].
pub fn encode(input: &[u8]) -> String {
    encode_standard(input)
}

/// Decodes RFC 4648 §4 standard Base64 (`+`, `/`), accepting padded or unpadded canonical inputs.
///
/// Guaranteed never to panic on invalid input.
pub fn decode_standard(input: &str) -> Result<Vec<u8>, Base64Error> {
    decode_with_alphabet(input.as_bytes(), false)
}

/// Convenience alias for [`decode_standard`].
pub fn decode(input: &str) -> Result<Vec<u8>, Base64Error> {
    decode_standard(input)
}

/// Encodes `input` using RFC 4648 §5 URL-safe Base64 (`-`, `_`) without `=` padding.
pub fn encode_url(input: &[u8]) -> String {
    encode_with_alphabet(input, URL_ALPHABET, false)
}

/// Encodes `input` using RFC 4648 §5 URL-safe Base64 (`-`, `_`) with `=` padding.
pub fn encode_url_padded(input: &[u8]) -> String {
    encode_with_alphabet(input, URL_ALPHABET, true)
}

/// Decodes RFC 4648 §5 URL-safe Base64 (`-`, `_`), accepting padded or unpadded canonical inputs.
///
/// Guaranteed never to panic on invalid input.
pub fn decode_url(input: &str) -> Result<Vec<u8>, Base64Error> {
    decode_with_alphabet(input.as_bytes(), true)
}

fn encode_with_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = if pad {
        input.len().div_ceil(3) * 4
    } else {
        (input.len() * 4).div_ceil(3)
    };
    let mut out = String::with_capacity(out_len);

    let (chunks, rem) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        out.push(alphabet[(b0 >> 2) as usize] as char);
        out.push(alphabet[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(alphabet[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        out.push(alphabet[(b2 & 0x3F) as usize] as char);
    }

    match *rem {
        [b0] => {
            out.push(alphabet[(b0 >> 2) as usize] as char);
            out.push(alphabet[((b0 & 0x03) << 4) as usize] as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        [b0, b1] => {
            out.push(alphabet[(b0 >> 2) as usize] as char);
            out.push(alphabet[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(alphabet[((b1 & 0x0F) << 2) as usize] as char);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }

    out
}

fn decode_with_alphabet(input: &[u8], url_safe: bool) -> Result<Vec<u8>, Base64Error> {
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let pad_count = if input.ends_with(b"==") {
        2
    } else if input.ends_with(b"=") {
        1
    } else {
        0
    };

    if pad_count > 0 && !input.len().is_multiple_of(4) {
        return Err(Base64Error::InvalidPadding);
    }

    let data = &input[..input.len() - pad_count];
    if data.is_empty() {
        return Err(Base64Error::InvalidPadding);
    }
    if data.len() % 4 == 1 {
        return Err(Base64Error::InvalidLength);
    }

    let out_len = (data.len() / 4) * 3
        + match data.len() % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    let mut out = Vec::with_capacity(out_len);

    let full_groups = data.len() / 4;
    for group_idx in 0..full_groups {
        let base = group_idx * 4;
        let v0 = decode_sextet(data[base], base, url_safe)?;
        let v1 = decode_sextet(data[base + 1], base + 1, url_safe)?;
        let v2 = decode_sextet(data[base + 2], base + 2, url_safe)?;
        let v3 = decode_sextet(data[base + 3], base + 3, url_safe)?;

        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    let tail_start = full_groups * 4;
    let tail = &data[tail_start..];
    match tail.len() {
        0 => {}
        2 => {
            let v0 = decode_sextet(tail[0], tail_start, url_safe)?;
            let v1 = decode_sextet(tail[1], tail_start + 1, url_safe)?;
            if (v1 & 0x0F) != 0 {
                return Err(Base64Error::NonCanonicalTrailingBits);
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        3 => {
            let v0 = decode_sextet(tail[0], tail_start, url_safe)?;
            let v1 = decode_sextet(tail[1], tail_start + 1, url_safe)?;
            let v2 = decode_sextet(tail[2], tail_start + 2, url_safe)?;
            if (v2 & 0x03) != 0 {
                return Err(Base64Error::NonCanonicalTrailingBits);
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => return Err(Base64Error::InvalidLength),
    }

    Ok(out)
}

fn decode_sextet(byte: u8, index: usize, url_safe: bool) -> Result<u8, Base64Error> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' if !url_safe => Ok(62),
        b'/' if !url_safe => Ok(63),
        b'-' if url_safe => Ok(62),
        b'_' if url_safe => Ok(63),
        b'=' => Err(Base64Error::InvalidPadding),
        other => Err(Base64Error::InvalidCharacter { byte: other, index }),
    }
}
