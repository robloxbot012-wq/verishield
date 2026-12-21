//! Pure-Rust, zero-dependency RFC 8259 JSON serialization and safe parsing/extraction helpers.

use std::fmt;

use crate::types::DetectionSignal;

/// Maximum JSON container nesting depth enforced by [`parse_json`] to prevent stack exhaustion.
pub const MAX_JSON_DEPTH: usize = 64;

/// Escapes `input` for inclusion inside a JSON string literal (without outer quotes).
///
/// Escapes `"`, `\`, standard ASCII control escapes (`\b`, `\f`, `\n`, `\r`, `\t`),
/// and any other control character `U+0000..=U+001F` as `\u00XX`.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str("\\u00");
                out.push(hex_nibble((code >> 4) as u8));
                out.push(hex_nibble((code & 0x0F) as u8));
            }
            c => out.push(c),
        }
    }
    out
}

/// Formats `input` as a quoted, RFC 8259 escaped JSON string literal.
pub fn json_str(input: &str) -> String {
    let escaped = json_escape(input);
    let mut out = String::with_capacity(escaped.len() + 2);
    out.push('"');
    out.push_str(&escaped);
    out.push('"');
    out
}

/// Formats an `f64` deterministically as a valid RFC 8259 JSON number.
///
/// Non-finite values (`NaN`, `+inf`, `-inf`) and `-0.0` are normalized to `"0.0"`.
pub fn json_f64(value: f64) -> String {
    if !value.is_finite() || value == 0.0 {
        return String::from("0.0");
    }
    let abs = value.abs();
    if !(1e-6..1e15).contains(&abs) {
        return format!("{value:e}");
    }
    let mut s = format!("{value}");
    if !s.contains('.') {
        s.push_str(".0");
    }
    s
}

/// Formats a `bool` as a JSON literal (`"true"` or `"false"`).
pub const fn json_bool(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

/// Formats a signed 64-bit integer as a JSON number.
pub fn json_i64(value: i64) -> String {
    value.to_string()
}

/// Formats an unsigned 64-bit integer as a JSON number.
pub fn json_u64(value: u64) -> String {
    value.to_string()
}

/// Formats a slice of string-like items as a JSON array of strings.
pub fn json_string_array<S: AsRef<str>>(items: &[S]) -> String {
    let mut out = String::with_capacity(items.len() * 16 + 2);
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_str(item.as_ref()));
    }
    out.push(']');
    out
}

/// Formats a slice of [`DetectionSignal`] items as a JSON array of objects.
pub fn json_signals_array(signals: &[DetectionSignal]) -> String {
    let mut out = String::with_capacity(signals.len() * 96 + 2);
    out.push('[');
    for (idx, sig) in signals.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&sig.to_json());
    }
    out.push(']');
    out
}

/// Small deterministic JSON object serializer for downstream crates.
#[derive(Debug, Clone, Default)]
pub struct JsonObjectBuilder {
    buf: String,
    count: usize,
}

impl JsonObjectBuilder {
    /// Creates an empty JSON object builder.
    pub fn new() -> Self {
        let mut buf = String::with_capacity(128);
        buf.push('{');
        Self { buf, count: 0 }
    }

    fn write_key(&mut self, key: &str) {
        if self.buf.is_empty() {
            self.buf.push('{');
        }
        if self.count > 0 {
            self.buf.push(',');
        }
        self.buf.push_str(&json_str(key));
        self.buf.push(':');
        self.count += 1;
    }

    /// Appends a string field.
    pub fn field_str(&mut self, key: &str, value: &str) -> &mut Self {
        self.write_key(key);
        self.buf.push_str(&json_str(value));
        self
    }

    /// Appends a boolean field.
    pub fn field_bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.write_key(key);
        self.buf.push_str(json_bool(value));
        self
    }

    /// Appends a floating-point field.
    pub fn field_f64(&mut self, key: &str, value: f64) -> &mut Self {
        self.write_key(key);
        self.buf.push_str(&json_f64(value));
        self
    }

    /// Appends a signed integer field.
    pub fn field_i64(&mut self, key: &str, value: i64) -> &mut Self {
        self.write_key(key);
        self.buf.push_str(&json_i64(value));
        self
    }

    /// Appends an unsigned integer field.
    pub fn field_u64(&mut self, key: &str, value: u64) -> &mut Self {
        self.write_key(key);
        self.buf.push_str(&json_u64(value));
        self
    }

    /// Appends a string array field.
    pub fn field_string_array<S: AsRef<str>>(&mut self, key: &str, items: &[S]) -> &mut Self {
        self.write_key(key);
        self.buf.push_str(&json_string_array(items));
        self
    }

    /// Appends a pre-serialized raw JSON value field (caller ensures valid JSON).
    pub fn field_raw(&mut self, key: &str, raw_json: &str) -> &mut Self {
        self.write_key(key);
        self.buf.push_str(raw_json);
        self
    }

    /// Consumes the builder and returns the completed JSON object string.
    pub fn finish(mut self) -> String {
        if self.buf.is_empty() {
            return String::from("{}");
        }
        self.buf.push('}');
        self.buf
    }
}

/// Owned representation of a parsed RFC 8259 JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Returns the string slice if this value is a [`JsonValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the boolean if this value is a [`JsonValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the finite `f64` if this value is a [`JsonValue::Number`].
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }

    /// Returns an exact integer `i64` if this value is an integral [`JsonValue::Number`] in range.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && *n >= (i64::MIN as f64)
                    && *n < 9_223_372_036_854_775_808.0 =>
            {
                Some(*n as i64)
            }
            _ => None,
        }
    }

    /// Returns an exact unsigned integer `u64` if this value is a non-negative integral [`JsonValue::Number`] in range.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && *n >= 0.0
                    && *n < 18_446_744_073_709_551_616.0 =>
            {
                Some(*n as u64)
            }
            _ => None,
        }
    }

    /// Returns the slice of elements if this value is a [`JsonValue::Array`].
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the key-value slice if this value is a [`JsonValue::Object`].
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Looks up a field in a [`JsonValue::Object`] (last key wins on duplicates).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let entries = self.as_object()?;
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Looks up a string field on a [`JsonValue::Object`].
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    /// Looks up a boolean field on a [`JsonValue::Object`].
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }

    /// Looks up a floating-point field on a [`JsonValue::Object`].
    pub fn get_f64(&self, key: &str) -> Option<f64> {
        self.get(key)?.as_f64()
    }

    /// Looks up a signed integer field on a [`JsonValue::Object`].
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key)?.as_i64()
    }

    /// Looks up an unsigned integer field on a [`JsonValue::Object`].
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key)?.as_u64()
    }

    /// Looks up a homogeneous array of strings on a [`JsonValue::Object`].
    pub fn get_string_array(&self, key: &str) -> Option<Vec<String>> {
        let arr = self.get(key)?.as_array()?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(item.as_str()?.to_owned());
        }
        Some(out)
    }

    /// Serializes this value back into canonical compact RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        match self {
            JsonValue::Null => String::from("null"),
            JsonValue::Bool(b) => String::from(json_bool(*b)),
            JsonValue::Number(n) => json_f64(*n),
            JsonValue::String(s) => json_str(s),
            JsonValue::Array(items) => {
                let mut out = String::from("[");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&item.to_json());
                }
                out.push(']');
                out
            }
            JsonValue::Object(entries) => {
                let mut out = String::from("{");
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_str(k));
                    out.push(':');
                    out.push_str(&v.to_json());
                }
                out.push('}');
                out
            }
        }
    }
}

/// Errors returned by [`parse_json`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    UnexpectedEof,
    UnexpectedByte { byte: u8, pos: usize },
    InvalidEscape { pos: usize },
    InvalidUnicodeEscape { pos: usize },
    UnescapedControlChar { pos: usize },
    InvalidNumber { pos: usize },
    TrailingCharacters { pos: usize },
    MaxDepthExceeded { pos: usize },
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonError::UnexpectedEof => write!(f, "unexpected end of JSON input"),
            JsonError::UnexpectedByte { byte, pos } => {
                write!(f, "unexpected byte 0x{byte:02x} at offset {pos}")
            }
            JsonError::InvalidEscape { pos } => {
                write!(f, "invalid string escape at offset {pos}")
            }
            JsonError::InvalidUnicodeEscape { pos } => {
                write!(f, "invalid unicode escape at offset {pos}")
            }
            JsonError::UnescapedControlChar { pos } => {
                write!(f, "unescaped control character in string at offset {pos}")
            }
            JsonError::InvalidNumber { pos } => write!(f, "invalid JSON number at offset {pos}"),
            JsonError::TrailingCharacters { pos } => {
                write!(f, "trailing characters after JSON root at offset {pos}")
            }
            JsonError::MaxDepthExceeded { pos } => {
                write!(f, "JSON nesting exceeded limit at offset {pos}")
            }
        }
    }
}

impl std::error::Error for JsonError {}

/// Parses an RFC 8259 JSON document into a [`JsonValue`].
///
/// Guaranteed never to panic on malformed or deeply nested inputs.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let mut parser = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingCharacters { pos: parser.pos });
    }
    Ok(val)
}

/// Safely extracts a top-level string field from a JSON object.
pub fn get_str(json: &str, key: &str) -> Option<String> {
    parse_json(json).ok()?.get_str(key).map(str::to_owned)
}

/// Safely extracts a top-level finite floating-point field from a JSON object.
pub fn get_f64(json: &str, key: &str) -> Option<f64> {
    parse_json(json).ok()?.get_f64(key)
}

/// Safely extracts a top-level signed integer field from a JSON object.
pub fn get_i64(json: &str, key: &str) -> Option<i64> {
    parse_json(json).ok()?.get_i64(key)
}

/// Safely extracts a top-level unsigned integer field from a JSON object.
pub fn get_u64(json: &str, key: &str) -> Option<u64> {
    parse_json(json).ok()?.get_u64(key)
}

/// Safely extracts a top-level boolean field from a JSON object.
pub fn get_bool(json: &str, key: &str) -> Option<bool> {
    parse_json(json).ok()?.get_bool(key)
}

/// Safely extracts a top-level array-of-strings field from a JSON object.
pub fn get_string_array(json: &str, key: &str) -> Option<Vec<String>> {
    parse_json(json).ok()?.get_string_array(key)
}

/// Safely extracts a top-level JSON array field from a JSON object.
pub fn get_array(json: &str, key: &str) -> Option<Vec<JsonValue>> {
    parse_json(json).ok()?.get(key)?.as_array().map(|a| a.to_vec())
}

/// Safely extracts a top-level nested JSON object field from a JSON object.
pub fn get_object(json: &str, key: &str) -> Option<JsonValue> {
    let val = parse_json(json).ok()?;
    let target = val.get(key)?;
    if matches!(target, JsonValue::Object(_)) {
        Some(target.clone())
    } else {
        None
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::MaxDepthExceeded { pos: self.pos });
        }
        self.skip_ws();
        let b = self.peek().ok_or(JsonError::UnexpectedEof)?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            other => Err(JsonError::UnexpectedByte {
                byte: other,
                pos: self.pos,
            }),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            let byte = self.bytes[self.pos];
            Err(JsonError::UnexpectedByte {
                byte,
                pos: self.pos,
            })
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::MaxDepthExceeded { pos: self.pos });
        }
        self.pos += 1; // consume '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(byte) => {
                    return Err(JsonError::UnexpectedByte {
                        byte,
                        pos: self.pos,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::MaxDepthExceeded { pos: self.pos });
        }
        self.pos += 1; // consume '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return match self.peek() {
                    Some(byte) => Err(JsonError::UnexpectedByte {
                        byte,
                        pos: self.pos,
                    }),
                    None => Err(JsonError::UnexpectedEof),
                };
            }
            let key = self.parse_string()?;
            self.skip_ws();
            match self.peek() {
                Some(b':') => self.pos += 1,
                Some(byte) => {
                    return Err(JsonError::UnexpectedByte {
                        byte,
                        pos: self.pos,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                Some(byte) => {
                    return Err(JsonError::UnexpectedByte {
                        byte,
                        pos: self.pos,
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // consume opening '"'
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.src[chunk_start..self.pos]);
                    self.pos += 1;
                    let esc = self.peek().ok_or(JsonError::UnexpectedEof)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0C'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be immediately followed by a low surrogate.
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(JsonError::InvalidUnicodeEscape { pos: self.pos });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JsonError::InvalidUnicodeEscape { pos: self.pos });
                                }
                                let scalar = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or(
                                    JsonError::InvalidUnicodeEscape { pos: self.pos },
                                )?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(JsonError::InvalidUnicodeEscape { pos: self.pos });
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or(
                                    JsonError::InvalidUnicodeEscape { pos: self.pos },
                                )?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(JsonError::InvalidEscape { pos: self.pos - 1 }),
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(JsonError::UnescapedControlChar { pos: self.pos });
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let start = self.pos;
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::UnexpectedEof);
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(JsonError::InvalidUnicodeEscape { pos: start }),
            };
            val = (val << 4) | digit;
            self.pos += 1;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<f64, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::InvalidNumber { pos: start });
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidNumber { pos: start }),
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { pos: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { pos: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let num_str = &self.src[start..self.pos];
        let parsed = num_str
            .parse::<f64>()
            .map_err(|_| JsonError::InvalidNumber { pos: start })?;
        if !parsed.is_finite() {
            return Err(JsonError::InvalidNumber { pos: start });
        }
        Ok(parsed)
    }
}

const fn hex_nibble(n: u8) -> char {
    match n & 0x0F {
        0..=9 => (b'0' + (n & 0x0F)) as char,
        v => (b'a' + (v - 10)) as char,
    }
}
