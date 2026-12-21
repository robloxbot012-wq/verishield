//! Unified error type for `verishield-enterprise` offline cryptographic,
//! partner provisioning, threat feed, telemetry, and impact operations.

use std::fmt;

/// Errors returned by offline enterprise verification and state operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnterpriseError {
    /// Public or secret key byte slice did not have the required 32-byte length.
    InvalidKeyLength,
    /// Signature byte slice did not have the required 64-byte length.
    InvalidSignatureLength,
    /// Ed25519 compressed point encoding was malformed, non-canonical (`y >= p`),
    /// off-curve, or had small order.
    InvalidPointEncoding,
    /// Ed25519 scalar `S` was non-canonical (`S >= L`).
    InvalidScalar,
    /// Cryptographic Ed25519 signature verification failed.
    SignatureVerificationFailed,
    /// Partner QR enrollment string did not match `VS-PARTNER-V1.<payload>.<sig>`.
    MalformedQrFormat(String),
    /// Base64URL decoding failed on an untrusted payload or signature.
    Base64DecodeError(String),
    /// Decoded payload bytes were not valid UTF-8.
    InvalidUtf8,
    /// JSON payload could not be parsed cleanly.
    JsonParseError(String),
    /// Required JSON field was missing.
    MissingField(&'static str),
    /// JSON field had an invalid type, length, format, or range.
    InvalidFieldValue(&'static str),
    /// Partner Pass `expires_at` timestamp has passed relative to `now_unix`.
    PartnerPassExpired { expires_at: u64, now_unix: u64 },
    /// Partner Pass `issued_at` timestamp is in the future relative to `now_unix`.
    PartnerPassNotYetValid { issued_at: u64, now_unix: u64 },
    /// Threat feed delta version was not strictly greater than current store version.
    ThreatFeedRollback {
        current_version: u64,
        received_version: u64,
    },
    /// Threat feed delta `expires_at` timestamp has passed relative to `now_unix`.
    ThreatFeedExpired { expires_at: u64, now_unix: u64 },
    /// Untrusted payload exceeded safety size bounds.
    PayloadTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
}

impl fmt::Display for EnterpriseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnterpriseError::InvalidKeyLength => write!(f, "invalid Ed25519 key length"),
            EnterpriseError::InvalidSignatureLength => {
                write!(f, "invalid Ed25519 signature length")
            }
            EnterpriseError::InvalidPointEncoding => {
                write!(f, "invalid or non-canonical Ed25519 point encoding")
            }
            EnterpriseError::InvalidScalar => {
                write!(f, "non-canonical Ed25519 scalar (S >= L)")
            }
            EnterpriseError::SignatureVerificationFailed => {
                write!(f, "Ed25519 signature verification failed")
            }
            EnterpriseError::MalformedQrFormat(msg) => {
                write!(f, "malformed partner QR format: {msg}")
            }
            EnterpriseError::Base64DecodeError(msg) => {
                write!(f, "base64url decode error: {msg}")
            }
            EnterpriseError::InvalidUtf8 => write!(f, "payload is not valid UTF-8"),
            EnterpriseError::JsonParseError(msg) => write!(f, "JSON parse error: {msg}"),
            EnterpriseError::MissingField(field) => write!(f, "missing required field '{field}'"),
            EnterpriseError::InvalidFieldValue(field) => {
                write!(f, "invalid value for field '{field}'")
            }
            EnterpriseError::PartnerPassExpired {
                expires_at,
                now_unix,
            } => write!(
                f,
                "partner pass expired at {expires_at} (current time {now_unix})"
            ),
            EnterpriseError::PartnerPassNotYetValid {
                issued_at,
                now_unix,
            } => write!(
                f,
                "partner pass not valid until {issued_at} (current time {now_unix})"
            ),
            EnterpriseError::ThreatFeedRollback {
                current_version,
                received_version,
            } => write!(
                f,
                "threat feed rollback/replay rejected: received version {received_version} <= current version {current_version}"
            ),
            EnterpriseError::ThreatFeedExpired {
                expires_at,
                now_unix,
            } => write!(
                f,
                "threat feed delta expired at {expires_at} (current time {now_unix})"
            ),
            EnterpriseError::PayloadTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "payload size {actual_bytes} exceeds maximum allowed {max_bytes} bytes"
            ),
        }
    }
}

impl std::error::Error for EnterpriseError {}
