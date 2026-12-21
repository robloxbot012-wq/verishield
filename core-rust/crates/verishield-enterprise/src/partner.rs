//! Ad-free B2B2C Offline Partner Pass Provisioning.
//!
//! Sponsors (Hong Kong banks, telecom carriers, insurers, and elderly community
//! centers such as CSL, SmarTone, HKT, HSBC, Hang Seng, BOCHK, and HKCSS
//! Elderly Centers) distribute printable or digital Ed25519-signed enrollment
//! QR codes:
//!
//! ```text
//! VS-PARTNER-V1.<base64url-payload>.<base64url-sig>
//! ```
//!
//! Verification runs 100% offline inside `verishield-enterprise` with zero
//! network roundtrips, zero user account registration, and zero phone-home.
//! Even if a Partner Pass expires or is never installed, all consumer AI scam
//! shields continue operating at 100% capability for free.

use verishield_core::base64::{decode_url, encode_url};
use verishield_core::json::{parse_json, JsonObjectBuilder};

use crate::ed25519::{sign, verify_raw, Keypair, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use crate::error::EnterpriseError;

/// Canonical wire prefix for offline Ed25519-signed Partner Pass QR codes.
pub const PARTNER_QR_PREFIX: &str = "VS-PARTNER-V1";

/// Maximum accepted QR payload length (in bytes) to guard against DoS.
pub const MAX_PARTNER_QR_BYTES: usize = 8 * 1024;

/// Pinned offline VeriShield Partner Root public key (derived deterministically from
/// `SHA-256("verishield-partner-root-v1")` for local/CLI/FFI demo verification).
/// Production builds inject institutional HSM root keys via `verify_partner_qr`.
pub const DEFAULT_PARTNER_ROOT_PUBKEY: [u8; PUBLIC_KEY_LENGTH] = [
    0xd6, 0x71, 0xc5, 0xf1, 0x52, 0xbb, 0xdb, 0x84, 0x0e, 0xe1, 0xa0, 0x89, 0xe1, 0x46, 0x45, 0xc0,
    0xd3, 0xb0, 0x85, 0xfd, 0x6b, 0xf4, 0x29, 0x33, 0x71, 0xcd, 0xc7, 0xb5, 0x1e, 0xb2, 0x2f, 0xf8,
];

/// Returns the deterministic demo/CLI Partner Root [`Keypair`] matching
/// [`DEFAULT_PARTNER_ROOT_PUBKEY`].
pub fn demo_partner_root_keypair() -> Keypair {
    let seed = verishield_core::sha256::sha256(b"verishield-partner-root-v1");
    Keypair::from_seed(seed)
}

/// Verified offline B2B2C Partner Pass extracted from a signed QR certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartnerPass {
    /// Unique institutional sponsor identifier (e.g., `"hsbc-hk-senior"`).
    pub partner_id: String,
    /// Human-readable institution name displayed alongside `partner_badge_prefix`.
    pub partner_name: String,
    /// Sponsorship tier badge (e.g., `"bank_retail"`, `"telco_carrier"`, `"insurer"`, `"senior_center"`).
    pub tier_badge: String,
    /// ISO/BCP region code (e.g., `"HK"`, `"SG"`, `"GLOBAL"`).
    pub region: String,
    /// UTC epoch seconds when the pass became valid.
    pub issued_at: u64,
    /// UTC epoch seconds when the pass expires (validity interval is `[issued_at, expires_at)`).
    pub expires_at: u64,
    /// Associated signed `.vsfeed` threat feed channel (e.g., `"hk-banking-v1"`).
    pub feed_channel: String,
    /// Set to `true` strictly after offline Ed25519 signature and validity verification succeeds.
    pub verified: bool,
}

impl PartnerPass {
    /// Returns `true` if `now_unix` falls within `[issued_at, expires_at)`.
    pub const fn is_active_at(&self, now_unix: u64) -> bool {
        self.verified && now_unix >= self.issued_at && now_unix < self.expires_at
    }

    /// Serializes this verified [`PartnerPass`] into deterministic RFC 8259 JSON
    /// (consumed by `verishield_verify_partner_qr` over C-ABI/JNI FFI).
    pub fn to_json(&self) -> String {
        let mut obj = JsonObjectBuilder::new();
        obj.field_str("partner_id", &self.partner_id)
            .field_str("partner_name", &self.partner_name)
            .field_str("tier_badge", &self.tier_badge)
            .field_str("region", &self.region)
            .field_u64("issued_at", self.issued_at)
            .field_u64("expires_at", self.expires_at)
            .field_str("feed_channel", &self.feed_channel)
            .field_bool("verified", self.verified);
        obj.finish()
    }
}

/// Representative Hong Kong B2B2C sponsor template for enterprise CLI issuance and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartnerPreset {
    pub partner_id: &'static str,
    pub partner_name: &'static str,
    pub tier_badge: &'static str,
    pub region: &'static str,
    pub feed_channel: &'static str,
}

/// Curated Hong Kong B2B2C institutional sponsorship catalog (Telcos, Banks, Senior Centers).
pub const HK_PARTNER_PRESETS: &[PartnerPreset] = &[
    PartnerPreset {
        partner_id: "csl-hk-senior",
        partner_name: "CSL Mobile Hong Kong",
        tier_badge: "telco_carrier",
        region: "HK",
        feed_channel: "hk-telco-v1",
    },
    PartnerPreset {
        partner_id: "smartone-hk-care",
        partner_name: "SmarTone Hong Kong",
        tier_badge: "telco_carrier",
        region: "HK",
        feed_channel: "hk-telco-v1",
    },
    PartnerPreset {
        partner_id: "hkt-senior-shield",
        partner_name: "HKT Hong Kong Telecom",
        tier_badge: "telco_carrier",
        region: "HK",
        feed_channel: "hk-telco-v1",
    },
    PartnerPreset {
        partner_id: "hsbc-hk-antiscam",
        partner_name: "HSBC Hong Kong",
        tier_badge: "bank_retail",
        region: "HK",
        feed_channel: "hk-banking-v1",
    },
    PartnerPreset {
        partner_id: "hangseng-hk-safe",
        partner_name: "Hang Seng Bank",
        tier_badge: "bank_retail",
        region: "HK",
        feed_channel: "hk-banking-v1",
    },
    PartnerPreset {
        partner_id: "bochk-elder-guard",
        partner_name: "Bank of China (Hong Kong)",
        tier_badge: "bank_retail",
        region: "HK",
        feed_channel: "hk-banking-v1",
    },
    PartnerPreset {
        partner_id: "hkcss-elderly-centers",
        partner_name: "HK Elderly Centers Network (HKCSS)",
        tier_badge: "senior_center",
        region: "HK",
        feed_channel: "hk-community-v1",
    },
];

/// Issues a self-contained Ed25519-signed offline Partner Pass QR string:
/// `VS-PARTNER-V1.<base64url-payload>.<base64url-sig>`.
///
/// The Ed25519 signature binds the full domain-separated prefix and payload
/// (`"VS-PARTNER-V1.<base64url-payload>"`), preventing cross-protocol substitution
/// or base64 malleability.
#[allow(clippy::too_many_arguments)]
pub fn issue_signed_partner_qr(
    partner_id: &str,
    partner_name: &str,
    tier_badge: &str,
    region: &str,
    issued_at: u64,
    expires_at: u64,
    feed_channel: &str,
    signing_key: &Keypair,
) -> Result<String, EnterpriseError> {
    validate_non_empty_bounded(partner_id, "partner_id", 128)?;
    validate_non_empty_bounded(partner_name, "partner_name", 256)?;
    validate_non_empty_bounded(tier_badge, "tier_badge", 64)?;
    validate_non_empty_bounded(region, "region", 32)?;
    validate_non_empty_bounded(feed_channel, "feed_channel", 128)?;

    if expires_at <= issued_at {
        return Err(EnterpriseError::InvalidFieldValue("expires_at"));
    }

    let mut payload_builder = JsonObjectBuilder::new();
    payload_builder
        .field_str("partner_id", partner_id)
        .field_str("partner_name", partner_name)
        .field_str("tier_badge", tier_badge)
        .field_str("region", region)
        .field_u64("issued_at", issued_at)
        .field_u64("expires_at", expires_at)
        .field_str("feed_channel", feed_channel);
    let payload_json = payload_builder.finish();

    let payload_b64 = encode_url(payload_json.as_bytes());
    let signing_input = format!("{PARTNER_QR_PREFIX}.{payload_b64}");
    let signature = sign(signing_key, signing_input.as_bytes());
    let sig_b64 = encode_url(signature.as_bytes());

    let qr = format!("{signing_input}.{sig_b64}");
    if qr.len() > MAX_PARTNER_QR_BYTES {
        return Err(EnterpriseError::PayloadTooLarge {
            max_bytes: MAX_PARTNER_QR_BYTES,
            actual_bytes: qr.len(),
        });
    }
    Ok(qr)
}

/// Convenience helper to issue a signed Partner QR from a [`PartnerPreset`].
pub fn issue_preset_partner_qr(
    preset: &PartnerPreset,
    issued_at: u64,
    expires_at: u64,
    signing_key: &Keypair,
) -> Result<String, EnterpriseError> {
    issue_signed_partner_qr(
        preset.partner_id,
        preset.partner_name,
        preset.tier_badge,
        preset.region,
        issued_at,
        expires_at,
        preset.feed_channel,
        signing_key,
    )
}

/// Verifies a self-contained Ed25519-signed Partner Pass QR string completely offline.
///
/// Security checks performed in strict order:
/// 1. Bounds check (`<= 8 KiB`) and strict 3-part format (`VS-PARTNER-V1.<payload>.<sig>`).
/// 2. Base64URL decode of signature (must be exactly 64 bytes).
/// 3. Offline RFC 8032 Ed25519 signature verification over `VS-PARTNER-V1.<payload>`
///    **before** parsing untrusted payload JSON.
/// 4. Base64URL decode + UTF-8 + RFC 8259 JSON extraction of all required fields.
/// 5. Temporal validity verification (`issued_at <= now_unix < expires_at`).
pub fn verify_partner_qr(
    qr: &str,
    trusted_pubkey: &[u8; PUBLIC_KEY_LENGTH],
    now_unix: u64,
) -> Result<PartnerPass, EnterpriseError> {
    let trimmed = qr.trim();
    if trimmed.len() > MAX_PARTNER_QR_BYTES {
        return Err(EnterpriseError::PayloadTooLarge {
            max_bytes: MAX_PARTNER_QR_BYTES,
            actual_bytes: trimmed.len(),
        });
    }

    let mut parts = trimmed.split('.');
    let prefix = parts
        .next()
        .ok_or_else(|| EnterpriseError::MalformedQrFormat("empty QR string".to_owned()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| EnterpriseError::MalformedQrFormat("missing payload segment".to_owned()))?;
    let sig_b64 = parts.next().ok_or_else(|| {
        EnterpriseError::MalformedQrFormat("missing signature segment".to_owned())
    })?;
    if parts.next().is_some() {
        return Err(EnterpriseError::MalformedQrFormat(
            "unexpected extra '.' segments".to_owned(),
        ));
    }

    if prefix != PARTNER_QR_PREFIX {
        return Err(EnterpriseError::MalformedQrFormat(format!(
            "unsupported QR prefix '{prefix}'"
        )));
    }
    if payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(EnterpriseError::MalformedQrFormat(
            "empty payload or signature segment".to_owned(),
        ));
    }

    let sig_vec =
        decode_url(sig_b64).map_err(|e| EnterpriseError::Base64DecodeError(e.to_string()))?;
    let sig_bytes: [u8; SIGNATURE_LENGTH] = sig_vec
        .try_into()
        .map_err(|_| EnterpriseError::InvalidSignatureLength)?;

    // Authenticate prefix + payload cryptographically BEFORE parsing untrusted JSON.
    let signed_portion_len = prefix.len() + 1 + payload_b64.len();
    let signed_portion = &trimmed.as_bytes()[..signed_portion_len];
    verify_raw(trusted_pubkey, signed_portion, &sig_bytes)?;

    let payload_bytes =
        decode_url(payload_b64).map_err(|e| EnterpriseError::Base64DecodeError(e.to_string()))?;
    let payload_str = std::str::from_utf8(&payload_bytes).map_err(|_| EnterpriseError::InvalidUtf8)?;
    let parsed = parse_json(payload_str).map_err(|e| EnterpriseError::JsonParseError(e.to_string()))?;

    let partner_id = extract_required_str(&parsed, "partner_id", 128)?;
    let partner_name = extract_required_str(&parsed, "partner_name", 256)?;
    let tier_badge = extract_required_str(&parsed, "tier_badge", 64)?;
    let region = extract_required_str(&parsed, "region", 32)?;
    let feed_channel = extract_required_str(&parsed, "feed_channel", 128)?;

    let issued_at = parsed
        .get_u64("issued_at")
        .ok_or(EnterpriseError::MissingField("issued_at"))?;
    let expires_at = parsed
        .get_u64("expires_at")
        .ok_or(EnterpriseError::MissingField("expires_at"))?;

    if expires_at <= issued_at {
        return Err(EnterpriseError::InvalidFieldValue("expires_at"));
    }
    if now_unix < issued_at {
        return Err(EnterpriseError::PartnerPassNotYetValid {
            issued_at,
            now_unix,
        });
    }
    if now_unix >= expires_at {
        return Err(EnterpriseError::PartnerPassExpired {
            expires_at,
            now_unix,
        });
    }

    Ok(PartnerPass {
        partner_id,
        partner_name,
        tier_badge,
        region,
        issued_at,
        expires_at,
        feed_channel,
        verified: true,
    })
}

/// Verifies a Partner Pass QR offline and always returns a deterministic JSON
/// object (suitable for direct C-ABI/JNI FFI serialization by `verishield-ffi`).
pub fn verify_partner_qr_to_json(
    qr: &str,
    trusted_pubkey: &[u8; PUBLIC_KEY_LENGTH],
    now_unix: u64,
) -> String {
    match verify_partner_qr(qr, trusted_pubkey, now_unix) {
        Ok(pass) => pass.to_json(),
        Err(err) => {
            let mut obj = JsonObjectBuilder::new();
            obj.field_bool("verified", false)
                .field_str("error", &err.to_string());
            obj.finish()
        }
    }
}

fn validate_non_empty_bounded(
    value: &str,
    field: &'static str,
    max_len: usize,
) -> Result<(), EnterpriseError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > max_len {
        return Err(EnterpriseError::InvalidFieldValue(field));
    }
    Ok(())
}

fn extract_required_str(
    root: &verishield_core::json::JsonValue,
    field: &'static str,
    max_len: usize,
) -> Result<String, EnterpriseError> {
    let raw = root
        .get_str(field)
        .ok_or(EnterpriseError::MissingField(field))?;
    validate_non_empty_bounded(raw, field, max_len)?;
    Ok(raw.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root_keypair() -> Keypair {
        demo_partner_root_keypair()
    }

    #[test]
    fn pinned_default_partner_root_pubkey_matches_demo_keypair() {
        assert_eq!(
            demo_partner_root_keypair().public_key().to_bytes(),
            DEFAULT_PARTNER_ROOT_PUBKEY
        );
    }

    #[test]
    fn issues_and_verifies_all_hk_partner_presets_offline() {
        let kp = test_root_keypair();
        let pubkey = kp.public_key().to_bytes();
        let issued = 1_760_000_000u64;
        let expires = 1_791_536_000u64;
        let now = 1_766_000_000u64;

        for preset in HK_PARTNER_PRESETS {
            let qr = issue_preset_partner_qr(preset, issued, expires, &kp)
                .expect("preset issuance succeeds");
            assert!(qr.starts_with("VS-PARTNER-V1."));

            let pass = verify_partner_qr(&qr, &pubkey, now).expect("offline verification succeeds");
            assert_eq!(pass.partner_id, preset.partner_id);
            assert_eq!(pass.partner_name, preset.partner_name);
            assert_eq!(pass.tier_badge, preset.tier_badge);
            assert_eq!(pass.region, preset.region);
            assert_eq!(pass.issued_at, issued);
            assert_eq!(pass.expires_at, expires);
            assert_eq!(pass.feed_channel, preset.feed_channel);
            assert!(pass.verified);
            assert!(pass.is_active_at(now));

            // JSON serialization and FFI JSON helper round-trip cleanly.
            let json = verify_partner_qr_to_json(&qr, &pubkey, now);
            let parsed = parse_json(&json).expect("valid JSON");
            assert_eq!(parsed.get_str("partner_id"), Some(preset.partner_id));
            assert_eq!(parsed.get_bool("verified"), Some(true));
        }
    }

    #[test]
    fn rejects_expired_and_not_yet_valid_partner_qr() {
        let kp = test_root_keypair();
        let pubkey = kp.public_key().to_bytes();
        let issued = 1_700_000_000u64;
        let expires = 1_710_000_000u64;

        let qr = issue_signed_partner_qr(
            "hsbc-hk-antiscam",
            "HSBC Hong Kong",
            "bank_retail",
            "HK",
            issued,
            expires,
            "hk-banking-v1",
            &kp,
        )
        .unwrap();

        // Exactly at expiry boundary -> expired.
        assert_eq!(
            verify_partner_qr(&qr, &pubkey, expires),
            Err(EnterpriseError::PartnerPassExpired {
                expires_at: expires,
                now_unix: expires,
            })
        );
        // After expiry -> expired.
        assert_eq!(
            verify_partner_qr(&qr, &pubkey, expires + 1),
            Err(EnterpriseError::PartnerPassExpired {
                expires_at: expires,
                now_unix: expires + 1,
            })
        );
        // Before issued_at -> not yet valid.
        assert_eq!(
            verify_partner_qr(&qr, &pubkey, issued - 1),
            Err(EnterpriseError::PartnerPassNotYetValid {
                issued_at: issued,
                now_unix: issued - 1,
            })
        );
        // Inclusive lower bound issued_at -> valid.
        assert!(verify_partner_qr(&qr, &pubkey, issued).is_ok());

        // JSON helper returns structured failure JSON when expired.
        let err_json = verify_partner_qr_to_json(&qr, &pubkey, expires + 5);
        let parsed = parse_json(&err_json).expect("valid JSON");
        assert_eq!(parsed.get_bool("verified"), Some(false));
        assert!(parsed.get_str("error").unwrap().contains("expired"));
    }

    #[test]
    fn rejects_tampered_payload_signature_or_wrong_key() {
        let kp = test_root_keypair();
        let pubkey = kp.public_key().to_bytes();
        let other_kp = Keypair::from_seed([0x99; 32]);
        let qr = issue_signed_partner_qr(
            "csl-hk-senior",
            "CSL Mobile Hong Kong",
            "telco_carrier",
            "HK",
            1_700_000_000,
            1_800_000_000,
            "hk-telco-v1",
            &kp,
        )
        .unwrap();

        // Wrong trusted public key.
        assert_eq!(
            verify_partner_qr(&qr, other_kp.public_key().as_bytes(), 1_750_000_000),
            Err(EnterpriseError::SignatureVerificationFailed)
        );

        // Tamper one character in the payload segment.
        let parts: Vec<&str> = qr.split('.').collect();
        let mut tampered_payload = parts[1].as_bytes().to_vec();
        tampered_payload[4] = if tampered_payload[4] == b'A' { b'B' } else { b'A' };
        let tampered_qr = format!(
            "{}.{}.{}",
            parts[0],
            String::from_utf8(tampered_payload).unwrap(),
            parts[2]
        );
        assert_eq!(
            verify_partner_qr(&tampered_qr, &pubkey, 1_750_000_000),
            Err(EnterpriseError::SignatureVerificationFailed)
        );

        // Tamper prefix version.
        let wrong_prefix = format!("VS-PARTNER-V2.{}.{}", parts[1], parts[2]);
        assert!(matches!(
            verify_partner_qr(&wrong_prefix, &pubkey, 1_750_000_000),
            Err(EnterpriseError::MalformedQrFormat(_))
        ));

        // Tamper signature bytes.
        let mut sig_bytes = decode_url(parts[2]).unwrap();
        sig_bytes[10] ^= 0x80;
        let bad_sig_qr = format!("{}.{}.{}", parts[0], parts[1], encode_url(&sig_bytes));
        assert!(verify_partner_qr(&bad_sig_qr, &pubkey, 1_750_000_000).is_err());
    }

    #[test]
    fn rejects_signed_payload_with_missing_or_invalid_claims() {
        let kp = test_root_keypair();
        let pubkey = kp.public_key().to_bytes();

        // Issuance itself rejects inverted timestamps and empty fields.
        assert_eq!(
            issue_signed_partner_qr("id", "Name", "tier", "HK", 200, 100, "ch", &kp),
            Err(EnterpriseError::InvalidFieldValue("expires_at"))
        );
        assert_eq!(
            issue_signed_partner_qr("   ", "Name", "tier", "HK", 100, 200, "ch", &kp),
            Err(EnterpriseError::InvalidFieldValue("partner_id"))
        );

        // Craft a validly signed QR missing feed_channel.
        let bad_payload = encode_url(
            br#"{"partner_id":"x","partner_name":"X","tier_badge":"bank","region":"HK","issued_at":10,"expires_at":20}"#,
        );
        let signing_input = format!("{PARTNER_QR_PREFIX}.{bad_payload}");
        let sig = sign(&kp, signing_input.as_bytes());
        let bad_qr = format!("{signing_input}.{}", encode_url(sig.as_bytes()));
        assert_eq!(
            verify_partner_qr(&bad_qr, &pubkey, 15),
            Err(EnterpriseError::MissingField("feed_channel"))
        );
    }

    #[test]
    fn rejects_malformed_and_oversized_qr_without_panicking() {
        let kp = test_root_keypair();
        let pubkey = kp.public_key().to_bytes();

        for bad in [
            "",
            "VS-PARTNER-V1",
            "VS-PARTNER-V1..",
            "VS-PARTNER-V1.abc.def.ghi",
            "VS-PARTNER-V1.!!!.???",
            "VS-PARTNER-V1.e30.AAAA",
            "VS1:abc.def",
        ] {
            assert!(verify_partner_qr(bad, &pubkey, 1_750_000_000).is_err());
        }

        let oversized = format!("VS-PARTNER-V1.{}.AAAA", "A".repeat(MAX_PARTNER_QR_BYTES + 16));
        assert!(matches!(
            verify_partner_qr(&oversized, &pubkey, 1_750_000_000),
            Err(EnterpriseError::PayloadTooLarge { .. })
        ));
    }
}
