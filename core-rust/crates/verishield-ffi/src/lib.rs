//! VeriShield Native C-ABI & Android JNI FFI Bridge (`verishield-ffi`).
//!
//! Zero external `crates.io` dependencies (`std` + local VeriShield workspace
//! crates only), zero network sockets, zero Text-to-Speech APIs.
//!
//! Every exported C-ABI and JNI function is wrapped in `std::panic::catch_unwind`
//! with strict null-pointer, length-cap, alignment, and lossy UTF-8 handling so
//! malformed native inputs can never trigger undefined behavior or unwind across
//! the FFI boundary.
//!
//! All returned `char *` strings are heap-allocated NUL-terminated UTF-8 JSON
//! strings that callers MUST release exactly once via [`verishield_string_free`].

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use std::time::{SystemTime, UNIX_EPOCH};

use verishield_core::DeviceCapabilities;

pub mod jni;

/// Maximum encoded image or raw RGBA buffer accepted across FFI (64 MiB).
pub(crate) const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum PCM audio sample count accepted across FFI (~100 s at 16 kHz).
pub(crate) const MAX_VOICE_SAMPLES: usize = 1_600_000;

pub(crate) fn eval_image_bytes(bytes: &[u8]) -> String {
    verishield_media::analyze_image_bytes(bytes).to_json()
}

pub(crate) fn eval_rgba_frame(rgba: &[u8], width: u32, height: u32) -> String {
    verishield_media::analyze_rgba_frame(rgba, width, height).to_json()
}

pub(crate) fn eval_link(
    url: &str,
    text: &str,
    is_ad_container: bool,
    image_flagged: bool,
) -> String {
    verishield_media::evaluate_ad_link_click(url, text, is_ad_container, image_flagged).to_json()
}

pub(crate) fn eval_screen_call(
    caller: &str,
    user_number: &str,
    recent_burst_count: u32,
    is_in_contacts: bool,
) -> String {
    verishield_voice::screen_call(caller, user_number, recent_burst_count, is_in_contacts).to_json()
}

pub(crate) fn eval_voice_pcm(samples: &[f32], sample_rate: u32) -> String {
    verishield_voice::analyze_voice_pcm(samples, sample_rate).to_json()
}

pub(crate) fn eval_semantic_text(text: &str, ram_mb: u32, has_npu: bool) -> String {
    let tier2_eligible = has_npu && ram_mb >= 6144;
    let caps = DeviceCapabilities {
        ram_mb,
        cpu_cores: if tier2_eligible { 8 } else { 4 },
        has_npu_or_fp16: has_npu,
        battery_percent: 85,
        low_power_mode: false,
        user_opted_in_tier2: tier2_eligible,
    };
    verishield_llm::analyze_semantic_transcript(text, &caps, tier2_eligible).to_json()
}

pub(crate) fn eval_partner_qr(qr: &str) -> String {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verishield_enterprise::verify_partner_qr_to_json(
        qr,
        &verishield_enterprise::DEFAULT_PARTNER_ROOT_PUBKEY,
        now_unix,
    )
}

pub(crate) fn eval_localized_modal(lang: &str) -> String {
    verishield_i18n::localized_modal_json(lang)
}

pub(crate) fn eval_list_languages() -> String {
    verishield_i18n::list_supported_languages_json()
}

fn into_c_json(json: String) -> *mut c_char {
    // Strip any embedded NUL bytes defensively before CString conversion.
    let sanitized = if json.as_bytes().contains(&0) {
        json.replace('\0', "")
    } else {
        json
    };
    let cstr = CString::new(sanitized)
        .unwrap_or_else(|_| CString::new(r#"{"error":"ffi_string_error"}"#).expect("valid literal"));
    cstr.into_raw()
}

fn ffi_guard<F: FnOnce() -> String>(f: F) -> *mut c_char {
    let json = catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| String::from(r#"{"error":"internal_panic_caught"}"#));
    into_c_json(json)
}

/// Safely reads an optional NUL-terminated C string into an owned Rust `String`.
/// Returns an empty string if `ptr` is null; replaces invalid UTF-8 bytes lossily.
///
/// # Safety
/// If non-null, `ptr` must point to a valid NUL-terminated C string for the duration of the call.
unsafe fn read_c_str(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: Caller guarantees non-null `ptr` is a valid NUL-terminated C string.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

/// Safely builds a byte slice from a raw C pointer and length, capped at `MAX_IMAGE_BYTES`.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must be valid for reads of `min(len, MAX_IMAGE_BYTES)` bytes.
unsafe fn read_bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        return &[];
    }
    let clamped = len.min(MAX_IMAGE_BYTES);
    // SAFETY: Caller guarantees readable buffer of at least `clamped` bytes.
    unsafe { slice::from_raw_parts(ptr, clamped) }
}

/// Safely builds an `f32` slice from a raw C pointer and length, checking alignment and length cap.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must be valid for reads of `min(len, MAX_VOICE_SAMPLES)` `f32`s.
unsafe fn read_f32s<'a>(ptr: *const f32, len: usize) -> &'a [f32] {
    if ptr.is_null() || len == 0 {
        return &[];
    }
    if !(ptr as usize).is_multiple_of(std::mem::align_of::<f32>()) {
        return &[];
    }
    let clamped = len.min(MAX_VOICE_SAMPLES);
    // SAFETY: Non-null, properly aligned, and caller guarantees readable length.
    unsafe { slice::from_raw_parts(ptr, clamped) }
}

/// Analyzes encoded image bytes (PNG/JPEG/WebP/HEIC) offline and returns JSON `MediaVerdict`.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must point to at least `len` readable bytes.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_analyze_image_bytes(
    ptr: *const u8,
    len: usize,
) -> *mut c_char {
    ffi_guard(|| {
        let bytes = unsafe { read_bytes(ptr, len) };
        eval_image_bytes(bytes)
    })
}

/// Analyzes an unpacked RGBA8888 screen frame offline and returns JSON `MediaVerdict`.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must point to at least `len` readable bytes.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_analyze_rgba_frame(
    ptr: *const u8,
    len: usize,
    width: u32,
    height: u32,
) -> *mut c_char {
    ffi_guard(|| {
        let bytes = unsafe { read_bytes(ptr, len) };
        eval_rgba_frame(bytes, width, height)
    })
}

/// Evaluates an ad/link tap offline and returns JSON `LinkInterceptDecision`.
///
/// # Safety
/// Non-null string pointers must be valid NUL-terminated C strings.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_evaluate_ad_link(
    url_ptr: *const c_char,
    text_ptr: *const c_char,
    is_ad_container: bool,
    image_flagged: bool,
) -> *mut c_char {
    ffi_guard(|| {
        let url = unsafe { read_c_str(url_ptr) };
        let text = unsafe { read_c_str(text_ptr) };
        eval_link(&url, &text, is_ad_container, image_flagged)
    })
}

/// Screens an incoming caller offline and returns JSON `CallScreenVerdict`.
///
/// # Safety
/// Non-null string pointers must be valid NUL-terminated C strings.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_screen_call(
    caller_ptr: *const c_char,
    user_number_ptr: *const c_char,
    recent_burst_count: u32,
    is_in_contacts: bool,
) -> *mut c_char {
    ffi_guard(|| {
        let caller = unsafe { read_c_str(caller_ptr) };
        let user_number = unsafe { read_c_str(user_number_ptr) };
        eval_screen_call(&caller, &user_number, recent_burst_count, is_in_contacts)
    })
}

/// Analyzes mono PCM float32 audio samples offline and returns JSON `VoiceVerdict`.
///
/// # Safety
/// If `samples_ptr` is non-null and `len > 0`, it must point to `len` readable `f32` values.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_analyze_voice_pcm(
    samples_ptr: *const f32,
    len: usize,
    sample_rate: u32,
) -> *mut c_char {
    ffi_guard(|| {
        let samples = unsafe { read_f32s(samples_ptr, len) };
        eval_voice_pcm(samples, sample_rate)
    })
}

/// Analyzes a transcript for semantic scam coercion offline and returns JSON `SemanticVerdict`.
///
/// # Safety
/// Non-null `text_ptr` must be a valid NUL-terminated C string.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_analyze_semantic_text(
    text_ptr: *const c_char,
    ram_mb: u32,
    has_npu: bool,
) -> *mut c_char {
    ffi_guard(|| {
        let text = unsafe { read_c_str(text_ptr) };
        eval_semantic_text(&text, ram_mb, has_npu)
    })
}

/// Verifies an Ed25519-signed `VS-PARTNER-V1.<payload>.<sig>` QR certificate offline.
///
/// # Safety
/// Non-null `qr_ptr` must be a valid NUL-terminated C string.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_verify_partner_qr(qr_ptr: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let qr = unsafe { read_c_str(qr_ptr) };
        eval_partner_qr(&qr)
    })
}

/// Returns localized Stage-1 and Stage-2 alert strings JSON for a BCP-47 language code.
///
/// # Safety
/// Non-null `lang_ptr` must be a valid NUL-terminated C string.
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_get_localized_modal(lang_ptr: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let lang = unsafe { read_c_str(lang_ptr) };
        eval_localized_modal(&lang)
    })
}

/// Returns JSON catalog listing all 125 offline supported languages and RTL metadata.
///
/// # Safety
/// Caller must free the returned pointer with [`verishield_string_free`].
#[no_mangle]
pub unsafe extern "C" fn verishield_list_supported_languages() -> *mut c_char {
    ffi_guard(eval_list_languages)
}

/// Frees a heap-allocated string returned by any `verishield_*` C-ABI entry point.
///
/// Passing a null pointer is a safe no-op.
///
/// # Safety
/// `ptr` must either be null or a pointer previously returned by one of the
/// `verishield_*` functions in this crate, and must not be freed more than once.
#[no_mangle]
pub unsafe extern "C" fn verishield_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Pointer originated from `CString::into_raw()` in `into_c_json`.
        drop(unsafe { CString::from_raw(ptr) });
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;
    use verishield_core::json::parse_json;

    unsafe fn take_c_json(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("FFI JSON must be valid UTF-8")
            .to_owned();
        unsafe { verishield_string_free(ptr) };
        s
    }

    #[test]
    fn all_c_abi_exports_succeed_on_valid_inputs_and_free_cleanly() {
        // 1. Analyze image bytes (JPEG APP11 with AI marker)
        let mut fake_png = b"\x89PNG\r\n\x1a\n".to_vec();
        fake_png.extend_from_slice(&[0u8; 32]);
        let img_json =
            unsafe { take_c_json(verishield_analyze_image_bytes(fake_png.as_ptr(), fake_png.len())) };
        let parsed = parse_json(&img_json).expect("valid MediaVerdict JSON");
        assert!(parsed.get_str("risk_level").is_some());

        // 2. Analyze RGBA frame
        let rgba = vec![128u8; 32 * 32 * 4];
        let rgba_json = unsafe {
            take_c_json(verishield_analyze_rgba_frame(
                rgba.as_ptr(),
                rgba.len(),
                32,
                32,
            ))
        };
        assert!(parse_json(&rgba_json).is_ok());

        // 3. Evaluate ad link (homograph + scam text -> blocks with Stage-2 modal keys)
        let url = CString::new("https://hsb\u{0441}.com.hk/verify").unwrap();
        let text = CString::new("帳戶凍結 立即驗證").unwrap();
        let link_json = unsafe {
            take_c_json(verishield_evaluate_ad_link(
                url.as_ptr(),
                text.as_ptr(),
                true,
                false,
            ))
        };
        let link_parsed = parse_json(&link_json).expect("valid LinkInterceptDecision JSON");
        assert_eq!(link_parsed.get_bool("should_block"), Some(true));
        assert_eq!(
            link_parsed.get_str("action"),
            Some("block_phishing_with_modal")
        );
        assert_eq!(
            link_parsed.get_str("modal_title_key"),
            Some("modal_phishing_warning_title")
        );
        assert_eq!(
            link_parsed.get_str("modal_body_key"),
            Some("modal_phishing_warning_body")
        );

        // 4. Screen call (OFCA 00852 spoof)
        let caller = CString::new("00852 2888 1234").unwrap();
        let user = CString::new("+852 9123 4567").unwrap();
        let call_json = unsafe {
            take_c_json(verishield_screen_call(
                caller.as_ptr(),
                user.as_ptr(),
                0,
                false,
            ))
        };
        let call_parsed = parse_json(&call_json).expect("valid CallScreenVerdict JSON");
        assert_eq!(call_parsed.get_bool("should_block_or_warn"), Some(true));

        // 5. Analyze voice PCM
        let silence = vec![0.0_f32; 3200];
        let voice_json = unsafe {
            take_c_json(verishield_analyze_voice_pcm(
                silence.as_ptr(),
                silence.len(),
                16_000,
            ))
        };
        let voice_parsed = parse_json(&voice_json).expect("valid VoiceVerdict JSON");
        assert_eq!(voice_parsed.get_bool("is_synthetic_or_scam"), Some(false));

        // 6. Analyze semantic text (HK coercion)
        let transcript = CString::new(
            "香港警務處通知：您涉嫌洗黑錢案，現有拘捕令，切勿告訴家人並立即轉賬至安全戶口。",
        )
        .unwrap();
        let sem_json = unsafe {
            take_c_json(verishield_analyze_semantic_text(
                transcript.as_ptr(),
                8192,
                true,
            ))
        };
        let sem_parsed = parse_json(&sem_json).expect("valid SemanticVerdict JSON");
        assert_eq!(sem_parsed.get_bool("is_scam_intent"), Some(true));
        assert_eq!(sem_parsed.get_str("tier_used"), Some("enhanced"));

        // 7. Verify Partner QR (valid signed pass using pinned demo root key)
        let kp = verishield_enterprise::demo_partner_root_keypair();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let qr = verishield_enterprise::issue_preset_partner_qr(
            &verishield_enterprise::HK_PARTNER_PRESETS[0],
            now.saturating_sub(60),
            now.saturating_add(86_400),
            &kp,
        )
        .unwrap();
        let qr_cstr = CString::new(qr).unwrap();
        let qr_json = unsafe { take_c_json(verishield_verify_partner_qr(qr_cstr.as_ptr())) };
        let qr_parsed = parse_json(&qr_json).expect("valid PartnerPass JSON");
        assert_eq!(qr_parsed.get_bool("verified"), Some(true));
        assert_eq!(qr_parsed.get_str("partner_id"), Some("csl-hk-senior"));

        // 8. Localized modal JSON (zh-Hant-HK -> zh-HK)
        let lang = CString::new("zh-Hant-HK").unwrap();
        let modal_json = unsafe { take_c_json(verishield_get_localized_modal(lang.as_ptr())) };
        let modal_parsed = parse_json(&modal_json).expect("valid modal JSON");
        assert_eq!(modal_parsed.get_str("code"), Some("zh-HK"));

        // 9. Supported languages list JSON (125 languages)
        let langs_json = unsafe { take_c_json(verishield_list_supported_languages()) };
        let langs_parsed = parse_json(&langs_json).expect("valid languages JSON");
        assert_eq!(langs_parsed.get_u64("count"), Some(125));
    }

    #[test]
    fn c_abi_safely_handles_null_pointers_empty_slices_and_invalid_utf8() {
        // Freeing null is a safe no-op.
        unsafe { verishield_string_free(ptr::null_mut()) };

        // Null / empty buffers across all functions must return valid JSON without panic.
        let j1 = unsafe { take_c_json(verishield_analyze_image_bytes(ptr::null(), 100)) };
        assert!(parse_json(&j1).is_ok());

        let j2 = unsafe { take_c_json(verishield_analyze_rgba_frame(ptr::null(), 0, 100, 100)) };
        assert!(parse_json(&j2).is_ok());

        let j3 = unsafe {
            take_c_json(verishield_evaluate_ad_link(
                ptr::null(),
                ptr::null(),
                false,
                false,
            ))
        };
        assert!(parse_json(&j3).is_ok());

        let j4 = unsafe { take_c_json(verishield_screen_call(ptr::null(), ptr::null(), 0, false)) };
        assert!(parse_json(&j4).is_ok());

        let j5 = unsafe { take_c_json(verishield_analyze_voice_pcm(ptr::null(), 100, 16_000)) };
        assert!(parse_json(&j5).is_ok());

        let j6 = unsafe { take_c_json(verishield_analyze_semantic_text(ptr::null(), 4096, false)) };
        assert!(parse_json(&j6).is_ok());

        let j7 = unsafe { take_c_json(verishield_verify_partner_qr(ptr::null())) };
        let p7 = parse_json(&j7).expect("valid JSON");
        assert_eq!(p7.get_bool("verified"), Some(false));

        let j8 = unsafe { take_c_json(verishield_get_localized_modal(ptr::null())) };
        let p8 = parse_json(&j8).expect("valid JSON");
        assert_eq!(p8.get_str("code"), Some("en"));

        // Invalid UTF-8 C strings (0xFF 0xFE followed by NUL) are handled lossily without UB or panic.
        let bad_utf8: [u8; 4] = [0xFF, 0xFE, 0x80, 0x00];
        let bad_ptr = bad_utf8.as_ptr().cast::<c_char>();
        let j9 = unsafe { take_c_json(verishield_evaluate_ad_link(bad_ptr, bad_ptr, false, false)) };
        assert!(parse_json(&j9).is_ok());
        let j10 = unsafe { take_c_json(verishield_analyze_semantic_text(bad_ptr, 4096, false)) };
        assert!(parse_json(&j10).is_ok());
        let j11 = unsafe { take_c_json(verishield_get_localized_modal(bad_ptr)) };
        assert_eq!(parse_json(&j11).unwrap().get_str("code"), Some("en"));
    }

    #[test]
    fn offline_audit_zero_external_deps_and_zero_network_imports() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let cargo_toml =
            std::fs::read_to_string(format!("{manifest_dir}/Cargo.toml")).expect("read Cargo.toml");
        let deps_section = cargo_toml
            .split("[dependencies]")
            .nth(1)
            .expect("[dependencies] section");
        for line in deps_section.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                break;
            }
            assert!(
                trimmed.starts_with("verishield-") && trimmed.contains("path ="),
                "Unexpected external dependency in verishield-ffi/Cargo.toml: {trimmed}"
            );
        }

        let forbidden_net = concat!("std::", "net");
        for file in ["src/lib.rs", "src/jni.rs"] {
            let content = std::fs::read_to_string(format!("{manifest_dir}/{file}")).unwrap();
            assert!(
                !content.contains(forbidden_net),
                "Forbidden network import in {file}"
            );
        }
    }
}
