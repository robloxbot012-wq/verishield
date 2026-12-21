//! Zero-dependency pure-Rust Android JNI exports matching
//! `apps/android/app/src/main/java/com/verishield/app/bridge/VeriShieldNativeBridge.kt`.
//!
//! Dispatches directly through the official stable JNI 1.6 `JNINativeInterface`
//! function-table slots (`NewStringUTF`, `GetStringUTFChars`,
//! `ReleaseStringUTFChars`, `GetArrayLength`, `GetByteArrayRegion`,
//! `GetShortArrayRegion`) with zero external crates.io dependencies and full
//! `catch_unwind` + null-safety guards.

use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use crate::{
    eval_image_bytes, eval_link, eval_list_languages, eval_localized_modal, eval_partner_qr,
    eval_rgba_frame, eval_screen_call, eval_semantic_text, eval_voice_pcm, MAX_IMAGE_BYTES,
    MAX_VOICE_SAMPLES,
};

/// Opaque JNI pointer types matching standard `<jni.h>` ABI.
pub type JniEnv = *const *const c_void;
pub type JClass = *mut c_void;
pub type JString = *mut c_void;
pub type JArray = *mut c_void;
pub type JByteArray = JArray;
pub type JShortArray = JArray;
pub type JBoolean = u8;
pub type JInt = i32;
pub type JSize = i32;
pub type JByte = i8;
pub type JShort = i16;

// Official stable JNINativeInterface vtable slot indices (verified against JDK jni.h).
const JNI_SLOT_NEW_STRING_UTF: usize = 167;
const JNI_SLOT_GET_STRING_UTF_CHARS: usize = 169;
const JNI_SLOT_RELEASE_STRING_UTF_CHARS: usize = 170;
const JNI_SLOT_GET_ARRAY_LENGTH: usize = 171;
const JNI_SLOT_GET_BYTE_ARRAY_REGION: usize = 200;
const JNI_SLOT_GET_SHORT_ARRAY_REGION: usize = 202;

type NewStringUtfFn = unsafe extern "C" fn(*mut JniEnv, *const c_char) -> JString;
type GetStringUtfCharsFn = unsafe extern "C" fn(*mut JniEnv, JString, *mut JBoolean) -> *const c_char;
type ReleaseStringUtfCharsFn = unsafe extern "C" fn(*mut JniEnv, JString, *const c_char);
type GetArrayLengthFn = unsafe extern "C" fn(*mut JniEnv, JArray) -> JSize;
type GetByteArrayRegionFn = unsafe extern "C" fn(*mut JniEnv, JByteArray, JSize, JSize, *mut JByte);
type GetShortArrayRegionFn =
    unsafe extern "C" fn(*mut JniEnv, JShortArray, JSize, JSize, *mut JShort);

/// Reads a `jstring` into an owned Rust `String`, returning an empty string on null.
///
/// # Safety
/// `env` must be a valid JNI environment pointer or null.
unsafe fn jstring_to_rust(env: *mut JniEnv, jstr: JString) -> String {
    if env.is_null() || jstr.is_null() {
        return String::new();
    }
    // SAFETY: Caller guarantees `env` points to a valid JNIEnv vtable pointer.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return String::new();
    }
    // SAFETY: Standard JNI vtable slots 169 and 170 hold GetStringUTFChars/ReleaseStringUTFChars.
    let get_fn_ptr = unsafe { *vtable.add(JNI_SLOT_GET_STRING_UTF_CHARS) };
    let rel_fn_ptr = unsafe { *vtable.add(JNI_SLOT_RELEASE_STRING_UTF_CHARS) };
    if get_fn_ptr.is_null() || rel_fn_ptr.is_null() {
        return String::new();
    }
    // SAFETY: Function pointers come directly from the JVM's JNINativeInterface table.
    let get_chars: GetStringUtfCharsFn = unsafe { std::mem::transmute(get_fn_ptr) };
    let rel_chars: ReleaseStringUtfCharsFn = unsafe { std::mem::transmute(rel_fn_ptr) };

    let raw = unsafe { get_chars(env, jstr, ptr::null_mut()) };
    if raw.is_null() {
        return String::new();
    }
    let out = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
    unsafe { rel_chars(env, jstr, raw) };
    out
}

/// Converts a standard UTF-8 Rust string into JNI Modified UTF-8 bytes (CESU-8 + NUL escaping)
/// so `NewStringUTF` safely handles non-BMP characters (e.g. emojis) on Android ART and HotSpot.
fn to_modified_utf8(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 1);
    for ch in input.chars() {
        let cp = ch as u32;
        if cp == 0 {
            out.push(0xC0);
            out.push(0x80);
        } else if cp <= 0x7F {
            out.push(cp as u8);
        } else if cp <= 0x07FF {
            out.push((0xC0 | ((cp >> 6) & 0x1F)) as u8);
            out.push((0x80 | (cp & 0x3F)) as u8);
        } else if cp <= 0xFFFF {
            out.push((0xE0 | ((cp >> 12) & 0x0F)) as u8);
            out.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
            out.push((0x80 | (cp & 0x3F)) as u8);
        } else {
            // Encode supplementary scalar as UTF-16 surrogate pair in 6-byte Modified UTF-8.
            let adj = cp - 0x1_0000;
            let hi = 0xD800 | ((adj >> 10) & 0x3FF);
            let lo = 0xDC00 | (adj & 0x3FF);
            for surr in [hi, lo] {
                out.push((0xE0 | ((surr >> 12) & 0x0F)) as u8);
                out.push((0x80 | ((surr >> 6) & 0x3F)) as u8);
                out.push((0x80 | (surr & 0x3F)) as u8);
            }
        }
    }
    out
}

/// Allocates a Java `String` via `JNIEnv::NewStringUTF`, returning null only if `env` is null.
///
/// # Safety
/// `env` must be a valid JNI environment pointer or null.
unsafe fn rust_to_jstring(env: *mut JniEnv, value: &str) -> JString {
    if env.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: Caller guarantees `env` points to a valid JNIEnv vtable pointer.
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: Standard JNI vtable slot 167 holds NewStringUTF.
    let new_fn_ptr = unsafe { *vtable.add(JNI_SLOT_NEW_STRING_UTF) };
    if new_fn_ptr.is_null() {
        return ptr::null_mut();
    }
    let new_str: NewStringUtfFn = unsafe { std::mem::transmute(new_fn_ptr) };

    let mutf8 = to_modified_utf8(value);
    let cstr = CString::new(mutf8).unwrap_or_else(|_| CString::new("{}").expect("valid literal"));
    unsafe { new_str(env, cstr.as_ptr()) }
}

/// Copies a `jbyteArray` into an owned `Vec<u8>`, bounded by `MAX_IMAGE_BYTES`.
///
/// # Safety
/// `env` must be a valid JNI environment pointer or null.
unsafe fn jbyte_array_to_vec(env: *mut JniEnv, arr: JByteArray) -> Vec<u8> {
    if env.is_null() || arr.is_null() {
        return Vec::new();
    }
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return Vec::new();
    }
    let len_ptr = unsafe { *vtable.add(JNI_SLOT_GET_ARRAY_LENGTH) };
    let region_ptr = unsafe { *vtable.add(JNI_SLOT_GET_BYTE_ARRAY_REGION) };
    if len_ptr.is_null() || region_ptr.is_null() {
        return Vec::new();
    }
    let get_len: GetArrayLengthFn = unsafe { std::mem::transmute(len_ptr) };
    let get_region: GetByteArrayRegionFn = unsafe { std::mem::transmute(region_ptr) };

    let raw_len = unsafe { get_len(env, arr) };
    if raw_len <= 0 {
        return Vec::new();
    }
    let copy_len = (raw_len as usize).min(MAX_IMAGE_BYTES);
    let mut buf = vec![0u8; copy_len];
    unsafe {
        get_region(
            env,
            arr,
            0,
            copy_len as JSize,
            buf.as_mut_ptr().cast::<JByte>(),
        );
    }
    buf
}

/// Copies a `jshortArray` (16-bit signed PCM) and normalizes to `Vec<f32>` in `[-1.0, 1.0]`.
///
/// # Safety
/// `env` must be a valid JNI environment pointer or null.
unsafe fn jshort_array_to_f32_pcm(env: *mut JniEnv, arr: JShortArray) -> Vec<f32> {
    if env.is_null() || arr.is_null() {
        return Vec::new();
    }
    let vtable = unsafe { *env };
    if vtable.is_null() {
        return Vec::new();
    }
    let len_ptr = unsafe { *vtable.add(JNI_SLOT_GET_ARRAY_LENGTH) };
    let region_ptr = unsafe { *vtable.add(JNI_SLOT_GET_SHORT_ARRAY_REGION) };
    if len_ptr.is_null() || region_ptr.is_null() {
        return Vec::new();
    }
    let get_len: GetArrayLengthFn = unsafe { std::mem::transmute(len_ptr) };
    let get_region: GetShortArrayRegionFn = unsafe { std::mem::transmute(region_ptr) };

    let raw_len = unsafe { get_len(env, arr) };
    if raw_len <= 0 {
        return Vec::new();
    }
    let copy_len = (raw_len as usize).min(MAX_VOICE_SAMPLES);
    let mut shorts = vec![0i16; copy_len];
    unsafe {
        get_region(env, arr, 0, copy_len as JSize, shorts.as_mut_ptr());
    }
    shorts.into_iter().map(|s| f32::from(s) / 32_768.0).collect()
}

fn jni_guard<F: FnOnce() -> String>(env: *mut JniEnv, f: F) -> JString {
    let json = catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| String::from(r#"{"error":"internal_panic_caught"}"#));
    // SAFETY: `env` validity is guaranteed by the JVM caller (null-checked inside).
    unsafe { rust_to_jstring(env, &json) }
}

/// JNI export for `VeriShieldNativeBridge.nativeAnalyzeImageBytes(bytes: ByteArray): String`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeImageBytes(
    env: *mut JniEnv,
    _class: JClass,
    bytes: JByteArray,
) -> JString {
    jni_guard(env, || {
        let data = unsafe { jbyte_array_to_vec(env, bytes) };
        eval_image_bytes(&data)
    })
}

/// JNI export for `VeriShieldNativeBridge.nativeAnalyzeRgbaFrame(rgba: ByteArray, width: Int, height: Int): String`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeRgbaFrame(
    env: *mut JniEnv,
    _class: JClass,
    rgba: JByteArray,
    width: JInt,
    height: JInt,
) -> JString {
    jni_guard(env, || {
        let data = unsafe { jbyte_array_to_vec(env, rgba) };
        let w = u32::try_from(width).unwrap_or(0);
        let h = u32::try_from(height).unwrap_or(0);
        eval_rgba_frame(&data, w, h)
    })
}

/// JNI export for `VeriShieldNativeBridge.nativeEvaluateAdLink(...)`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeEvaluateAdLink(
    env: *mut JniEnv,
    _class: JClass,
    url: JString,
    text: JString,
    is_ad_container: JBoolean,
    image_flagged: JBoolean,
) -> JString {
    jni_guard(env, || {
        let url_str = unsafe { jstring_to_rust(env, url) };
        let text_str = unsafe { jstring_to_rust(env, text) };
        eval_link(&url_str, &text_str, is_ad_container != 0, image_flagged != 0)
    })
}

/// JNI export for `VeriShieldNativeBridge.nativeScreenCall(...)`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeScreenCall(
    env: *mut JniEnv,
    _class: JClass,
    caller_number: JString,
    user_number: JString,
    recent_burst_count: JInt,
    is_in_contacts: JBoolean,
) -> JString {
    jni_guard(env, || {
        let caller = unsafe { jstring_to_rust(env, caller_number) };
        let user = unsafe { jstring_to_rust(env, user_number) };
        let burst = u32::try_from(recent_burst_count).unwrap_or(0);
        eval_screen_call(&caller, &user, burst, is_in_contacts != 0)
    })
}

/// JNI export for `VeriShieldNativeBridge.nativeAnalyzeVoicePcm(samples: ShortArray, sampleRate: Int): String`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeVoicePcm(
    env: *mut JniEnv,
    _class: JClass,
    samples: JShortArray,
    sample_rate: JInt,
) -> JString {
    jni_guard(env, || {
        let pcm = unsafe { jshort_array_to_f32_pcm(env, samples) };
        let sr = u32::try_from(sample_rate).unwrap_or(0);
        eval_voice_pcm(&pcm, sr)
    })
}

/// JNI export for `VeriShieldNativeBridge.nativeAnalyzeSemanticText(text: String, ramMb: Int, hasNpu: Boolean): String`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeSemanticText(
    env: *mut JniEnv,
    _class: JClass,
    text: JString,
    ram_mb: JInt,
    has_npu: JBoolean,
) -> JString {
    jni_guard(env, || {
        let transcript = unsafe { jstring_to_rust(env, text) };
        let ram = u32::try_from(ram_mb).unwrap_or(0);
        eval_semantic_text(&transcript, ram, has_npu != 0)
    })
}

/// JNI export for `VeriShieldNativeBridge.nativeVerifyPartnerQr(qrCode: String): String`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeVerifyPartnerQr(
    env: *mut JniEnv,
    _class: JClass,
    qr_code: JString,
) -> JString {
    jni_guard(env, || {
        let qr = unsafe { jstring_to_rust(env, qr_code) };
        eval_partner_qr(&qr)
    })
}

/// JNI export for `VeriShieldNativeBridge.nativeGetLocalizedModal(langCode: String): String`.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeGetLocalizedModal(
    env: *mut JniEnv,
    _class: JClass,
    lang_code: JString,
) -> JString {
    jni_guard(env, || {
        let lang = unsafe { jstring_to_rust(env, lang_code) };
        eval_localized_modal(&lang)
    })
}

/// JNI export for listing all 125 offline supported languages.
///
/// # Safety
/// Must be called by the JVM/ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "C" fn Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeListSupportedLanguages(
    env: *mut JniEnv,
    _class: JClass,
) -> JString {
    jni_guard(env, eval_list_languages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static LAST_CREATED_STRING: RefCell<String> = const { RefCell::new(String::new()) };
    }

    unsafe extern "C" fn mock_new_string_utf(_env: *mut JniEnv, utf: *const c_char) -> JString {
        let s = unsafe { CStr::from_ptr(utf) }.to_string_lossy().into_owned();
        LAST_CREATED_STRING.with(|slot| *slot.borrow_mut() = s.clone());
        Box::into_raw(Box::new(s)).cast::<c_void>()
    }

    unsafe extern "C" fn mock_get_string_utf_chars(
        _env: *mut JniEnv,
        jstr: JString,
        _is_copy: *mut JBoolean,
    ) -> *const c_char {
        let cstr = unsafe { &*(jstr.cast::<CString>()) };
        cstr.as_ptr()
    }

    unsafe extern "C" fn mock_release_string_utf_chars(
        _env: *mut JniEnv,
        _jstr: JString,
        _chars: *const c_char,
    ) {
    }

    unsafe extern "C" fn mock_get_array_length(_env: *mut JniEnv, arr: JArray) -> JSize {
        let len_ptr = arr.cast::<usize>();
        unsafe { *len_ptr as JSize }
    }

    #[repr(C)]
    struct MockByteArray {
        len: usize,
        data: *const u8,
    }

    #[repr(C)]
    struct MockShortArray {
        len: usize,
        data: *const i16,
    }

    unsafe extern "C" fn mock_get_byte_array_region(
        _env: *mut JniEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        buf: *mut JByte,
    ) {
        let mock = unsafe { &*(arr.cast::<MockByteArray>()) };
        unsafe {
            ptr::copy_nonoverlapping(
                mock.data.add(start as usize),
                buf.cast::<u8>(),
                len as usize,
            );
        }
    }

    unsafe extern "C" fn mock_get_short_array_region(
        _env: *mut JniEnv,
        arr: JShortArray,
        start: JSize,
        len: JSize,
        buf: *mut JShort,
    ) {
        let mock = unsafe { &*(arr.cast::<MockShortArray>()) };
        unsafe {
            ptr::copy_nonoverlapping(mock.data.add(start as usize), buf, len as usize);
        }
    }

    fn take_mock_jstring(ptr: JString) -> String {
        assert!(!ptr.is_null());
        *unsafe { Box::from_raw(ptr.cast::<String>()) }
    }

    #[test]
    fn jni_exports_dispatch_cleanly_and_handle_nulls() {
        let mut table = [ptr::null::<c_void>(); 210];
        table[JNI_SLOT_NEW_STRING_UTF] = mock_new_string_utf as *const c_void;
        table[JNI_SLOT_GET_STRING_UTF_CHARS] = mock_get_string_utf_chars as *const c_void;
        table[JNI_SLOT_RELEASE_STRING_UTF_CHARS] = mock_release_string_utf_chars as *const c_void;
        table[JNI_SLOT_GET_ARRAY_LENGTH] = mock_get_array_length as *const c_void;
        table[JNI_SLOT_GET_BYTE_ARRAY_REGION] = mock_get_byte_array_region as *const c_void;
        table[JNI_SLOT_GET_SHORT_ARRAY_REGION] = mock_get_short_array_region as *const c_void;

        let mut env_ptr: JniEnv = table.as_ptr();
        let env: *mut JniEnv = &mut env_ptr;

        // 1. Null env returns null safely without panic.
        assert!(unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeGetLocalizedModal(
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        }
        .is_null());

        // 2. Localized modal via JNI for zh-HK.
        let zh = CString::new("zh-HK").unwrap();
        let res_modal = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeGetLocalizedModal(
                env,
                ptr::null_mut(),
                (&zh as *const CString).cast_mut().cast::<c_void>(),
            )
        };
        let modal_json = take_mock_jstring(res_modal);
        assert!(modal_json.contains("\"code\":\"zh-HK\""));

        // 3. Call screening via JNI (OFCA 00852 spoof).
        let caller = CString::new("00852 2888 1234").unwrap();
        let user = CString::new("+852 9123 4567").unwrap();
        let res_call = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeScreenCall(
                env,
                ptr::null_mut(),
                (&caller as *const CString).cast_mut().cast::<c_void>(),
                (&user as *const CString).cast_mut().cast::<c_void>(),
                0,
                0,
            )
        };
        let call_json = take_mock_jstring(res_call);
        assert!(call_json.contains("\"should_block_or_warn\":true"));

        // 4. Ad link evaluation via JNI.
        let url = CString::new("https://hsbc.com.hk.verify-alert.xyz/otp").unwrap();
        let text = CString::new("帳戶凍結 立即驗證").unwrap();
        let res_link = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeEvaluateAdLink(
                env,
                ptr::null_mut(),
                (&url as *const CString).cast_mut().cast::<c_void>(),
                (&text as *const CString).cast_mut().cast::<c_void>(),
                1,
                0,
            )
        };
        let link_json = take_mock_jstring(res_link);
        assert!(link_json.contains("\"should_block\":true"));

        // 5. Image bytes & RGBA via JNI byte array.
        let raw_img = b"PNG\x00test";
        let mock_bytes = MockByteArray {
            len: raw_img.len(),
            data: raw_img.as_ptr(),
        };
        let res_img = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeImageBytes(
                env,
                ptr::null_mut(),
                (&mock_bytes as *const MockByteArray).cast_mut().cast::<c_void>(),
            )
        };
        let img_json = take_mock_jstring(res_img);
        assert!(img_json.contains("\"risk_level\""));

        let res_rgba = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeRgbaFrame(
                env,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                0,
            )
        };
        let rgba_json = take_mock_jstring(res_rgba);
        assert!(rgba_json.contains("\"risk_level\":\"safe\""));

        // 6. Voice PCM ShortArray via JNI.
        let pcm_i16 = vec![0i16; 1600];
        let mock_shorts = MockShortArray {
            len: pcm_i16.len(),
            data: pcm_i16.as_ptr(),
        };
        let res_voice = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeVoicePcm(
                env,
                ptr::null_mut(),
                (&mock_shorts as *const MockShortArray).cast_mut().cast::<c_void>(),
                16_000,
            )
        };
        let voice_json = take_mock_jstring(res_voice);
        assert!(voice_json.contains("\"is_synthetic_or_scam\":false"));

        // 7. Semantic text via JNI.
        let scam_text = CString::new(
            "This is Hong Kong Police. Keep this confidential from your family and transfer funds to our safe account.",
        )
        .unwrap();
        let res_sem = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeAnalyzeSemanticText(
                env,
                ptr::null_mut(),
                (&scam_text as *const CString).cast_mut().cast::<c_void>(),
                8192,
                1,
            )
        };
        let sem_json = take_mock_jstring(res_sem);
        assert!(sem_json.contains("\"is_scam_intent\":true"));

        // 8. Partner QR & language list via JNI.
        let bad_qr = CString::new("invalid-qr").unwrap();
        let res_qr = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeVerifyPartnerQr(
                env,
                ptr::null_mut(),
                (&bad_qr as *const CString).cast_mut().cast::<c_void>(),
            )
        };
        let qr_json = take_mock_jstring(res_qr);
        assert!(qr_json.contains("\"verified\":false"));

        let res_langs = unsafe {
            Java_com_verishield_app_bridge_VeriShieldNativeBridge_nativeListSupportedLanguages(
                env,
                ptr::null_mut(),
            )
        };
        let langs_json = take_mock_jstring(res_langs);
        assert!(langs_json.contains("\"count\":125"));
    }

    #[test]
    fn modified_utf8_encodes_supplementary_emoji_and_nul_safely() {
        let encoded = to_modified_utf8("A\0🛡️");
        // 'A' (0x41) + NUL (0xC0 0x80) + U+1F6E1 (6-byte surrogate pair) + U+FE0F (3 bytes)
        assert_eq!(encoded[0], b'A');
        assert_eq!(&encoded[1..3], &[0xC0, 0x80]);
        assert!(!encoded.contains(&0));
    }
}
