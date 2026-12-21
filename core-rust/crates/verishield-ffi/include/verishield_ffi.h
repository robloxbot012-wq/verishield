#ifndef VERISHIELD_FFI_H
#define VERISHIELD_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if !defined(__clang__)
#ifndef _Nullable
#define _Nullable
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Canonical VeriShield Rust C-ABI (`core-rust/crates/verishield-ffi`).
 *
 * Every function returning `char *` allocates a NUL-terminated UTF-8 JSON string
 * on the Rust heap. Callers MUST free non-null return values with
 * `verishield_string_free(ptr)` exactly once.
 */

/* Analyzes encoded image bytes (PNG/JPEG/WebP/HEIC) offline and returns JSON MediaVerdict. */
char * _Nullable verishield_analyze_image_bytes(
    const uint8_t * _Nullable ptr,
    size_t len
);

/* Analyzes an unpacked RGBA8888 screen frame offline and returns JSON MediaVerdict. */
char * _Nullable verishield_analyze_rgba_frame(
    const uint8_t * _Nullable ptr,
    size_t len,
    uint32_t width,
    uint32_t height
);

/* Evaluates an ad/link tap offline and returns JSON LinkInterceptDecision. */
char * _Nullable verishield_evaluate_ad_link(
    const char * _Nullable url_ptr,
    const char * _Nullable text_ptr,
    bool is_ad_container,
    bool image_flagged
);

/* Screens an incoming caller offline and returns JSON CallScreenVerdict. */
char * _Nullable verishield_screen_call(
    const char * _Nullable caller_ptr,
    const char * _Nullable user_number_ptr,
    uint32_t recent_burst_count,
    bool is_in_contacts
);

/* Analyzes mono PCM float32 audio samples offline and returns JSON VoiceVerdict. */
char * _Nullable verishield_analyze_voice_pcm(
    const float * _Nullable samples_ptr,
    size_t len,
    uint32_t sample_rate
);

/* Analyzes a transcript for semantic scam coercion offline and returns JSON SemanticVerdict. */
char * _Nullable verishield_analyze_semantic_text(
    const char * _Nullable text_ptr,
    uint32_t ram_mb,
    bool has_npu
);

/* Verifies an Ed25519-signed VS-PARTNER-V1.<payload>.<sig> QR certificate offline. */
char * _Nullable verishield_verify_partner_qr(
    const char * _Nullable qr_ptr
);

/* Returns localized Stage-1 and Stage-2 alert strings JSON for a BCP-47 language code. */
char * _Nullable verishield_get_localized_modal(
    const char * _Nullable lang_ptr
);

/* Returns JSON catalog listing all 125 offline supported languages and RTL metadata. */
char * _Nullable verishield_list_supported_languages(void);

/* Releases a heap-allocated string returned by any verishield_* FFI entry point. */
void verishield_string_free(char * _Nullable ptr);

#ifdef __cplusplus
}
#endif

#endif /* VERISHIELD_FFI_H */
