"""Offline Zero-Width Steganography, RFC 3492 Punycode/Homograph, and Scam-Ad Analyzer.

1-to-1 educational Python 3.12 stdlib mirror of
`core-rust/crates/verishield-media/src/ad_link.rs`.

Defenses Implemented 100% Offline
---------------------------------
1. **Linguistic-Aware Zero-Width Unicode Steganography** (`detect_zero_width_stego`):
   Flags invisible characters (`U+200B..U+200F`, `U+2060..U+2064`, mid-string `U+FEFF`,
   variation selectors, and Unicode Tag block `U+E0000..U+E007F`) splitting Latin/CJK
   tokens or forming binary steganographic runs, while explicitly **allowing** valid
   linguistic ZWJ/ZWNJ/ZWSP in Arabic, Persian, Urdu, Devanagari/Indic, Sinhala, Khmer,
   Myanmar, Thai/Lao, and Emoji ZWJ/VS16 sequences.

2. **RFC 3492 Punycode & Mixed-Script Homograph URL Analyzer**:
   Pure-Python RFC 3492 Punycode bootstring decoder (`decode_punycode_label`) + Cyrillic/
   Greek/Latin mixed-script detection, `@` credential userinfo deception, raw IPv4/IPv6
   hosts, deep subdomain impersonation (`hsbc.com.hk.verify.xyz`), and leet / edit-
   distance-1 protected-brand lookalikes (`paypa1.com`, `bochk-alert.top`).

3. **Multilingual HK + Global Scam-Ad Lure Engine with Hard-Negative Protection**:
   Detects Cantonese/Traditional Chinese, Simplified Chinese, English, Spanish, Arabic,
   Hindi, Japanese, Korean, French, and Malay financial/coercion/celebrity-deepfake lures
   while strictly protecting official pure-ASCII domains (`*.gov.hk`, `cyberdefender.hk`,
   `hsbc.com.hk`, `bochk.com`, `scmp.com`, `bbc.co.uk`, `ftc.gov`, etc.) and anti-scam
   educational advisories unless an explicit URL spoof is present.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .core import DetectionSignal, clamp, linear_ramp


@dataclass
class ZeroWidthReport:
    """Structured result of zero-width Unicode steganographic watermark analysis."""

    anomalous_count: int
    allowed_linguistic_count: int
    max_anomalous_run: int
    cleaned_text: str
    signal: DetectionSignal


@dataclass
class UrlAdReport:
    """Structured result of URL / homograph / scam-ad / phishing analysis."""

    normalized_host: str
    is_official_trusted: bool
    has_explicit_url_spoof: bool
    has_educational_advisory: bool
    is_url_shortener: bool
    has_email_spoof: bool = False
    is_phishing_scam: bool = False
    matched_url_indicators: list[str] = field(default_factory=list)
    matched_text_indicators: list[str] = field(default_factory=list)
    url_signal: DetectionSignal = field(
        default_factory=lambda: DetectionSignal.new("url_homograph_spoof", "ad_link", 0.0, 0.45, "")
    )
    text_signal: DetectionSignal = field(
        default_factory=lambda: DetectionSignal.new(
            "multilingual_scam_ad_text", "ad_link", 0.0, 0.30, ""
        )
    )
    zero_width: ZeroWidthReport = field(
        default_factory=lambda: ZeroWidthReport(
            0, 0, 0, "", DetectionSignal.new("zero_width_stego", "ad_link", 0.0, 0.25, "")
        )
    )


# ---------------------------------------------------------------------------
# 1. Linguistic-Aware Zero-Width Steganography Detector
# ---------------------------------------------------------------------------


def detect_zero_width_stego(text: str) -> ZeroWidthReport:
    """Detects anomalous zero-width Unicode steganography while allowing valid scripts."""
    n = len(text)
    anomalous_count = 0
    allowed_linguistic_count = 0
    current_anom_run = 0
    max_anom_run = 0
    token_splits = 0
    tag_chars = 0
    cleaned: list[str] = []

    for i, ch in enumerate(text):
        if not _is_invisible_candidate(ch):
            current_anom_run = 0
            cleaned.append(ch)
            continue

        prev_ch = text[i - 1] if i > 0 else None
        next_ch = text[i + 1] if i + 1 < n else None

        # Ignore a single standard UTF-8 BOM at index 0.
        if i == 0 and ch == "\ufeff":
            allowed_linguistic_count += 1
            continue

        # Unicode Tag block (U+E0000..=U+E007F): always steganographic/hidden injection.
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            tag_chars += 1
            anomalous_count += 1
            current_anom_run += 1
            if current_anom_run > max_anom_run:
                max_anom_run = current_anom_run
            continue

        prev_is_inv = prev_ch is not None and _is_invisible_candidate(prev_ch)
        next_is_inv = next_ch is not None and _is_invisible_candidate(next_ch)
        valid_emoji_vs_zwj = (
            ch == "\ufe0f"
            and next_ch == "\u200d"
            and prev_ch is not None
            and _is_emoji_base(prev_ch)
        ) or (
            ch == "\u200d"
            and prev_ch == "\ufe0f"
            and next_ch is not None
            and _is_emoji_like(next_ch)
        )

        if not valid_emoji_vs_zwj and (prev_is_inv or next_is_inv):
            anomalous_count += 1
            current_anom_run += 1
            if current_anom_run > max_anom_run:
                max_anom_run = current_anom_run
            continue

        # Linguistic allowlist for single non-repeated invisible characters.
        if ch == "\u200c":  # ZWNJ
            allowed = (prev_ch is not None and _is_zwnj_script(prev_ch)) or (
                next_ch is not None and _is_zwnj_script(next_ch)
            )
        elif ch == "\u200d":  # ZWJ
            script_ok = (prev_ch is not None and _is_zwnj_script(prev_ch)) or (
                next_ch is not None and _is_zwnj_script(next_ch)
            )
            emoji_ok = (
                (prev_ch is not None and (_is_emoji_like(prev_ch) or prev_ch == "\ufe0f"))
                and (next_ch is not None and _is_emoji_like(next_ch))
            )
            allowed = script_ok or emoji_ok
        elif ch in ("\ufe0e", "\ufe0f"):  # Variation selectors
            allowed = prev_ch is not None and _is_emoji_base(prev_ch)
        elif ch in ("\u200e", "\u200f"):  # LRM / RLM
            rtl_context = (prev_ch is not None and _is_rtl_script(prev_ch)) or (
                next_ch is not None and _is_rtl_script(next_ch)
            )
            allowed = rtl_context and not _splits_latin_or_cjk(prev_ch, next_ch)
        elif ch == "\u200b":  # ZWSP (Thai/Lao/Khmer/Myanmar word break only)
            allowed = (
                prev_ch is not None
                and _is_zwsp_break_script(prev_ch)
                and next_ch is not None
                and _is_zwsp_break_script(next_ch)
            )
        else:
            allowed = False

        if allowed:
            allowed_linguistic_count += 1
            current_anom_run = 0
            cleaned.append(ch)
        else:
            anomalous_count += 1
            current_anom_run += 1
            if current_anom_run > max_anom_run:
                max_anom_run = current_anom_run
            if _splits_latin_or_cjk(prev_ch, next_ch):
                token_splits += 1

    if tag_chars >= 2 or max_anom_run >= 3 or token_splits >= 2 or anomalous_count >= 4:
        score = clamp(0.78 + 0.05 * min(anomalous_count, 6), 0.0, 1.0)
    elif token_splits >= 1 or max_anom_run >= 2 or anomalous_count >= 2:
        score = 0.65
    elif anomalous_count == 1:
        score = 0.35
    else:
        score = 0.0

    if anomalous_count > 0:
        detail = (
            f"anomalous_zw={anomalous_count}, token_splits={token_splits}, "
            f"max_run={max_anom_run}, allowed_linguistic={allowed_linguistic_count}"
        )
    else:
        detail = (
            f"No anomalous zero-width steganography "
            f"(allowed_linguistic={allowed_linguistic_count})"
        )

    return ZeroWidthReport(
        anomalous_count=anomalous_count,
        allowed_linguistic_count=allowed_linguistic_count,
        max_anomalous_run=max_anom_run,
        cleaned_text="".join(cleaned),
        signal=DetectionSignal.new("zero_width_stego", "ad_link", score, 0.25, detail),
    )


# ---------------------------------------------------------------------------
# 2. Full URL + Homograph + Multilingual Scam-Ad Analyzer
# ---------------------------------------------------------------------------


def analyze_url_and_ad_text(url: str, text: str) -> UrlAdReport:
    """Analyzes a URL and ad/link text for spoofing, homographs, stego, and scam lures."""
    zw_url = detect_zero_width_stego(url)
    zw_text = detect_zero_width_stego(text)

    combined_zw_anomalous = zw_url.anomalous_count + zw_text.anomalous_count
    combined_zw_allowed = zw_url.allowed_linguistic_count + zw_text.allowed_linguistic_count
    combined_zw_run = max(zw_url.max_anomalous_run, zw_text.max_anomalous_run)
    combined_zw_score = max(zw_url.signal.score, zw_text.signal.score)
    zw_detail = (
        f"anomalous_zw={combined_zw_anomalous} "
        f"(url={zw_url.anomalous_count}, text={zw_text.anomalous_count}), "
        f"max_run={combined_zw_run}"
        if combined_zw_anomalous > 0
        else f"No anomalous zero-width steganography (allowed_linguistic={combined_zw_allowed})"
    )
    zw_report = ZeroWidthReport(
        anomalous_count=combined_zw_anomalous,
        allowed_linguistic_count=combined_zw_allowed,
        max_anomalous_run=combined_zw_run,
        cleaned_text=zw_text.cleaned_text,
        signal=DetectionSignal.new("zero_width_stego", "ad_link", combined_zw_score, 0.25, zw_detail),
    )

    scheme, userinfo, host, path_query = _parse_url_parts(url)
    url_indicators: list[str] = []
    url_score = 0.0
    has_explicit_url_spoof = False

    # 1. Dangerous non-HTTP schemes.
    if scheme in ("javascript", "data"):
        has_explicit_url_spoof = True
        url_score = max(url_score, 0.95)
        url_indicators.append(f"dangerous_scheme:{scheme}")

    # 2. `@` credential-userinfo deception.
    if userinfo:
        has_explicit_url_spoof = True
        url_score = max(url_score, 0.96)
        url_indicators.append("at_userinfo_spoof")

    # 3. Zero-width characters hidden inside the URL itself.
    if zw_url.anomalous_count > 0:
        has_explicit_url_spoof = True
        url_score = max(url_score, 0.94)
        url_indicators.append("zero_width_in_url")

    # 4. Raw IPv4 / IPv6 literal host.
    if _is_raw_ip_host(host):
        has_explicit_url_spoof = True
        url_score = max(url_score, 0.90)
        url_indicators.append("raw_ip_host")

    # 5. Mixed-script Cyrillic/Greek/Latin homographs & RFC 3492 IDN Punycode (`xn--`).
    labels = [lbl for lbl in host.split(".") if lbl]
    has_punycode = False
    has_homograph = False

    for label in labels:
        if label.startswith("xn--"):
            has_punycode = True
            decoded = decode_punycode_label(label[4:])
            if decoded is not None:
                mixed, has_confusable, skel = _inspect_label_homograph(decoded)
                if mixed or has_confusable:
                    has_homograph = True
                    has_explicit_url_spoof = True
                    url_score = max(url_score, 1.0)
                    url_indicators.append(f"punycode_homograph:{label}")
                elif _matches_protected_brand_exact_or_leet(skel):
                    has_homograph = True
                    has_explicit_url_spoof = True
                    url_score = max(url_score, 0.98)
                    url_indicators.append(f"punycode_brand_spoof:{label}")
            else:
                has_explicit_url_spoof = True
                url_score = max(url_score, 0.92)
                url_indicators.append(f"malformed_punycode:{label}")
        else:
            mixed, has_confusable, skel = _inspect_label_homograph(label)
            if mixed:
                has_homograph = True
                has_explicit_url_spoof = True
                url_score = max(url_score, 1.0)
                url_indicators.append(f"mixed_script_homograph:{label}")
            elif has_confusable and _matches_protected_brand_exact_or_leet(skel):
                has_homograph = True
                has_explicit_url_spoof = True
                url_score = max(url_score, 1.0)
                url_indicators.append(f"confusable_brand_homograph:{label}")

    is_official_trusted = (
        bool(host)
        and host.isascii()
        and not has_punycode
        and not has_homograph
        and not has_explicit_url_spoof
        and _is_trusted_official_host(host)
    )

    is_url_shortener = bool(host) and _is_shortener_host(host)
    if is_url_shortener:
        url_indicators.append(f"url_shortener:{host}")
        url_score = max(url_score, 0.42)

    # 6. Deep subdomain impersonation, leet/edit-distance-1 lookalikes, browser/mail phishing,
    #    RFC 2606 `.invalid` safe phishing test domains, & suspicious TLDs.
    if not is_official_trusted and host:
        reg_domain = _registrable_domain(host)
        tld = labels[-1] if labels else ""
        suspicious_tld = tld in SUSPICIOUS_TLDS
        if suspicious_tld:
            url_indicators.append(f"suspicious_tld:.{tld}")
            url_score = max(url_score, 0.32)

        reg_label_count = len(reg_domain.split("."))
        sub_labels = labels[: len(labels) - reg_label_count] if len(labels) > reg_label_count else []
        sub_joined = ".".join(sub_labels)

        sub_impersonates_brand = bool(sub_labels) and (
            _contains_protected_brand(sub_joined)
            or "gov" in sub_labels
            or ("com" in sub_labels and "hk" in sub_labels)
        )
        if sub_impersonates_brand:
            has_explicit_url_spoof = True
            url_score = max(url_score, 0.96)
            url_indicators.append(f"deep_subdomain_impersonation:{sub_joined}")

        reg_first = reg_domain.split(".")[0] if reg_domain else ""
        leet_reg = _normalize_leet(reg_first)
        reg_spoofs_brand = (
            _contains_protected_brand(reg_first)
            or _matches_protected_brand_exact_or_leet(leet_reg)
            or _is_brand_edit_distance_1(leet_reg)
        )
        if reg_spoofs_brand:
            has_explicit_url_spoof = True
            url_score = max(url_score, 0.94)
            url_indicators.append(f"brand_lookalike_domain:{reg_domain}")

        non_tld_labels = labels[:-1] if len(labels) > 1 else labels
        has_browser_brand_token, host_phish_token_hits = _analyze_host_phishing_tokens(non_tld_labels)

        path_lc = _ascii_lower(path_query)
        has_phish_path = any(tok in path_lc for tok in PHISHING_URL_PATH_TOKENS)
        has_high_conf_phish_path = any(tok in path_lc for tok in HIGH_CONF_PHISHING_URL_PATHS)
        has_oauth_marker = (
            "oauth" in path_lc
            or "authorize" in path_lc
            or "openid" in path_lc
            or "redirect_uri=" in path_lc
            or "client_id=" in path_lc
            or "servicelogin" in path_lc
            or "sso/login" in path_lc
        )
        path_impersonates_official = (
            "accounts.google" in path_lc
            or "mail.google" in path_lc
            or "outlook.live" in path_lc
            or "appleid.apple" in path_lc
            or "login.microsoftonline" in path_lc
            or "gov.hk" in path_lc
            or "hsbc.com.hk" in path_lc
            or _contains_protected_brand(path_lc)
        )

        browser_brand_phish = has_browser_brand_token and (
            host_phish_token_hits >= 1
            or (
                suspicious_tld
                and (
                    has_phish_path
                    or has_high_conf_phish_path
                    or has_oauth_marker
                    or "download" in path_lc
                    or "install" in path_lc
                    or "update" in path_lc
                    or "claim" in path_lc
                )
            )
        )
        if browser_brand_phish:
            has_explicit_url_spoof = True
            url_score = max(url_score, 0.94)
            url_indicators.append(f"browser_brand_phishing:{reg_domain}")

        if has_punycode and (
            suspicious_tld
            or has_phish_path
            or has_high_conf_phish_path
            or has_oauth_marker
            or host_phish_token_hits >= 2
            or _contains_protected_brand(path_query)
        ):
            has_explicit_url_spoof = True
            url_score = max(url_score, 0.95)
            url_indicators.append("punycode_suspicious_context")

        if (
            (has_oauth_marker and (path_impersonates_official or suspicious_tld or has_phish_path))
            or "accounts.google" in path_lc
            or "mail.google" in path_lc
            or "outlook.live" in path_lc
            or "appleid.apple" in path_lc
            or "login.microsoftonline" in path_lc
        ):
            has_explicit_url_spoof = True
            url_score = max(url_score, 0.95)
            url_indicators.append("fake_oauth_login_url")
        elif has_high_conf_phish_path:
            url_score = max(url_score, 0.84)
            url_indicators.append("credential_phishing_path")

        if suspicious_tld and host_phish_token_hits >= 2:
            url_score = max(url_score, 0.86)
            url_indicators.append("suspicious_tld_phish_host")

        if len(labels) >= 4 and (suspicious_tld or has_phish_path):
            url_score = max(url_score, 0.76)
            url_indicators.append("deep_subdomain_phish_structure")
        elif suspicious_tld and has_phish_path:
            url_score = max(url_score, 0.86 if tld == "invalid" else 0.78)
            url_indicators.append("suspicious_tld_with_phish_path")
        elif has_phish_path and path_impersonates_official:
            has_explicit_url_spoof = True
            url_score = max(url_score, 0.90)
            url_indicators.append("brand_phishing_path")

    # 7. Multilingual HK + Global Scam-Ad, Credential Phishing, & Email Spoofing Analysis.
    clean_lc = zw_text.cleaned_text.lower()
    has_educational_advisory = any(pat in clean_lc for pat in EDUCATIONAL_ADVISORY_PHRASES)

    text_indicators: list[str] = []
    financial_hits = 0
    coercion_hits = 0
    phishing_hits = 0
    celeb_hits = 0

    email_spoof_indicators = _detect_email_spoof_markers(zw_text.cleaned_text)
    has_email_spoof = bool(email_spoof_indicators)
    for ind in email_spoof_indicators:
        if len(text_indicators) < 10:
            text_indicators.append(ind)

    for kw in PHISHING_CREDENTIAL_PHRASES:
        if kw in clean_lc:
            phishing_hits += 1
            if len(text_indicators) < 10:
                text_indicators.append(f"phishing_cred:{kw}")
    for kw in FINANCIAL_LURE_PHRASES:
        if kw in clean_lc:
            financial_hits += 1
            if len(text_indicators) < 10:
                text_indicators.append(f"financial_lure:{kw}")
    for kw in COERCION_IMPERSONATION_PHRASES:
        if kw in clean_lc:
            coercion_hits += 1
            if len(text_indicators) < 10:
                text_indicators.append(f"coercion:{kw}")
    for kw in CELEBRITY_DEEPFAKE_LURES:
        if kw in clean_lc:
            celeb_hits += 1
            if len(text_indicators) < 10:
                text_indicators.append(f"celeb_lure:{kw}")

    text_homograph = False
    for tok in zw_text.cleaned_text.split():
        stripped = _trim_non_alnum(tok)
        if len(stripped) >= 3:
            mixed, _, _ = _inspect_label_homograph(stripped)
            if mixed:
                text_homograph = True
                text_indicators.append("mixed_script_text_homograph")
                break

    raw_text_score = 0.0
    combined_lure_hits = financial_hits + coercion_hits + phishing_hits
    if has_email_spoof:
        raw_text_score = max(raw_text_score, 0.92)
    if (
        phishing_hits >= 2
        or financial_hits >= 2
        or coercion_hits >= 2
        or (phishing_hits >= 1 and (coercion_hits >= 1 or financial_hits >= 1))
        or (financial_hits >= 1 and coercion_hits >= 1)
    ):
        raw_text_score = max(raw_text_score, 0.86)
    elif combined_lure_hits >= 1 and celeb_hits >= 1:
        raw_text_score = max(raw_text_score, 0.88)
    elif phishing_hits == 1 or financial_hits == 1 or coercion_hits == 1:
        raw_text_score = max(raw_text_score, 0.56)
    elif celeb_hits >= 1:
        raw_text_score = max(raw_text_score, 0.30)
    if combined_lure_hits + celeb_hits >= 3:
        raw_text_score = max(raw_text_score, 0.94)
    if text_homograph:
        raw_text_score = max(raw_text_score, 0.82)

    shortener_phish = (
        is_url_shortener
        and not has_educational_advisory
        and (phishing_hits >= 1 or financial_hits >= 1 or coercion_hits >= 1)
    )
    if shortener_phish:
        url_score = max(url_score, 0.90)
        url_indicators.append("shortener_with_phishing_lure")

    if (
        not is_official_trusted
        and not has_educational_advisory
        and any(tok in _ascii_lower(path_query) for tok in PHISHING_URL_PATH_TOKENS)
        and (phishing_hits >= 1 or coercion_hits >= 1)
    ):
        url_score = max(url_score, 0.86)
        if not any("phish" in s for s in url_indicators):
            url_indicators.append("phishing_path_with_credential_lure")

    # Hard-negative guard: suppress text lure score for official domains & anti-scam advisories.
    if (
        not has_explicit_url_spoof
        and not has_email_spoof
        and (is_official_trusted or has_educational_advisory)
        and not text_homograph
        and combined_zw_anomalous == 0
    ):
        effective_text_score = raw_text_score * 0.12
    else:
        effective_text_score = raw_text_score

    effective_url_score = 0.0 if is_official_trusted else linear_ramp(url_score, 0.0, 1.0)

    is_phishing_scam = (
        has_explicit_url_spoof
        or has_email_spoof
        or shortener_phish
        or effective_url_score >= 0.72
        or (
            not is_official_trusted
            and not has_educational_advisory
            and (effective_text_score >= 0.75 or (phishing_hits >= 1 and effective_url_score >= 0.32))
        )
    )

    if is_official_trusted:
        url_detail = f"Verified official trusted domain ({host})"
    elif not url_indicators:
        url_detail = f"No URL spoofing indicators ({host})"
    else:
        url_detail = f"URL indicators: {', '.join(url_indicators)}"

    if has_educational_advisory and not has_explicit_url_spoof and not has_email_spoof:
        text_detail = "Educational anti-scam advisory phrasing detected (hard-negative guard active)"
    elif not text_indicators:
        text_detail = "No scam-ad or phishing lure phrases detected"
    else:
        text_detail = f"Scam/phishing text indicators: {', '.join(text_indicators)}"

    return UrlAdReport(
        normalized_host=host,
        is_official_trusted=is_official_trusted,
        has_explicit_url_spoof=has_explicit_url_spoof,
        has_educational_advisory=has_educational_advisory,
        is_url_shortener=is_url_shortener,
        has_email_spoof=has_email_spoof,
        is_phishing_scam=is_phishing_scam,
        matched_url_indicators=url_indicators,
        matched_text_indicators=text_indicators,
        url_signal=DetectionSignal.new(
            "url_homograph_spoof", "ad_link", effective_url_score, 0.45, url_detail
        ),
        text_signal=DetectionSignal.new(
            "multilingual_scam_ad_text", "ad_link", effective_text_score, 0.30, text_detail
        ),
        zero_width=zw_report,
    )


# ---------------------------------------------------------------------------
# Pure-Python RFC 3492 Punycode Decoder (suffix after `xn--`)
# ---------------------------------------------------------------------------


def decode_punycode_label(encoded: str) -> str | None:
    """Pure-Python RFC 3492 Punycode bootstring decoder for the suffix after `xn--`."""
    base = 36
    tmin = 1
    tmax = 26
    skew = 38
    damp = 700
    bias = 72
    n = 128

    raw = encoded.encode("utf-8", errors="ignore")
    if not raw or len(raw) > 255:
        return None
    if len(raw) != len(encoded):
        return None

    output: list[str] = []
    delim = raw.rfind(b"-")
    if delim != -1:
        for b in raw[:delim]:
            if b >= 128:
                return None
            output.append(chr(b))
        idx = delim + 1
    else:
        idx = 0

    i = 0
    while idx < len(raw):
        oldi = i
        w = 1
        k = base
        while True:
            if idx >= len(raw):
                return None
            digit = _punycode_digit(raw[idx])
            if digit is None:
                return None
            idx += 1
            i += digit * w
            if i > 0xFFFFFFFF:
                return None
            if k <= bias:
                t = tmin
            elif k >= bias + tmax:
                t = tmax
            else:
                t = k - bias
            if digit < t:
                break
            w *= base - t
            if w > 0xFFFFFFFF:
                return None
            k += base

        out_len = len(output) + 1
        bias = _punycode_adapt(i - oldi, out_len, oldi == 0, base, tmin, tmax, skew, damp)
        n += i // out_len
        if n > 0x10FFFF or (0xD800 <= n <= 0xDFFF):
            return None
        i %= out_len
        output.insert(i, chr(n))
        i += 1

    return "".join(output)


def _punycode_digit(b: int) -> int | None:
    if 97 <= b <= 122:  # 'a'..'z'
        return b - 97
    if 65 <= b <= 90:  # 'A'..'Z'
        return b - 65
    if 48 <= b <= 57:  # '0'..'9'
        return b - 48 + 26
    return None


def _punycode_adapt(
    delta: int,
    num_points: int,
    first_time: bool,
    base: int,
    tmin: int,
    tmax: int,
    skew: int,
    damp: int,
) -> int:
    delta = (delta // damp) if first_time else (delta >> 1)
    delta += delta // num_points
    k = 0
    while delta > ((base - tmin) * tmax) // 2:
        delta //= base - tmin
        k += base
    return k + (((base - tmin + 1) * delta) // (delta + skew))


# ---------------------------------------------------------------------------
# Script, URL, Homograph & Brand Helpers
# ---------------------------------------------------------------------------


def _is_invisible_candidate(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x200B <= cp <= 0x200F)
        or (0x2060 <= cp <= 0x2064)
        or cp == 0xFEFF
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0000 <= cp <= 0xE007F)
        or (0xE0100 <= cp <= 0xE01EF)
    )


def _is_zwnj_script(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x0600 <= cp <= 0x06FF)
        or (0x0750 <= cp <= 0x077F)
        or (0x08A0 <= cp <= 0x08FF)
        or (0xFB50 <= cp <= 0xFDFF)
        or (0xFE70 <= cp <= 0xFEFE)
        or (0x0900 <= cp <= 0x0D7F)
        or (0x0D80 <= cp <= 0x0DFF)
        or (0x1000 <= cp <= 0x109F)
        or (0x1780 <= cp <= 0x17FF)
    )


def _is_rtl_script(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x0590 <= cp <= 0x05FF)
        or (0x0600 <= cp <= 0x06FF)
        or (0x0700 <= cp <= 0x07BF)
        or (0x08A0 <= cp <= 0x08FF)
        or (0xFB1D <= cp <= 0xFDFF)
        or (0xFE70 <= cp <= 0xFEFE)
    )


def _is_zwsp_break_script(ch: str) -> bool:
    cp = ord(ch)
    return (0x0E00 <= cp <= 0x0EFF) or (0x1000 <= cp <= 0x109F) or (0x1780 <= cp <= 0x17FF)


def _is_emoji_base(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x1F000 <= cp <= 0x1FAFF)
        or (0x2600 <= cp <= 0x27BF)
        or (0x2300 <= cp <= 0x23FF)
        or (0x2B00 <= cp <= 0x2BFF)
        or cp in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299)
    )


def _is_emoji_like(ch: str) -> bool:
    cp = ord(ch)
    return (
        _is_emoji_base(ch)
        or (0x1F3FB <= cp <= 0x1F3FF)
        or (0x1F1E6 <= cp <= 0x1F1FF)
        or cp in (0x2640, 0x2642, 0x2695)
    )


def _is_latin_or_digit(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x30 <= cp <= 0x39)
        or (0x41 <= cp <= 0x5A)
        or (0x61 <= cp <= 0x7A)
        or (0x00C0 <= cp <= 0x024F)
    )


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x4E00 <= cp <= 0x9FFF)
        or (0x3400 <= cp <= 0x4DBF)
        or (0x3040 <= cp <= 0x30FF)
        or (0xAC00 <= cp <= 0xD7AF)
    )


def _splits_latin_or_cjk(prev_ch: str | None, next_ch: str | None) -> bool:
    if prev_ch is None or next_ch is None:
        return False
    return (_is_latin_or_digit(prev_ch) and _is_latin_or_digit(next_ch)) or (
        _is_cjk(prev_ch) and _is_cjk(next_ch)
    )


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _trim_non_alnum(tok: str) -> str:
    start = 0
    end = len(tok)
    while start < end and not tok[start].isalnum():
        start += 1
    while end > start and not tok[end - 1].isalnum():
        end -= 1
    return tok[start:end]


def _parse_url_parts(raw: str) -> tuple[str, str | None, str, str]:
    trimmed = raw.strip()
    if not trimmed:
        return ("", None, "", "")

    scheme_sep = trimmed.find("://")
    if scheme_sep != -1:
        scheme = _ascii_lower(trimmed[:scheme_sep])
        after_scheme = trimmed[scheme_sep + 3 :]
    else:
        colon = trimmed.find(":")
        if colon != -1:
            prefix = _ascii_lower(trimmed[:colon])
            if prefix in ("javascript", "data", "mailto", "tel"):
                return (prefix, None, "", trimmed[colon + 1 :])
        scheme = ""
        after_scheme = trimmed

    auth_end = len(after_scheme)
    for sep in ("/", "?", "#"):
        idx = after_scheme.find(sep)
        if idx != -1 and idx < auth_end:
            auth_end = idx
    authority = after_scheme[:auth_end]
    path_query = after_scheme[auth_end:]

    at_idx = authority.rfind("@")
    if at_idx != -1:
        userinfo: str | None = authority[:at_idx]
        host_port = authority[at_idx + 1 :]
    else:
        userinfo = None
        host_port = authority

    if host_port.startswith("["):
        stripped = host_port[1:]
        host_raw = stripped.split("]", 1)[0]
    else:
        colon = host_port.rfind(":")
        if colon != -1 and host_port[colon + 1 :].isascii() and host_port[colon + 1 :].isdigit():
            host_raw = host_port[:colon]
        else:
            host_raw = host_port

    host = "".join(
        ch.lower()
        for ch in host_raw.rstrip(".")
        if not _is_invisible_candidate(ch)
    )
    return (scheme, userinfo, host, path_query)


def _is_raw_ip_host(host: str) -> bool:
    if not host:
        return False
    if ":" in host and all(c in "0123456789abcdefABCDEF:" for c in host):
        return True
    parts = host.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p or len(p) > 3 or not (p.isascii() and p.isdigit()):
            return False
        if int(p) > 255:
            return False
    return True


_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic confusables
    "а": "a", "ӑ": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "ё": "e", "є": "e",
    "һ": "h", "і": "i", "ї": "i", "ӏ": "i", "ј": "j", "к": "k", "қ": "k", "м": "m",
    "о": "o", "ө": "o", "р": "p", "ѕ": "s", "т": "t", "у": "y", "х": "x",
    # Greek confusables
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x",
    # Latin lookalikes
    "ı": "i", "ℓ": "l",
}


def _confusable_to_latin(ch: str) -> str | None:
    mapped = _CONFUSABLE_MAP.get(ch)
    if mapped is not None:
        return mapped
    cp = ord(ch)
    if 0xFF41 <= cp <= 0xFF5A:  # Fullwidth 'ａ'..'ｚ'
        return chr(ord("a") + (cp - 0xFF41))
    if 0xFF10 <= cp <= 0xFF19:  # Fullwidth '０'..'９'
        return chr(ord("0") + (cp - 0xFF10))
    return None


def _inspect_label_homograph(label: str) -> tuple[bool, bool, str]:
    has_latin = False
    has_cyrillic = False
    has_greek = False
    has_confusable = False
    skeleton: list[str] = []

    for ch in label:
        lc_str = ch.lower()
        lower = lc_str[0] if lc_str else ch
        cp = ord(lower)
        if 0x61 <= cp <= 0x7A:
            has_latin = True
            skeleton.append(lower)
        elif (0x0400 <= cp <= 0x04FF) or (0x0500 <= cp <= 0x052F):
            has_cyrillic = True
            mapped = _confusable_to_latin(lower)
            if mapped is not None:
                has_confusable = True
                skeleton.append(mapped)
            else:
                skeleton.append(lower)
        elif 0x0370 <= cp <= 0x03FF:
            has_greek = True
            mapped = _confusable_to_latin(lower)
            if mapped is not None:
                has_confusable = True
                skeleton.append(mapped)
            else:
                skeleton.append(lower)
        else:
            mapped = _confusable_to_latin(lower)
            if mapped is not None:
                has_confusable = True
                skeleton.append(mapped)
            else:
                skeleton.append(lower)

    mixed_script = (has_latin and (has_cyrillic or has_greek)) or (has_cyrillic and has_greek)
    return (mixed_script, has_confusable, "".join(skeleton))


def _normalize_leet(s: str) -> str:
    trans = {"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a"}
    out = "".join(trans.get(ch, ch) for ch in s)
    return out.replace("rn", "m").replace("vv", "w")


def _is_trusted_official_host(host: str) -> bool:
    for domain in OFFICIAL_TRUSTED_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return True
    return False


def _is_consumer_freemail_domain(host: str) -> bool:
    for domain in CONSUMER_FREEMAIL_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return True
    return False


def _is_shortener_host(host: str) -> bool:
    for s in URL_SHORTENERS:
        if host == s or host.endswith("." + s):
            return True
    return False


def _registrable_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last2 = f"{parts[-2]}.{parts[-1]}"
    if last2 in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return f"{parts[-3]}.{last2}"
    return last2


def _contains_protected_brand(text: str) -> bool:
    lc = _ascii_lower(text)
    leet = _normalize_leet(lc)
    return any(brand in lc or brand in leet for brand in PROTECTED_BRANDS)


def _matches_protected_brand_exact_or_leet(label: str) -> bool:
    norm = _normalize_leet(_ascii_lower(label))
    norm_i = norm.replace("l", "i")
    for brand in PROTECTED_BRANDS:
        if norm == brand or norm_i == brand.replace("l", "i"):
            return True
    return False


def _is_brand_edit_distance_1(label: str) -> bool:
    if len(label) < 4 or len(label) > 16 or not label.isascii():
        return False
    for brand in PROTECTED_BRANDS:
        if len(brand) >= 4 and _edit_distance_le_1(label, brand):
            return True
    return False


def _edit_distance_le_1(a: str, b: str) -> bool:
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) <= 1
    short, long_s = (a, b) if len(a) < len(b) else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long_s):
        if short[i] == long_s[j]:
            i += 1
            j += 1
        elif skipped:
            return False
        else:
            skipped = True
            j += 1
    return True


def _analyze_host_phishing_tokens(non_tld_labels: list[str]) -> tuple[bool, int]:
    has_browser_brand = False
    matched_action_tokens: set[str] = set()
    for label in non_tld_labels:
        for part in label.replace("_", "-").split("-"):
            if not part:
                continue
            lc = _ascii_lower(part)
            leet = _normalize_leet(lc)
            if lc in BROWSER_SEARCH_BRAND_TOKENS or leet in BROWSER_SEARCH_BRAND_TOKENS:
                has_browser_brand = True
            if lc in HOST_PHISHING_ACTION_TOKENS:
                matched_action_tokens.add(lc)
            if leet in HOST_PHISHING_ACTION_TOKENS:
                matched_action_tokens.add(leet)
    return (has_browser_brand, len(matched_action_tokens))


def _detect_email_spoof_markers(text: str) -> list[str]:
    """Detects email reply-to mismatch, display-name brand spoofing, and SPF/DKIM/DMARC failures."""
    indicators: list[str] = []
    lc = text.lower()

    if "spf=fail" in lc or "dkim=fail" in lc or "dmarc=fail" in lc:
        indicators.append("email_auth_fail")

    from_domain = _extract_header_email_domain(lc, "from:")
    reply_to_domain = _extract_header_email_domain(lc, "reply-to:")
    if reply_to_domain is not None:
        if from_domain is not None:
            if _registrable_domain(reply_to_domain) != _registrable_domain(from_domain):
                indicators.append(f"email_reply_to_mismatch:{from_domain}->{reply_to_domain}")
        else:
            rt_tld = reply_to_domain.rsplit(".", 1)[-1] if "." in reply_to_domain else reply_to_domain
            if (
                rt_tld in SUSPICIOUS_TLDS
                or not _is_trusted_official_host(reply_to_domain)
                or _is_consumer_freemail_domain(reply_to_domain)
            ) and (
                _contains_protected_brand(lc)
                or "bank" in lc
                or "tax" in lc
                or "customs" in lc
                or "support" in lc
            ):
                indicators.append(f"email_reply_to_spoof:{reply_to_domain}")

    search_from = 0
    while True:
        lt = text.find("<", search_from)
        if lt == -1:
            break
        gt = text.find(">", lt + 1)
        if gt == -1:
            break
        inside = text[lt + 1 : gt].strip()
        at_pos = inside.rfind("@")
        if at_pos != -1:
            dom = _ascii_lower(inside[at_pos + 1 :].strip().rstrip("."))
            if "." in dom and " " not in dom:
                nl_pos = text.rfind("\n", 0, lt)
                prefix_start = (nl_pos + 1) if nl_pos != -1 else max(0, lt - 96)
                display_lc = _ascii_lower(text[prefix_start:lt])
                claims_brand = (
                    _contains_protected_brand(display_lc)
                    or "security team" in display_lc
                    or "bank alert" in display_lc
                    or "tax office" in display_lc
                    or "inland revenue" in display_lc
                    or "customs" in display_lc
                    or "apple support" in display_lc
                    or "google security" in display_lc
                    or "gmail security" in display_lc
                    or "gmail team" in display_lc
                    or "outlook security" in display_lc
                    or "outlook team" in display_lc
                    or "microsoft security" in display_lc
                    or "microsoft account" in display_lc
                    or "account security" in display_lc
                    or "billing team" in display_lc
                    or "mail administrator" in display_lc
                    or "email support" in display_lc
                )
                if claims_brand and (
                    not _is_trusted_official_host(dom) or _is_consumer_freemail_domain(dom)
                ):
                    indicators.append(f"email_display_name_spoof:{dom}")
                    break
        search_from = gt + 1

    return indicators


def _extract_header_email_domain(lc: str, header_key: str) -> str | None:
    pos = lc.find(header_key)
    if pos == -1:
        return None
    rest = lc[pos + len(header_key) :]
    line = rest.split("\n", 1)[0]
    at_pos = line.find("@")
    if at_pos == -1:
        return None
    after_at = line[at_pos + 1 :]
    chars: list[str] = []
    for c in after_at:
        if (c.isascii() and c.isalnum()) or c in (".", "-"):
            chars.append(c)
        else:
            break
    dom = "".join(chars).rstrip(".")
    return dom if "." in dom else None


# ---------------------------------------------------------------------------
# Canonical 100% Offline Domain, Brand & Multilingual Knowledge Bases
# ---------------------------------------------------------------------------

OFFICIAL_TRUSTED_DOMAINS: tuple[str, ...] = (
    # Hong Kong government, police, financial regulators & banks
    "gov.hk", "cyberdefender.hk", "hsbc.com.hk", "hsbc.com", "bochk.com",
    "hangseng.com", "sc.com", "dbs.com.hk", "dbs.com", "hkbea.com",
    "citibank.com.hk", "octopus.com.hk", "hkex.com.hk", "sfc.hk",
    "hongkongpost.hk", "sf-express.com",
    # Major tech, email, browser, search, platform, & payment official domains
    "google.com", "google.com.hk", "gmail.com", "apple.com", "icloud.com",
    "microsoft.com", "live.com", "outlook.com", "office.com", "office365.com",
    "microsoftonline.com", "bing.com", "msn.com", "youtube.com",
    "instagram.com", "paypal.com", "amazon.com", "whatsapp.com",
    # Major news & public broadcasters (HK & global)
    "scmp.com", "bbc.com", "bbc.co.uk", "reuters.com", "apnews.com",
    "theguardian.com", "nytimes.com", "rthk.hk", "mingpao.com", "hkej.com",
    # Global government & anti-scam agencies
    "gov.uk", "ftc.gov", "usa.gov", "fbi.gov", "cisa.gov", "police.gov.sg",
    "scamalert.sg", "scamwatch.gov.au", "who.int", "wikipedia.org",
)

CONSUMER_FREEMAIL_DOMAINS: tuple[str, ...] = (
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "me.com", "proton.me", "protonmail.com",
    "qq.com", "163.com", "aol.com",
)

MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {
        "com.hk", "gov.hk", "org.hk", "edu.hk", "net.hk",
        "co.uk", "gov.uk", "org.uk", "com.sg", "gov.sg",
        "com.au", "gov.au", "co.jp", "com.cn", "com.tw",
    }
)

URL_SHORTENERS: tuple[str, ...] = (
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "s.id", "t.ly", "v.gd",
    "url.cn", "dwz.cn", "tiny.cc", "short.gy", "bit.do", "clk.im", "lnkd.in",
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "xyz", "top", "click", "loan", "buzz", "gq", "tk", "ml", "ga", "cf",
        "pw", "cc", "icu", "vip", "work", "cam", "rest", "monster", "cfd",
        "sbs", "cyou", "bid", "win", "xin", "invalid",
    }
)

PROTECTED_BRANDS: tuple[str, ...] = (
    "hsbc", "bochk", "hangseng", "stanchart", "standardchartered",
    "hkma", "govhk", "govuk", "mygov", "police", "immd", "immigration",
    "customs", "inlandrevenue", "octopus", "payme", "alipayhk",
    "sf-express", "sfexpress", "hongkongpost", "hkpost", "dhl-express",
    "dhlexpress", "royalmail", "singpost", "alipay", "wechat", "paypal",
    "apple", "appleid", "applemail", "icloud", "icloudmail",
    "google", "googlechrome", "gmail", "youtube", "instagram",
    "facebook", "microsoft", "microsoftonline", "microsoftedge", "msedge",
    "office365", "outlook", "outlookmail", "bingrewards",
    "amazon", "whatsapp", "citibank", "barclays", "chase",
    "binance", "coinbase", "hmrc", "usps", "fedex",
)

BROWSER_SEARCH_BRAND_TOKENS: frozenset[str] = frozenset(
    {"chrome", "msedge", "edge", "bing", "safari", "webmail"}
)

HOST_PHISHING_ACTION_TOKENS: frozenset[str] = frozenset(
    {
        "verify", "verification", "login", "signin", "oauth", "sso",
        "secure", "security", "account", "accounts", "bank", "banking",
        "alert", "update", "patch", "install", "download", "unlock",
        "suspend", "suspended", "confirm", "reconfirm", "password", "passwd",
        "otp", "kyc", "fps", "pay", "payment", "billing", "card",
        "customs", "parcel", "tax", "refund", "rebate", "mailbox", "quota",
        "reward", "rewards", "bonus", "claim", "prize", "support", "helpdesk",
        "browser", "extension", "webstore", "defender", "warning",
        "critical", "urgent", "recover", "recovery", "appeal", "badge",
    }
)

PHISHING_URL_PATH_TOKENS: tuple[str, ...] = (
    "verify", "login", "signin", "sign-in", "kyc", "otp", "unlock", "suspend",
    "claim-reward", "fps", "oauth", "authorize", "billing", "reconfirm",
    "webscr", "myaccount", "appleid", "password-reset", "reset-password",
    "update-card", "pay-card", "pay_card", "pay-fee", "pay_fee",
    "pay-customs", "pay_customs", "verify-account", "verify_account",
    "account-verify", "account_verify", "verify-login", "verify_login",
    "card-verify", "card_verify", "billing-update", "billing_update",
    "webmail", "mailbox", "owa/auth", "email-verify", "mail-verify",
    "chrome-update", "edge-update", "browser-update", "bing-rewards",
    "bank-update", "bank_update", "parcel-customs",
    "parcel_customs", "tax-refund", "tax_refund", "account-suspended",
    "account_suspended", "copyright-appeal", "blue-badge", "studio-verify",
)

HIGH_CONF_PHISHING_URL_PATHS: tuple[str, ...] = (
    "account-suspended", "account_suspended", "bank-update", "bank_update",
    "parcel-customs", "parcel_customs", "tax-refund", "tax_refund",
    "icloud-login", "appleid-verify", "password-reset", "reset-password",
    "update-card", "pay-card", "pay_card", "pay-customs", "pay_customs",
    "verify-account", "verify_account", "verify-login", "verify_login",
    "billing-update", "billing_update", "card-verify", "card_verify",
    "mailbox-verify", "email-verify", "owa/auth",
    "chrome-update", "edge-update", "browser-update",
    "confirm-identity", "copyright-appeal", "blue-badge",
    "studio-verify", "oauth2/authorize", "servicelogin",
)

PHISHING_CREDENTIAL_PHRASES: tuple[str, ...] = (
    # English (Browser, Gmail/Outlook/Apple Mail, Chrome/Edge/Bing, YouTube, Instagram phishing)
    "verify your login", "confirm your password", "reset your password",
    "update your billing", "update bank details", "bank update",
    "account will be closed", "unusual sign-in", "unauthorized login",
    "sign in to verify", "oauth consent", "tax refund", "claim your tax refund",
    "hmrc refund", "irs refund", "ird tax refund", "parcel customs",
    "customs clearance fee", "redelivery fee", "package could not be delivered",
    "incomplete address", "blue badge verification", "copyright violation appeal",
    "channel will be terminated", "youtube partner verification",
    "apple id locked", "apple id suspended", "apple mail verification",
    "icloud storage full", "icloud mail suspended", "google security alert",
    "gmail storage full", "gmail security alert", "gmail account suspended",
    "mailbox quota exceeded", "mailbox is full", "email quota exceeded",
    "release held messages", "outlook mailbox full", "outlook security alert",
    "outlook account suspended", "microsoft 365 password", "office 365 password",
    "keep same password", "verify your outlook",
    "chrome security update", "chrome critical update", "update google chrome immediately",
    "edge critical update", "microsoft edge security alert", "bing rewards claim",
    "enter your card details", "verify credit card", "re-verify your account",
    # Traditional & Simplified Chinese
    "稅務退款", "退稅領取", "海關清關費", "快遞無法派送", "地址不完整",
    "重設密碼", "更新銀行資料", "帳號將被停用", "異常登入", "授權登入",
    "版權違規申訴", "藍剔認證", "郵箱已滿", "信箱已滿", "郵箱容量已滿",
    "瀏覽器緊急更新", "驗證電郵帳號",
    "税务退款", "退税领取", "海关清关费",
    "快递无法派送", "重设密码", "更新银行资料", "异常登录",
    "邮箱已满", "邮箱容量已满", "浏览器紧急更新", "验证邮箱账号",
)

FINANCIAL_LURE_PHRASES: tuple[str, ...] = (
    "guaranteed profit", "guaranteed return", "100% profit", "double your money",
    "insider stock", "vip trading group", "free crypto", "claim your reward",
    "claim your prize", "exclusive investment", "ai trading bot",
    "passive income daily", "instant cash bonus", "claim subsidy",
    "government handout", "secret investment", "crypto giveaway",
    "保證回報", "穩賺不賠", "內幕貼士", "內幕消息", "必賺", "免費領取",
    "高息理財", "免費派錢", "領取津貼", "消費券補領", "投資群組", "名師帶盤",
    "翻倍獲利", "人工智能炒股", "ai自動賺錢", "轉數快領取", "立即過數", "高回報投資",
    "保证回报", "稳赚不赔", "内幕消息", "免费领取", "高息理财", "投资群组",
    "翻倍获利", "立即转账", "领取补贴",
    "ganancia garantizada", "dinero gratis", "duplica tu dinero",
    "reclama tu premio", "inversión exclusiva",
    "ربح مضمون", "اربح المال", "جائزة مجانية", "استثمار مضمون",
    "गारंटीड रिटर्न", "मुफ्त इनाम", "पैसे दोगुने",
    "必ず儲かる", "特別投資グループ", "無料配布", "当選しました",
    "원금 보장", "무료 지급", "고수익 투자",
    "gain garanti", "réclamez votre prix", "investissement garanti",
    "keuntungan terjamin", "tuntut hadiah", "pelaburan dijamin",
)

COERCION_IMPERSONATION_PHRASES: tuple[str, ...] = (
    "account suspended", "account frozen", "verify immediately",
    "verify your account now", "within 24 hours", "arrest warrant",
    "legal action", "final warning", "click below to verify",
    "confirm your otp", "enter your otp", "update kyc now", "parcel held",
    "customs fee", "unpaid toll", "bank security alert",
    "action required immediately", "urgent verification",
    "帳戶凍結", "戶口凍結", "帳號停用", "立即驗證", "24小時內", "香港警務處",
    "入境處通知", "入境處", "海關通知", "法庭傳票", "通緝令", "順豐速運",
    "包裹滯留", "補交關稅", "欠繳隧道費", "轉數快異常", "轉數快", "銀行保安提示",
    "點擊驗證", "輸入一次性密碼", "身份核實", "限時處理", "帳戶異常",
    "账户冻结", "立即验证", "24小时内", "公安机关", "通缉令", "快递滞留",
    "补交关税", "点击验证", "银行安全警报", "限时处理",
    "cuenta suspendida", "verifica tu cuenta ahora",
    "تم تعليق حسابك", "تحقق من حسابك",
    "खाता ब्लॉक", "तुरंत वेरिफाई",
    "口座が凍結", "今すぐ確認",
    "계정이 정지", "즉시 확인", "긴급 본인인증",
    "compte suspendu", "vérifiez votre compte",
    "akaun digantung", "sahkan akaun segera",
)

CELEBRITY_DEEPFAKE_LURES: tuple[str, ...] = (
    "elon musk", "warren buffett", "li ka-shing", "banks hate this",
    "secret loophole", "live giveaway", "李嘉誠", "馬雲", "明星推薦",
    "銀行不想你知道", "內部漏洞",
)

EDUCATIONAL_ADVISORY_PHRASES: tuple[str, ...] = (
    "watch out for scams", "beware of scams", "beware of fake", "anti-scam",
    "antiscam", "scam alert advisory", "scam prevention", "how to spot a scam",
    "how to recognize", "protect yourself from", "fraud awareness",
    "consumer alert", "police warn", "police advisory", "authorities warn",
    "do not click suspicious", "never share your otp", "report a scam",
    "scameter", "security advisory",
    "防騙視伏器", "防騙易", "提防假冒", "提防騙案", "防範詐騙", "反詐騙",
    "警方提醒", "警方呼籲", "金管局提醒", "切勿點擊", "切勿透露驗證碼",
    "慎防受騙", "防骗指南", "谨防诈骗", "防范电信诈骗",
    "cuidado con las estafas", "احذر من الاحتيال", "धोखाधड़ी से सावधान",
    "詐欺にご注意", "사기 주의", "attention aux arnaques",
    "berhati-hati dengan penipuan",
)
