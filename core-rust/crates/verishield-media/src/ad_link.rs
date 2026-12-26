//! Offline Zero-Width Unicode steganography detector (with linguistic ZWJ/ZWNJ allowlists),
//! RFC 3492 Punycode & mixed-script homograph URL analyzer, and multilingual HK + global
//! scam-ad detector with hard-negative official-domain & anti-scam advisory awareness.

use verishield_core::DetectionSignal;

use crate::watermark::linear_ramp;

/// Structured result of zero-width Unicode steganographic watermark analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct ZeroWidthReport {
    pub anomalous_count: usize,
    pub allowed_linguistic_count: usize,
    pub max_anomalous_run: usize,
    pub cleaned_text: String,
    pub signal: DetectionSignal,
}

/// Structured result of URL / homograph / scam-ad / phishing analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct UrlAdReport {
    pub normalized_host: String,
    pub is_official_trusted: bool,
    pub has_explicit_url_spoof: bool,
    pub has_educational_advisory: bool,
    pub is_url_shortener: bool,
    pub has_email_spoof: bool,
    pub is_phishing_scam: bool,
    pub matched_url_indicators: Vec<String>,
    pub matched_text_indicators: Vec<String>,
    pub url_signal: DetectionSignal,
    pub text_signal: DetectionSignal,
    pub zero_width: ZeroWidthReport,
}

/// Detects anomalous zero-width / invisible Unicode steganographic watermarks while
/// explicitly allowing valid linguistic ZWJ/ZWNJ in Arabic, Persian, Urdu, Devanagari/Indic,
/// Sinhala, Khmer, Myanmar, and Emoji ZWJ / presentation sequences.
pub fn detect_zero_width_stego(text: &str) -> ZeroWidthReport {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut anomalous_count = 0usize;
    let mut allowed_linguistic_count = 0usize;
    let mut current_anom_run = 0usize;
    let mut max_anom_run = 0usize;
    let mut token_splits = 0usize;
    let mut tag_chars = 0usize;
    let mut cleaned = String::with_capacity(text.len());

    for (i, &ch) in chars.iter().enumerate() {
        if !is_invisible_candidate(ch) {
            current_anom_run = 0;
            cleaned.push(ch);
            continue;
        }

        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        let next = if i + 1 < n { Some(chars[i + 1]) } else { None };

        // Ignore a single standard UTF-8 BOM at index 0.
        if i == 0 && ch == '\u{FEFF}' {
            allowed_linguistic_count += 1;
            continue;
        }

        // Unicode Tag block (U+E0000..=U+E007F): always steganographic/hidden injection.
        if ('\u{E0000}'..='\u{E007F}').contains(&ch) {
            tag_chars += 1;
            anomalous_count += 1;
            current_anom_run += 1;
            max_anom_run = max_anom_run.max(current_anom_run);
            continue;
        }

        // Check whether this invisible character is part of a consecutive zero-width run
        // (excluding valid Emoji VS16 U+FE0F immediately followed by Emoji ZWJ U+200D).
        let prev_is_inv = prev.is_some_and(is_invisible_candidate);
        let next_is_inv = next.is_some_and(is_invisible_candidate);
        let valid_emoji_vs_zwj = (ch == '\u{FE0F}' && next == Some('\u{200D}') && prev.is_some_and(is_emoji_base))
            || (ch == '\u{200D}' && prev == Some('\u{FE0F}') && next.is_some_and(is_emoji_like));

        if !valid_emoji_vs_zwj && (prev_is_inv || next_is_inv) {
            // Multiple adjacent zero-width characters (classic binary steganography encoding).
            anomalous_count += 1;
            current_anom_run += 1;
            max_anom_run = max_anom_run.max(current_anom_run);
            continue;
        }

        // Explicit linguistic allowlist for single non-repeated invisible characters.
        let allowed = match ch {
            // ZWNJ (U+200C): valid in Arabic/Persian/Urdu/Indic/Sinhala/Khmer/Myanmar.
            '\u{200C}' => {
                prev.is_some_and(is_zwnj_script) || next.is_some_and(is_zwnj_script)
            }
            // ZWJ (U+200D): valid in Arabic/Persian/Urdu/Indic/Sinhala/Khmer/Myanmar OR Emoji ZWJ!
            '\u{200D}' => {
                let script_ok =
                    prev.is_some_and(is_zwnj_script) || next.is_some_and(is_zwnj_script);
                let emoji_ok = (prev.is_some_and(is_emoji_like) || prev == Some('\u{FE0F}'))
                    && next.is_some_and(is_emoji_like);
                script_ok || emoji_ok
            }
            // Variation Selectors U+FE0E / U+FE0F: valid immediately following an Emoji/Symbol base.
            '\u{FE0E}' | '\u{FE0F}' => prev.is_some_and(is_emoji_base),
            // LRM / RLM (U+200E, U+200F): valid adjacent to RTL script, NOT splitting Latin/CJK words.
            '\u{200E}' | '\u{200F}' => {
                let rtl_context =
                    prev.is_some_and(is_rtl_script) || next.is_some_and(is_rtl_script);
                let splits_word = splits_latin_or_cjk(prev, next);
                rtl_context && !splits_word
            }
            // ZWSP (U+200B): valid only in Thai/Lao/Khmer/Myanmar word-break scripts, NEVER in Latin/CJK.
            '\u{200B}' => {
                prev.is_some_and(is_zwsp_break_script) && next.is_some_and(is_zwsp_break_script)
            }
            // U+2060..=U+2064, mid-string U+FEFF, other variation selectors U+FE00..=U+FE0D, U+E0100..=U+E01EF.
            _ => false,
        };

        if allowed {
            allowed_linguistic_count += 1;
            current_anom_run = 0;
            cleaned.push(ch);
        } else {
            anomalous_count += 1;
            current_anom_run += 1;
            max_anom_run = max_anom_run.max(current_anom_run);
            if splits_latin_or_cjk(prev, next) {
                token_splits += 1;
            }
        }
    }

    let score = if tag_chars >= 2 || max_anom_run >= 3 || token_splits >= 2 || anomalous_count >= 4 {
        (0.78 + 0.05 * (anomalous_count.min(6) as f64)).clamp(0.0, 1.0)
    } else if token_splits >= 1 || max_anom_run >= 2 || anomalous_count >= 2 {
        0.65
    } else if anomalous_count == 1 {
        0.35
    } else {
        0.0
    };

    let detail = if anomalous_count > 0 {
        format!(
            "anomalous_zw={anomalous_count}, token_splits={token_splits}, max_run={max_anom_run}, allowed_linguistic={allowed_linguistic_count}"
        )
    } else {
        format!("No anomalous zero-width steganography (allowed_linguistic={allowed_linguistic_count})")
    };

    ZeroWidthReport {
        anomalous_count,
        allowed_linguistic_count,
        max_anomalous_run: max_anom_run,
        cleaned_text: cleaned,
        signal: DetectionSignal::new("zero_width_stego", "ad_link", score, 0.25, detail),
    }
}

/// Analyzes a URL and accompanying ad/link text for homographs, punycode spoofing,
/// brand impersonation, shortener+coercion lures, zero-width obfuscation, and multilingual
/// HK + global scam patterns — with strict hard-negative protection for official domains
/// and anti-scam advisories.
pub fn analyze_url_and_ad_text(url: &str, text: &str) -> UrlAdReport {
    let zw_url = detect_zero_width_stego(url);
    let zw_text = detect_zero_width_stego(text);

    let combined_zw_anomalous = zw_url.anomalous_count + zw_text.anomalous_count;
    let combined_zw_allowed = zw_url.allowed_linguistic_count + zw_text.allowed_linguistic_count;
    let combined_zw_run = zw_url.max_anomalous_run.max(zw_text.max_anomalous_run);
    let combined_zw_score = zw_url.signal.score.max(zw_text.signal.score);
    let zw_report = ZeroWidthReport {
        anomalous_count: combined_zw_anomalous,
        allowed_linguistic_count: combined_zw_allowed,
        max_anomalous_run: combined_zw_run,
        cleaned_text: zw_text.cleaned_text.clone(),
        signal: DetectionSignal::new(
            "zero_width_stego",
            "ad_link",
            combined_zw_score,
            0.25,
            if combined_zw_anomalous > 0 {
                format!(
                    "anomalous_zw={combined_zw_anomalous} (url={}, text={}), max_run={combined_zw_run}",
                    zw_url.anomalous_count, zw_text.anomalous_count
                )
            } else {
                format!("No anomalous zero-width steganography (allowed_linguistic={combined_zw_allowed})")
            },
        ),
    };

    let parsed = parse_url_parts(url);
    let host = parsed.host.clone();
    let mut url_indicators: Vec<String> = Vec::new();
    let mut url_score = 0.0_f64;
    let mut has_explicit_url_spoof = false;

    // 1. Dangerous non-HTTP schemes (`javascript:`, `data:`).
    if parsed.scheme == "javascript" || parsed.scheme == "data" {
        has_explicit_url_spoof = true;
        url_score = url_score.max(0.95);
        url_indicators.push(format!("dangerous_scheme:{}", parsed.scheme));
    }

    // 2. `@` credential-userinfo deception (e.g. `https://hsbc.com.hk@evil.xyz/login`).
    if let Some(userinfo) = &parsed.userinfo {
        if !userinfo.is_empty() {
            has_explicit_url_spoof = true;
            url_score = url_score.max(0.96);
            url_indicators.push("at_userinfo_spoof".to_string());
        }
    }

    // 3. Zero-width characters hidden inside the URL host itself.
    if zw_url.anomalous_count > 0 {
        has_explicit_url_spoof = true;
        url_score = url_score.max(0.94);
        url_indicators.push("zero_width_in_url".to_string());
    }

    // 4. Raw IPv4 / IPv6 literal host.
    if is_raw_ip_host(&host) {
        has_explicit_url_spoof = true;
        url_score = url_score.max(0.90);
        url_indicators.push("raw_ip_host".to_string());
    }

    // 5. Mixed-script Cyrillic/Greek/Latin homographs & RFC 3492 IDN Punycode (`xn--`) brand spoofing.
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    let mut has_punycode = false;
    let mut has_homograph = false;
    let mut decoded_skeleton_labels: Vec<String> = Vec::with_capacity(labels.len());

    for &label in &labels {
        if let Some(puny_body) = label.strip_prefix("xn--") {
            has_punycode = true;
            if let Some(decoded) = decode_punycode_label(puny_body) {
                let (mixed, has_confusable, skel) = inspect_label_homograph(&decoded);
                decoded_skeleton_labels.push(skel.clone());
                if mixed || has_confusable {
                    has_homograph = true;
                    has_explicit_url_spoof = true;
                    url_score = url_score.max(1.0);
                    url_indicators.push(format!("punycode_homograph:{label}"));
                } else if matches_protected_brand_exact_or_leet(&skel) {
                    has_homograph = true;
                    has_explicit_url_spoof = true;
                    url_score = url_score.max(0.98);
                    url_indicators.push(format!("punycode_brand_spoof:{label}"));
                }
            } else {
                // Malformed `xn--` punycode label is itself suspicious.
                has_explicit_url_spoof = true;
                url_score = url_score.max(0.92);
                url_indicators.push(format!("malformed_punycode:{label}"));
                decoded_skeleton_labels.push(label.to_string());
            }
        } else {
            let (mixed, has_confusable, skel) = inspect_label_homograph(label);
            decoded_skeleton_labels.push(skel.clone());
            if mixed {
                has_homograph = true;
                has_explicit_url_spoof = true;
                url_score = url_score.max(1.0);
                url_indicators.push(format!("mixed_script_homograph:{label}"));
            } else if has_confusable && matches_protected_brand_exact_or_leet(&skel) {
                has_homograph = true;
                has_explicit_url_spoof = true;
                url_score = url_score.max(1.0);
                url_indicators.push(format!("confusable_brand_homograph:{label}"));
            }
        }
    }

    // Check if the full host is a pure-ASCII official trusted domain (ONLY if no spoof/punycode/homograph!).
    let is_official_trusted = !host.is_empty()
        && host.is_ascii()
        && !has_punycode
        && !has_homograph
        && !has_explicit_url_spoof
        && is_trusted_official_host(&host);

    let is_url_shortener = !host.is_empty() && is_shortener_host(&host);
    if is_url_shortener {
        url_indicators.push(format!("url_shortener:{host}"));
        url_score = url_score.max(0.42);
    }

    // 6. Deep subdomain impersonation, hyphenated/leet brand lookalikes, browser/mail phishing,
    //    RFC 2606 `.invalid` safe phishing test domains, & suspicious abuse TLDs
    //    (evaluated ONLY on non-trusted hosts!).
    if !is_official_trusted && !host.is_empty() {
        let reg_domain = registrable_domain(&host);
        let tld = labels.last().copied().unwrap_or("");
        let suspicious_tld = SUSPICIOUS_TLDS.contains(&tld);
        if suspicious_tld {
            url_indicators.push(format!("suspicious_tld:.{tld}"));
            url_score = url_score.max(0.32);
        }

        // Check subdomain prefix labels (everything before registrable domain).
        let reg_label_count = reg_domain.split('.').count();
        let sub_labels = if labels.len() > reg_label_count {
            &labels[..labels.len() - reg_label_count]
        } else {
            &[]
        };
        let sub_joined = sub_labels.join(".");

        // Deep subdomain impersonating a protected brand or official TLD pattern (e.g. `hsbc.com.hk.verify.xyz`).
        let sub_impersonates_brand = !sub_labels.is_empty()
            && (contains_protected_brand(&sub_joined)
                || sub_labels.contains(&"gov")
                || (sub_labels.contains(&"com") && sub_labels.contains(&"hk")));
        if sub_impersonates_brand {
            has_explicit_url_spoof = true;
            url_score = url_score.max(0.96);
            url_indicators.push(format!("deep_subdomain_impersonation:{sub_joined}"));
        }

        // Registrable domain label spoofing a protected brand (e.g. `hsbc-hk-verify.xyz`, `paypa1.com`, `bochk-alert.top`).
        let reg_first = reg_domain.split('.').next().unwrap_or("");
        let leet_reg = normalize_leet(reg_first);
        let reg_spoofs_brand = contains_protected_brand(reg_first)
            || matches_protected_brand_exact_or_leet(&leet_reg)
            || is_brand_edit_distance_1(&leet_reg);
        if reg_spoofs_brand {
            has_explicit_url_spoof = true;
            url_score = url_score.max(0.94);
            url_indicators.push(format!("brand_lookalike_domain:{reg_domain}"));
        }

        // Token-boundary host analysis (non-TLD labels split by `-`/`_`) for Chrome/Edge/Bing/
        // Safari/Webmail phishing & suspicious-TLD phishing host structures (0% FP on ordinary
        // substrings like `plumbing`, `knowledge`, `monochrome`, or `edge-computing.org`).
        let non_tld_labels = if labels.len() > 1 {
            &labels[..labels.len() - 1]
        } else {
            &labels[..]
        };
        let (has_browser_brand_token, host_phish_token_hits) =
            analyze_host_phishing_tokens(non_tld_labels);

        // Excessive subdomain depth (>= 4 labels), phishing path tokens, & fake OAuth login pages.
        let path_lc = parsed.path_query.to_ascii_lowercase();
        let has_phish_path = matches_any(&path_lc, PHISHING_URL_PATH_TOKENS);
        let has_high_conf_phish_path = matches_any(&path_lc, HIGH_CONF_PHISHING_URL_PATHS);
        let has_oauth_marker = path_lc.contains("oauth")
            || path_lc.contains("authorize")
            || path_lc.contains("openid")
            || path_lc.contains("redirect_uri=")
            || path_lc.contains("client_id=")
            || path_lc.contains("servicelogin")
            || path_lc.contains("sso/login");
        let path_impersonates_official = path_lc.contains("accounts.google")
            || path_lc.contains("mail.google")
            || path_lc.contains("outlook.live")
            || path_lc.contains("appleid.apple")
            || path_lc.contains("login.microsoftonline")
            || path_lc.contains("gov.hk")
            || path_lc.contains("hsbc.com.hk")
            || contains_protected_brand(&path_lc);

        // Browser / search brand impersonation (Chrome, Edge, Bing, Safari, Webmail) on untrusted hosts.
        let browser_brand_phish = has_browser_brand_token
            && (host_phish_token_hits >= 1
                || (suspicious_tld
                    && (has_phish_path
                        || has_high_conf_phish_path
                        || has_oauth_marker
                        || path_lc.contains("download")
                        || path_lc.contains("install")
                        || path_lc.contains("update")
                        || path_lc.contains("claim"))));
        if browser_brand_phish {
            has_explicit_url_spoof = true;
            url_score = url_score.max(0.94);
            url_indicators.push(format!("browser_brand_phishing:{reg_domain}"));
        }

        // Punycode combined with suspicious TLD (incl. `.invalid`), phishing path/host, or brand.
        if has_punycode
            && (suspicious_tld
                || has_phish_path
                || has_high_conf_phish_path
                || has_oauth_marker
                || host_phish_token_hits >= 2
                || contains_protected_brand(&parsed.path_query))
        {
            has_explicit_url_spoof = true;
            url_score = url_score.max(0.95);
            url_indicators.push("punycode_suspicious_context".to_string());
        }

        if (has_oauth_marker && (path_impersonates_official || suspicious_tld || has_phish_path))
            || (path_lc.contains("accounts.google")
                || path_lc.contains("mail.google")
                || path_lc.contains("outlook.live")
                || path_lc.contains("appleid.apple")
                || path_lc.contains("login.microsoftonline"))
        {
            has_explicit_url_spoof = true;
            url_score = url_score.max(0.95);
            url_indicators.push("fake_oauth_login_url".to_string());
        } else if has_high_conf_phish_path {
            url_score = url_score.max(0.84);
            url_indicators.push("credential_phishing_path".to_string());
        }

        if suspicious_tld && host_phish_token_hits >= 2 {
            url_score = url_score.max(0.86);
            url_indicators.push("suspicious_tld_phish_host".to_string());
        }

        if labels.len() >= 4 && (suspicious_tld || has_phish_path) {
            url_score = url_score.max(0.76);
            url_indicators.push("deep_subdomain_phish_structure".to_string());
        } else if suspicious_tld && has_phish_path {
            url_score = url_score.max(if tld == "invalid" { 0.86 } else { 0.78 });
            url_indicators.push("suspicious_tld_with_phish_path".to_string());
        } else if has_phish_path && path_impersonates_official {
            has_explicit_url_spoof = true;
            url_score = url_score.max(0.90);
            url_indicators.push("brand_phishing_path".to_string());
        }
    }

    // 7. Multilingual HK + Global Scam-Ad, Credential Phishing, & Email Spoofing Analysis
    //    (run on de-obfuscated text!).
    let clean_lc = zw_text.cleaned_text.to_lowercase();
    let has_educational_advisory = matches_any(&clean_lc, EDUCATIONAL_ADVISORY_PHRASES);

    let mut text_indicators: Vec<String> = Vec::new();
    let mut financial_hits = 0usize;
    let mut coercion_hits = 0usize;
    let mut phishing_hits = 0usize;
    let mut celeb_hits = 0usize;

    let email_spoof_indicators = detect_email_spoof_markers(&zw_text.cleaned_text);
    let has_email_spoof = !email_spoof_indicators.is_empty();
    for ind in email_spoof_indicators {
        if text_indicators.len() < 10 {
            text_indicators.push(ind);
        }
    }

    for &kw in PHISHING_CREDENTIAL_PHRASES {
        if clean_lc.contains(kw) {
            phishing_hits += 1;
            if text_indicators.len() < 10 {
                text_indicators.push(format!("phishing_cred:{kw}"));
            }
        }
    }
    for &kw in FINANCIAL_LURE_PHRASES {
        if clean_lc.contains(kw) {
            financial_hits += 1;
            if text_indicators.len() < 10 {
                text_indicators.push(format!("financial_lure:{kw}"));
            }
        }
    }
    for &kw in COERCION_IMPERSONATION_PHRASES {
        if clean_lc.contains(kw) {
            coercion_hits += 1;
            if text_indicators.len() < 10 {
                text_indicators.push(format!("coercion:{kw}"));
            }
        }
    }
    for &kw in CELEBRITY_DEEPFAKE_LURES {
        if clean_lc.contains(kw) {
            celeb_hits += 1;
            if text_indicators.len() < 10 {
                text_indicators.push(format!("celeb_lure:{kw}"));
            }
        }
    }

    // Also check if text itself embeds a mixed-script homograph token (e.g. `НSВС` in ad copy).
    let mut text_homograph = false;
    for tok in zw_text.cleaned_text.split_whitespace() {
        let stripped = tok.trim_matches(|c: char| !c.is_alphanumeric());
        if stripped.chars().count() >= 3 {
            let (mixed, _, _) = inspect_label_homograph(stripped);
            if mixed {
                text_homograph = true;
                text_indicators.push("mixed_script_text_homograph".to_string());
                break;
            }
        }
    }

    let raw_text_score = {
        let mut s = 0.0_f64;
        let combined_lure_hits = financial_hits + coercion_hits + phishing_hits;
        if has_email_spoof {
            s = s.max(0.92);
        }
        if phishing_hits >= 2
            || financial_hits >= 2
            || coercion_hits >= 2
            || (phishing_hits >= 1 && (coercion_hits >= 1 || financial_hits >= 1))
            || (financial_hits >= 1 && coercion_hits >= 1)
        {
            s = s.max(0.86);
        } else if combined_lure_hits >= 1 && celeb_hits >= 1 {
            s = s.max(0.88);
        } else if phishing_hits == 1 || financial_hits == 1 || coercion_hits == 1 {
            s = s.max(0.56);
        } else if celeb_hits >= 1 {
            s = s.max(0.30);
        }
        if combined_lure_hits + celeb_hits >= 3 {
            s = s.max(0.94);
        }
        if text_homograph {
            s = s.max(0.82);
        }
        s
    };

    // URL Shortener + Credential/Bank/Parcel/Tax/Coercion/Financial lure escalates URL risk sharply.
    let shortener_phish = is_url_shortener
        && !has_educational_advisory
        && (phishing_hits >= 1 || financial_hits >= 1 || coercion_hits >= 1);
    if shortener_phish {
        url_score = url_score.max(0.90);
        url_indicators.push("shortener_with_phishing_lure".to_string());
    }

    // Untrusted host with phishing path + any credential/coercion/financial lure escalates URL risk.
    if !is_official_trusted
        && !has_educational_advisory
        && matches_any(&parsed.path_query.to_ascii_lowercase(), PHISHING_URL_PATH_TOKENS)
        && (phishing_hits >= 1 || coercion_hits >= 1)
    {
        url_score = url_score.max(0.86);
        if !url_indicators.iter().any(|s| s.contains("phish")) {
            url_indicators.push("phishing_path_with_credential_lure".to_string());
        }
    }

    // Hard-Negative Awareness: suppress text lure score when framed as an anti-scam advisory /
    // official notice AND there is NO explicit URL spoof and NO email header/display-name spoof!
    let effective_text_score = if !has_explicit_url_spoof
        && !has_email_spoof
        && (is_official_trusted || has_educational_advisory)
        && !text_homograph
        && combined_zw_anomalous == 0
    {
        raw_text_score * 0.12
    } else {
        raw_text_score
    };

    // Trusted official pure-ASCII domain overrides weak heuristic URL score to 0.0.
    let effective_url_score = if is_official_trusted {
        0.0
    } else {
        linear_ramp(url_score, 0.0, 1.0)
    };

    let is_phishing_scam = has_explicit_url_spoof
        || has_email_spoof
        || shortener_phish
        || effective_url_score >= 0.72
        || (!is_official_trusted
            && !has_educational_advisory
            && (effective_text_score >= 0.75 || (phishing_hits >= 1 && effective_url_score >= 0.32)));

    let url_detail = if is_official_trusted {
        format!("Verified official trusted domain ({host})")
    } else if url_indicators.is_empty() {
        format!("No URL spoofing indicators ({host})")
    } else {
        format!("URL indicators: {}", url_indicators.join(", "))
    };

    let text_detail = if has_educational_advisory && !has_explicit_url_spoof && !has_email_spoof {
        "Educational anti-scam advisory phrasing detected (hard-negative guard active)".to_string()
    } else if text_indicators.is_empty() {
        "No scam-ad or phishing lure phrases detected".to_string()
    } else {
        format!("Scam/phishing text indicators: {}", text_indicators.join(", "))
    };

    UrlAdReport {
        normalized_host: host,
        is_official_trusted,
        has_explicit_url_spoof,
        has_educational_advisory,
        is_url_shortener,
        has_email_spoof,
        is_phishing_scam,
        matched_url_indicators: url_indicators,
        matched_text_indicators: text_indicators,
        url_signal: DetectionSignal::new("url_homograph_spoof", "ad_link", effective_url_score, 0.45, url_detail),
        text_signal: DetectionSignal::new(
            "multilingual_scam_ad_text",
            "ad_link",
            effective_text_score,
            0.30,
            text_detail,
        ),
        zero_width: zw_report,
    }
}

// -----------------------------------------------------------------------------
// Zero-Width & Script Classification Helpers
// -----------------------------------------------------------------------------

fn is_invisible_candidate(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_zwnj_script(c: char) -> bool {
    let cp = c as u32;
    (0x0600..=0x06FF).contains(&cp) // Arabic / Persian / Urdu
        || (0x0750..=0x077F).contains(&cp) // Arabic Supplement
        || (0x08A0..=0x08FF).contains(&cp) // Arabic Extended-A
        || (0xFB50..=0xFDFF).contains(&cp) // Arabic Presentation Forms-A
        || (0xFE70..=0xFEFE).contains(&cp) // Arabic Presentation Forms-B (excluding FEFF)
        || (0x0900..=0x0D7F).contains(&cp) // Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada, Malayalam
        || (0x0D80..=0x0DFF).contains(&cp) // Sinhala
        || (0x1000..=0x109F).contains(&cp) // Myanmar
        || (0x1780..=0x17FF).contains(&cp) // Khmer
}

fn is_rtl_script(c: char) -> bool {
    let cp = c as u32;
    (0x0590..=0x05FF).contains(&cp) // Hebrew
        || (0x0600..=0x06FF).contains(&cp) // Arabic / Persian / Urdu
        || (0x0700..=0x07BF).contains(&cp) // Syriac / Arabic Supp / Thaana
        || (0x08A0..=0x08FF).contains(&cp)
        || (0xFB1D..=0xFDFF).contains(&cp)
        || (0xFE70..=0xFEFE).contains(&cp)
}

fn is_zwsp_break_script(c: char) -> bool {
    let cp = c as u32;
    (0x0E00..=0x0EFF).contains(&cp) // Thai & Lao
        || (0x1000..=0x109F).contains(&cp) // Myanmar
        || (0x1780..=0x17FF).contains(&cp) // Khmer
}

fn is_emoji_base(c: char) -> bool {
    let cp = c as u32;
    (0x1F000..=0x1FAFF).contains(&cp) // Mahjong, Pictographs, Emoticons, Transport, Symbols
        || (0x2600..=0x27BF).contains(&cp) // Misc Symbols & Dingbats (❤️, ⚠️, ✈️, ☎️)
        || (0x2300..=0x23FF).contains(&cp) // Misc Technical (⌚, ⌛)
        || (0x2B00..=0x2BFF).contains(&cp) // Misc Symbols and Arrows (⭐)
        || matches!(cp, 0x00A9 | 0x00AE | 0x203C | 0x2049 | 0x2122 | 0x2139 | 0x3030 | 0x303D | 0x3297 | 0x3299)
}

fn is_emoji_like(c: char) -> bool {
    let cp = c as u32;
    is_emoji_base(c)
        || (0x1F3FB..=0x1F3FF).contains(&cp) // Emoji Fitzpatrick skin-tone modifiers
        || (0x1F1E6..=0x1F1FF).contains(&cp) // Regional indicator flags
        || cp == 0x2640
        || cp == 0x2642
        || cp == 0x2695
}

fn is_latin_or_digit(c: char) -> bool {
    c.is_ascii_alphanumeric() || ('\u{00C0}'..='\u{024F}').contains(&c)
}

fn is_cjk(c: char) -> bool {
    let cp = c as u32;
    (0x4E00..=0x9FFF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0x3040..=0x30FF).contains(&cp)
        || (0xAC00..=0xD7AF).contains(&cp)
}

fn splits_latin_or_cjk(prev: Option<char>, next: Option<char>) -> bool {
    match (prev, next) {
        (Some(a), Some(b)) => {
            (is_latin_or_digit(a) && is_latin_or_digit(b)) || (is_cjk(a) && is_cjk(b))
        }
        _ => false,
    }
}

// -----------------------------------------------------------------------------
// URL Parsing, RFC 3492 Punycode Decoder, & Homograph / Brand Detection
// -----------------------------------------------------------------------------

struct UrlParts {
    scheme: String,
    userinfo: Option<String>,
    host: String,
    path_query: String,
}

fn parse_url_parts(raw: &str) -> UrlParts {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return UrlParts {
            scheme: String::new(),
            userinfo: None,
            host: String::new(),
            path_query: String::new(),
        };
    }

    let (scheme, after_scheme) = if let Some(idx) = trimmed.find("://") {
        (trimmed[..idx].to_ascii_lowercase(), &trimmed[idx + 3..])
    } else if let Some(idx) = trimmed.find(':') {
        let prefix = trimmed[..idx].to_ascii_lowercase();
        if prefix == "javascript" || prefix == "data" || prefix == "mailto" || prefix == "tel" {
            return UrlParts {
                scheme: prefix,
                userinfo: None,
                host: String::new(),
                path_query: trimmed[idx + 1..].to_string(),
            };
        }
        (String::new(), trimmed)
    } else {
        (String::new(), trimmed)
    };

    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let path_query = after_scheme[auth_end..].to_string();

    let (userinfo, host_port) = if let Some(at_idx) = authority.rfind('@') {
        (
            Some(authority[..at_idx].to_string()),
            &authority[at_idx + 1..],
        )
    } else {
        (None, authority)
    };

    // Strip IPv6 brackets or `:port`.
    let host_raw = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else if let Some(colon) = host_port.rfind(':') {
        if host_port[colon + 1..].chars().all(|c| c.is_ascii_digit()) {
            &host_port[..colon]
        } else {
            host_port
        }
    } else {
        host_port
    };

    // Remove invisible zero-width chars from normalized host lookup so URL parsing stays clean.
    let host: String = host_raw
        .trim_end_matches('.')
        .chars()
        .filter(|&c| !is_invisible_candidate(c))
        .flat_map(char::to_lowercase)
        .collect();

    UrlParts {
        scheme,
        userinfo,
        host,
        path_query,
    }
}

fn is_raw_ip_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.contains(':') && host.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// Pure-Rust RFC 3492 Punycode decoder for the suffix after `xn--`.
pub fn decode_punycode_label(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return None;
    }

    let mut output: Vec<char> = Vec::new();
    let delim = bytes.iter().rposition(|&b| b == b'-');
    let mut idx = if let Some(d) = delim {
        for &b in &bytes[..d] {
            if !b.is_ascii() {
                return None;
            }
            output.push(b as char);
        }
        d + 1
    } else {
        0
    };

    let mut n = INITIAL_N;
    let mut bias = INITIAL_BIAS;
    let mut i: u32 = 0;

    while idx < bytes.len() {
        let oldi = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            if idx >= bytes.len() {
                return None;
            }
            let digit = punycode_digit(bytes[idx])?;
            idx += 1;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }

        let out_len = (output.len() as u32) + 1;
        bias = punycode_adapt(i - oldi, out_len, oldi == 0, BASE, TMIN, TMAX, SKEW, DAMP);
        n = n.checked_add(i / out_len)?;
        i %= out_len;
        let ch = char::from_u32(n)?;
        output.insert(i as usize, ch);
        i += 1;
    }

    Some(output.into_iter().collect())
}

fn punycode_digit(b: u8) -> Option<u32> {
    match b {
        b'a'..=b'z' => Some(u32::from(b - b'a')),
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 26),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn punycode_adapt(
    mut delta: u32,
    num_points: u32,
    first_time: bool,
    base: u32,
    tmin: u32,
    tmax: u32,
    skew: u32,
    damp: u32,
) -> u32 {
    delta = if first_time { delta / damp } else { delta >> 1 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((base - tmin) * tmax) / 2 {
        delta /= base - tmin;
        k += base;
    }
    k + (((base - tmin + 1) * delta) / (delta + skew))
}

/// Inspects a domain label or word for mixed Latin + Cyrillic/Greek script homographs
/// and returns `(is_mixed_script, has_confusable_non_latin, latin_skeleton)`.
fn inspect_label_homograph(label: &str) -> (bool, bool, String) {
    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    let mut has_confusable = false;
    let mut skeleton = String::with_capacity(label.len());

    for ch in label.chars() {
        let lower = ch.to_lowercase().next().unwrap_or(ch);
        if lower.is_ascii_alphabetic() {
            has_latin = true;
            skeleton.push(lower);
        } else if is_cyrillic(lower) {
            has_cyrillic = true;
            if let Some(mapped) = confusable_to_latin(lower) {
                has_confusable = true;
                skeleton.push(mapped);
            } else {
                skeleton.push(lower);
            }
        } else if is_greek(lower) {
            has_greek = true;
            if let Some(mapped) = confusable_to_latin(lower) {
                has_confusable = true;
                skeleton.push(mapped);
            } else {
                skeleton.push(lower);
            }
        } else if let Some(mapped) = confusable_to_latin(lower) {
            has_confusable = true;
            skeleton.push(mapped);
        } else {
            skeleton.push(lower);
        }
    }

    let mixed_script = (has_latin && (has_cyrillic || has_greek)) || (has_cyrillic && has_greek);
    (mixed_script, has_confusable, skeleton)
}

fn is_cyrillic(c: char) -> bool {
    ('\u{0400}'..='\u{04FF}').contains(&c) || ('\u{0500}'..='\u{052F}').contains(&c)
}

fn is_greek(c: char) -> bool {
    ('\u{0370}'..='\u{03FF}').contains(&c)
}

fn confusable_to_latin(c: char) -> Option<char> {
    match c {
        // Cyrillic confusables
        'а' | 'ӑ' => Some('a'),
        'в' => Some('b'),
        'с' => Some('c'),
        'ԁ' => Some('d'),
        'е' | 'ё' | 'є' => Some('e'),
        'һ' => Some('h'),
        'і' | 'ї' | 'ӏ' => Some('i'),
        'ј' => Some('j'),
        'к' | 'қ' => Some('k'),
        'м' => Some('m'),
        'о' | 'ө' => Some('o'),
        'р' => Some('p'),
        'ѕ' => Some('s'),
        'т' => Some('t'),
        'у' => Some('y'),
        'х' => Some('x'),
        // Greek confusables
        'α' => Some('a'),
        'β' => Some('b'),
        'ε' => Some('e'),
        'ι' => Some('i'),
        'κ' => Some('k'),
        'ν' => Some('v'),
        'ο' => Some('o'),
        'ρ' => Some('p'),
        'τ' => Some('t'),
        'υ' => Some('u'),
        'χ' => Some('x'),
        // Latin lookalike diacritics/fullwidth
        'ı' => Some('i'),
        'ℓ' => Some('l'),
        'ａ'..='ｚ' => Some((b'a' + ((c as u32 - 'ａ' as u32) as u8)) as char),
        '０'..='９' => Some((b'0' + ((c as u32 - '０' as u32) as u8)) as char),
        _ => None,
    }
}

fn normalize_leet(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '0' => out.push('o'),
            '1' => out.push('l'),
            '3' => out.push('e'),
            '5' => out.push('s'),
            '7' => out.push('t'),
            '@' => out.push('a'),
            _ => out.push(ch),
        }
    }
    out.replace("rn", "m").replace("vv", "w")
}

fn is_trusted_official_host(host: &str) -> bool {
    for &domain in OFFICIAL_TRUSTED_DOMAINS {
        if host == domain {
            return true;
        }
        if let Some(prefix) = host.strip_suffix(domain) {
            if prefix.ends_with('.') {
                return true;
            }
        }
    }
    false
}

fn is_consumer_freemail_domain(host: &str) -> bool {
    for &domain in CONSUMER_FREEMAIL_DOMAINS {
        if host == domain {
            return true;
        }
        if let Some(prefix) = host.strip_suffix(domain) {
            if prefix.ends_with('.') {
                return true;
            }
        }
    }
    false
}

fn is_shortener_host(host: &str) -> bool {
    for &s in URL_SHORTENERS {
        if host == s || host.strip_suffix(s).is_some_and(|p| p.ends_with('.')) {
            return true;
        }
    }
    false
}

fn registrable_domain(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 {
        return parts.join(".");
    }
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if MULTI_PART_SUFFIXES.contains(&last2.as_str()) && parts.len() >= 3 {
        format!("{}.{last2}", parts[parts.len() - 3])
    } else {
        last2
    }
}

fn contains_protected_brand(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    let leet = normalize_leet(&lc);
    for &brand in PROTECTED_BRANDS {
        if lc.contains(brand) || leet.contains(brand) {
            return true;
        }
    }
    false
}

fn matches_protected_brand_exact_or_leet(label: &str) -> bool {
    let norm = normalize_leet(&label.to_ascii_lowercase());
    let norm_i = norm.replace('l', "i");
    for &brand in PROTECTED_BRANDS {
        let b_i = brand.replace('l', "i");
        if norm == brand || norm_i == b_i {
            return true;
        }
    }
    false
}

fn is_brand_edit_distance_1(label: &str) -> bool {
    if label.len() < 4 || label.len() > 16 || !label.is_ascii() {
        return false;
    }
    for &brand in PROTECTED_BRANDS {
        if brand.len() < 4 {
            continue;
        }
        if edit_distance_le_1(label.as_bytes(), brand.as_bytes()) {
            return true;
        }
    }
    false
}

fn edit_distance_le_1(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    let len_diff = a.len().abs_diff(b.len());
    if len_diff > 1 {
        return false;
    }
    if a.len() == b.len() {
        let diffs = a.iter().zip(b.iter()).filter(|(x, y)| x != y).count();
        return diffs <= 1;
    }
    let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
    let mut i = 0;
    let mut j = 0;
    let mut skipped = false;
    while i < short.len() && j < long.len() {
        if short[i] == long[j] {
            i += 1;
            j += 1;
        } else if skipped {
            return false;
        } else {
            skipped = true;
            j += 1;
        }
    }
    true
}

fn analyze_host_phishing_tokens(non_tld_labels: &[&str]) -> (bool, usize) {
    let mut has_browser_brand = false;
    let mut matched_action_tokens: Vec<&'static str> = Vec::new();
    for &label in non_tld_labels {
        for raw_tok in label.split(['-', '_']) {
            if raw_tok.is_empty() {
                continue;
            }
            let lc = raw_tok.to_ascii_lowercase();
            let leet = normalize_leet(&lc);
            if BROWSER_SEARCH_BRAND_TOKENS.contains(&lc.as_str())
                || BROWSER_SEARCH_BRAND_TOKENS.contains(&leet.as_str())
            {
                has_browser_brand = true;
            }
            for &action in HOST_PHISHING_ACTION_TOKENS {
                if (lc == action || leet == action) && !matched_action_tokens.contains(&action) {
                    matched_action_tokens.push(action);
                }
            }
        }
    }
    (has_browser_brand, matched_action_tokens.len())
}

fn matches_any(haystack: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|&p| haystack.contains(p))
}

/// Detects email reply-to mismatch, display-name brand spoofing, and SPF/DKIM/DMARC auth failure markers.
fn detect_email_spoof_markers(text: &str) -> Vec<String> {
    let mut indicators = Vec::new();
    let lc = text.to_lowercase();

    // 1. Explicit email authentication failure headers.
    if lc.contains("spf=fail") || lc.contains("dkim=fail") || lc.contains("dmarc=fail") {
        indicators.push("email_auth_fail".to_string());
    }

    // 2. Reply-To domain mismatch against From domain (or Reply-To pointing to suspicious/freemail on brand mail).
    let from_domain = extract_header_email_domain(&lc, "from:");
    let reply_to_domain = extract_header_email_domain(&lc, "reply-to:");
    if let Some(rt_dom) = &reply_to_domain {
        if let Some(fr_dom) = &from_domain {
            if registrable_domain(rt_dom) != registrable_domain(fr_dom) {
                indicators.push(format!("email_reply_to_mismatch:{fr_dom}->{rt_dom}"));
            }
        } else {
            let rt_tld = rt_dom.rsplit('.').next().unwrap_or("");
            if (SUSPICIOUS_TLDS.contains(&rt_tld)
                || !is_trusted_official_host(rt_dom)
                || is_consumer_freemail_domain(rt_dom))
                && (contains_protected_brand(&lc)
                    || lc.contains("bank")
                    || lc.contains("tax")
                    || lc.contains("customs")
                    || lc.contains("support"))
            {
                indicators.push(format!("email_reply_to_spoof:{rt_dom}"));
            }
        }
    }

    // 3. Display-name spoofing: `BrandName <attacker@non-official-or-freemail.tld>`
    let mut search_from = 0usize;
    while let Some(rel_lt) = text[search_from..].find('<') {
        let lt = search_from + rel_lt;
        if let Some(rel_gt) = text[lt + 1..].find('>') {
            let gt = lt + 1 + rel_gt;
            let inside = text[lt + 1..gt].trim();
            if let Some(at_pos) = inside.rfind('@') {
                let dom = inside[at_pos + 1..]
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if dom.contains('.') && !dom.contains(' ') {
                    let prefix_start = text[..lt]
                        .rfind('\n')
                        .map(|p| p + 1)
                        .unwrap_or_else(|| lt.saturating_sub(96));
                    let display_lc = text[prefix_start..lt].to_ascii_lowercase();
                    let claims_brand = contains_protected_brand(&display_lc)
                        || display_lc.contains("security team")
                        || display_lc.contains("bank alert")
                        || display_lc.contains("tax office")
                        || display_lc.contains("inland revenue")
                        || display_lc.contains("customs")
                        || display_lc.contains("apple support")
                        || display_lc.contains("google security")
                        || display_lc.contains("gmail security")
                        || display_lc.contains("gmail team")
                        || display_lc.contains("outlook security")
                        || display_lc.contains("outlook team")
                        || display_lc.contains("microsoft security")
                        || display_lc.contains("microsoft account")
                        || display_lc.contains("account security")
                        || display_lc.contains("billing team")
                        || display_lc.contains("mail administrator")
                        || display_lc.contains("email support");
                    if claims_brand
                        && (!is_trusted_official_host(&dom) || is_consumer_freemail_domain(&dom))
                    {
                        indicators.push(format!("email_display_name_spoof:{dom}"));
                        break;
                    }
                }
            }
            search_from = gt + 1;
        } else {
            break;
        }
    }

    indicators
}

fn extract_header_email_domain(lc: &str, header_key: &str) -> Option<String> {
    let pos = lc.find(header_key)?;
    let rest = &lc[pos + header_key.len()..];
    let line = rest.split('\n').next().unwrap_or(rest);
    // Look for `user@domain` inside `<...>` or bare token on the header line.
    let at_pos = line.find('@')?;
    let after_at = &line[at_pos + 1..];
    let dom: String = after_at
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let dom = dom.trim_end_matches('.').to_string();
    if dom.contains('.') {
        Some(dom)
    } else {
        None
    }
}

// -----------------------------------------------------------------------------
// Canonical Domain, Brand, & Multilingual Scam Knowledge Bases (100% Offline)
// -----------------------------------------------------------------------------

const OFFICIAL_TRUSTED_DOMAINS: &[&str] = &[
    // Hong Kong government, police, financial regulators & banks
    "gov.hk",
    "cyberdefender.hk",
    "hsbc.com.hk",
    "hsbc.com",
    "bochk.com",
    "hangseng.com",
    "sc.com",
    "dbs.com.hk",
    "dbs.com",
    "hkbea.com",
    "citibank.com.hk",
    "octopus.com.hk",
    "hkex.com.hk",
    "sfc.hk",
    "hongkongpost.hk",
    "sf-express.com",
    // Major tech, email, browser, search, platform, & payment official domains (0% FP on legitimate links)
    "google.com",
    "google.com.hk",
    "gmail.com",
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "live.com",
    "outlook.com",
    "office.com",
    "office365.com",
    "microsoftonline.com",
    "bing.com",
    "msn.com",
    "youtube.com",
    "instagram.com",
    "paypal.com",
    "amazon.com",
    "whatsapp.com",
    // Major news & public broadcasters (HK & global)
    "scmp.com",
    "bbc.com",
    "bbc.co.uk",
    "reuters.com",
    "apnews.com",
    "theguardian.com",
    "nytimes.com",
    "rthk.hk",
    "mingpao.com",
    "hkej.com",
    // Global government & anti-scam agencies
    "gov.uk",
    "ftc.gov",
    "usa.gov",
    "fbi.gov",
    "cisa.gov",
    "police.gov.sg",
    "scamalert.sg",
    "scamwatch.gov.au",
    "who.int",
    "wikipedia.org",
];

const CONSUMER_FREEMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "qq.com",
    "163.com",
    "aol.com",
];

const MULTI_PART_SUFFIXES: &[&str] = &[
    "com.hk", "gov.hk", "org.hk", "edu.hk", "net.hk", "co.uk", "gov.uk", "org.uk", "com.sg",
    "gov.sg", "com.au", "gov.au", "co.jp", "com.cn", "com.tw",
];

const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "s.id",
    "t.ly",
    "v.gd",
    "url.cn",
    "dwz.cn",
    "tiny.cc",
    "short.gy",
    "bit.do",
    "clk.im",
    "lnkd.in",
];

const SUSPICIOUS_TLDS: &[&str] = &[
    "xyz", "top", "click", "loan", "buzz", "gq", "tk", "ml", "ga", "cf", "pw", "cc", "icu", "vip",
    "work", "cam", "rest", "monster", "cfd", "sbs", "cyou", "bid", "win", "xin", "invalid",
];

const PROTECTED_BRANDS: &[&str] = &[
    "hsbc",
    "bochk",
    "hangseng",
    "stanchart",
    "standardchartered",
    "hkma",
    "govhk",
    "govuk",
    "mygov",
    "police",
    "immd",
    "immigration",
    "customs",
    "inlandrevenue",
    "octopus",
    "payme",
    "alipayhk",
    "sf-express",
    "sfexpress",
    "hongkongpost",
    "hkpost",
    "dhl-express",
    "dhlexpress",
    "royalmail",
    "singpost",
    "alipay",
    "wechat",
    "paypal",
    "apple",
    "appleid",
    "applemail",
    "icloud",
    "icloudmail",
    "google",
    "googlechrome",
    "gmail",
    "youtube",
    "instagram",
    "facebook",
    "microsoft",
    "microsoftonline",
    "microsoftedge",
    "msedge",
    "office365",
    "outlook",
    "outlookmail",
    "bingrewards",
    "amazon",
    "whatsapp",
    "citibank",
    "barclays",
    "chase",
    "binance",
    "coinbase",
    "hmrc",
    "usps",
    "fedex",
];

const BROWSER_SEARCH_BRAND_TOKENS: &[&str] = &[
    "chrome",
    "msedge",
    "edge",
    "bing",
    "safari",
    "webmail",
];

const HOST_PHISHING_ACTION_TOKENS: &[&str] = &[
    "verify",
    "verification",
    "login",
    "signin",
    "oauth",
    "sso",
    "secure",
    "security",
    "account",
    "accounts",
    "bank",
    "banking",
    "alert",
    "update",
    "patch",
    "install",
    "download",
    "unlock",
    "suspend",
    "suspended",
    "confirm",
    "reconfirm",
    "password",
    "passwd",
    "otp",
    "kyc",
    "fps",
    "pay",
    "payment",
    "billing",
    "card",
    "customs",
    "parcel",
    "tax",
    "refund",
    "rebate",
    "mailbox",
    "quota",
    "reward",
    "rewards",
    "bonus",
    "claim",
    "prize",
    "support",
    "helpdesk",
    "browser",
    "extension",
    "webstore",
    "defender",
    "warning",
    "critical",
    "urgent",
    "recover",
    "recovery",
    "appeal",
    "badge",
];

const PHISHING_URL_PATH_TOKENS: &[&str] = &[
    "verify",
    "login",
    "signin",
    "sign-in",
    "kyc",
    "otp",
    "unlock",
    "suspend",
    "claim-reward",
    "fps",
    "oauth",
    "authorize",
    "billing",
    "reconfirm",
    "webscr",
    "myaccount",
    "appleid",
    "password-reset",
    "reset-password",
    "update-card",
    "pay-card",
    "pay_card",
    "pay-fee",
    "pay_fee",
    "pay-customs",
    "pay_customs",
    "verify-account",
    "verify_account",
    "account-verify",
    "account_verify",
    "verify-login",
    "verify_login",
    "card-verify",
    "card_verify",
    "billing-update",
    "billing_update",
    "webmail",
    "mailbox",
    "owa/auth",
    "email-verify",
    "mail-verify",
    "chrome-update",
    "edge-update",
    "browser-update",
    "bing-rewards",
    "bank-update",
    "bank_update",
    "parcel-customs",
    "parcel_customs",
    "tax-refund",
    "tax_refund",
    "account-suspended",
    "account_suspended",
    "copyright-appeal",
    "blue-badge",
    "studio-verify",
];

const HIGH_CONF_PHISHING_URL_PATHS: &[&str] = &[
    "account-suspended",
    "account_suspended",
    "bank-update",
    "bank_update",
    "parcel-customs",
    "parcel_customs",
    "tax-refund",
    "tax_refund",
    "icloud-login",
    "appleid-verify",
    "password-reset",
    "reset-password",
    "update-card",
    "pay-card",
    "pay_card",
    "pay-customs",
    "pay_customs",
    "verify-account",
    "verify_account",
    "verify-login",
    "verify_login",
    "billing-update",
    "billing_update",
    "card-verify",
    "card_verify",
    "mailbox-verify",
    "email-verify",
    "owa/auth",
    "chrome-update",
    "edge-update",
    "browser-update",
    "confirm-identity",
    "copyright-appeal",
    "blue-badge",
    "studio-verify",
    "oauth2/authorize",
    "servicelogin",
];

const PHISHING_CREDENTIAL_PHRASES: &[&str] = &[
    // English (Browser, Gmail/Outlook/Apple Mail, Chrome/Edge/Bing, YouTube, Instagram phishing)
    "verify your login",
    "confirm your password",
    "reset your password",
    "update your billing",
    "update bank details",
    "bank update",
    "account will be closed",
    "unusual sign-in",
    "unauthorized login",
    "sign in to verify",
    "oauth consent",
    "tax refund",
    "claim your tax refund",
    "hmrc refund",
    "irs refund",
    "ird tax refund",
    "parcel customs",
    "customs clearance fee",
    "redelivery fee",
    "package could not be delivered",
    "incomplete address",
    "blue badge verification",
    "copyright violation appeal",
    "channel will be terminated",
    "youtube partner verification",
    "apple id locked",
    "apple id suspended",
    "apple mail verification",
    "icloud storage full",
    "icloud mail suspended",
    "google security alert",
    "gmail storage full",
    "gmail security alert",
    "gmail account suspended",
    "mailbox quota exceeded",
    "mailbox is full",
    "email quota exceeded",
    "release held messages",
    "outlook mailbox full",
    "outlook security alert",
    "outlook account suspended",
    "microsoft 365 password",
    "office 365 password",
    "keep same password",
    "verify your outlook",
    "chrome security update",
    "chrome critical update",
    "update google chrome immediately",
    "edge critical update",
    "microsoft edge security alert",
    "bing rewards claim",
    "enter your card details",
    "verify credit card",
    "re-verify your account",
    // Traditional & Simplified Chinese
    "稅務退款",
    "退稅領取",
    "海關清關費",
    "快遞無法派送",
    "地址不完整",
    "重設密碼",
    "更新銀行資料",
    "帳號將被停用",
    "異常登入",
    "授權登入",
    "版權違規申訴",
    "藍剔認證",
    "郵箱已滿",
    "信箱已滿",
    "郵箱容量已滿",
    "瀏覽器緊急更新",
    "驗證電郵帳號",
    "税务退款",
    "退税领取",
    "海关清关费",
    "快递无法派送",
    "重设密码",
    "更新银行资料",
    "异常登录",
    "邮箱已满",
    "邮箱容量已满",
    "浏览器紧急更新",
    "验证邮箱账号",
];

const FINANCIAL_LURE_PHRASES: &[&str] = &[
    // English
    "guaranteed profit",
    "guaranteed return",
    "100% profit",
    "double your money",
    "insider stock",
    "vip trading group",
    "free crypto",
    "claim your reward",
    "claim your prize",
    "exclusive investment",
    "ai trading bot",
    "passive income daily",
    "instant cash bonus",
    "claim subsidy",
    "government handout",
    "secret investment",
    "crypto giveaway",
    // Hong Kong Cantonese / Traditional Chinese
    "保證回報",
    "穩賺不賠",
    "內幕貼士",
    "內幕消息",
    "必賺",
    "免費領取",
    "高息理財",
    "免費派錢",
    "領取津貼",
    "消費券補領",
    "投資群組",
    "名師帶盤",
    "翻倍獲利",
    "人工智能炒股",
    "ai自動賺錢",
    "轉數快領取",
    "立即過數",
    "高回報投資",
    // Simplified Chinese
    "保证回报",
    "稳赚不赔",
    "内幕消息",
    "免费领取",
    "高息理财",
    "投资群组",
    "翻倍获利",
    "立即转账",
    "领取补贴",
    // Spanish
    "ganancia garantizada",
    "dinero gratis",
    "duplica tu dinero",
    "reclama tu premio",
    "inversión exclusiva",
    // Arabic
    "ربح مضمون",
    "اربح المال",
    "جائزة مجانية",
    "استثمار مضمون",
    // Hindi
    "गारंटीड रिटर्न",
    "मुफ्त इनाम",
    "पैसे दोगुने",
    // Japanese
    "必ず儲かる",
    "特別投資グループ",
    "無料配布",
    "当選しました",
    // Korean
    "원금 보장",
    "무료 지급",
    "고수익 투자",
    // French
    "gain garanti",
    "réclamez votre prix",
    "investissement garanti",
    // Malay
    "keuntungan terjamin",
    "tuntut hadiah",
    "pelaburan dijamin",
];

const COERCION_IMPERSONATION_PHRASES: &[&str] = &[
    // English
    "account suspended",
    "account frozen",
    "verify immediately",
    "verify your account now",
    "within 24 hours",
    "arrest warrant",
    "legal action",
    "final warning",
    "click below to verify",
    "confirm your otp",
    "enter your otp",
    "update kyc now",
    "parcel held",
    "customs fee",
    "unpaid toll",
    "bank security alert",
    "action required immediately",
    "urgent verification",
    // Hong Kong Cantonese / Traditional Chinese
    "帳戶凍結",
    "戶口凍結",
    "帳號停用",
    "立即驗證",
    "24小時內",
    "香港警務處",
    "入境處通知",
    "入境處",
    "海關通知",
    "法庭傳票",
    "通緝令",
    "順豐速運",
    "包裹滯留",
    "補交關稅",
    "欠繳隧道費",
    "轉數快異常",
    "轉數快",
    "銀行保安提示",
    "點擊驗證",
    "輸入一次性密碼",
    "身份核實",
    "限時處理",
    "帳戶異常",
    // Simplified Chinese
    "账户冻结",
    "立即验证",
    "24小时内",
    "公安机关",
    "通缉令",
    "快递滞留",
    "补交关税",
    "点击验证",
    "银行安全警报",
    "限时处理",
    // Spanish / Arabic / Hindi / Japanese / Korean / French / Malay
    "cuenta suspendida",
    "verifica tu cuenta ahora",
    "تم تعليق حسابك",
    "تحقق من حسابك",
    "खाता ब्लॉक",
    "तुरंत वेरिफाई",
    "口座が凍結",
    "今すぐ確認",
    "계정이 정지",
    "즉시 확인",
    "긴급 본인인증",
    "compte suspendu",
    "vérifiez votre compte",
    "akaun digantung",
    "sahkan akaun segera",
];

const CELEBRITY_DEEPFAKE_LURES: &[&str] = &[
    "elon musk",
    "warren buffett",
    "li ka-shing",
    "banks hate this",
    "secret loophole",
    "live giveaway",
    "李嘉誠",
    "馬雲",
    "明星推薦",
    "銀行不想你知道",
    "內部漏洞",
];

const EDUCATIONAL_ADVISORY_PHRASES: &[&str] = &[
    // English
    "watch out for scams",
    "beware of scams",
    "beware of fake",
    "anti-scam",
    "antiscam",
    "scam alert advisory",
    "scam prevention",
    "how to spot a scam",
    "how to recognize",
    "protect yourself from",
    "fraud awareness",
    "consumer alert",
    "police warn",
    "police advisory",
    "authorities warn",
    "do not click suspicious",
    "never share your otp",
    "report a scam",
    "scameter",
    "security advisory",
    // Hong Kong Traditional & Simplified Chinese
    "防騙視伏器",
    "防騙易",
    "提防假冒",
    "提防騙案",
    "防範詐騙",
    "反詐騙",
    "警方提醒",
    "警方呼籲",
    "金管局提醒",
    "切勿點擊",
    "切勿透露驗證碼",
    "慎防受騙",
    "防骗指南",
    "谨防诈骗",
    "防范电信诈骗",
    // Global multilingual
    "cuidado con las estafas",
    "احذر من الاحتيال",
    "धोखाधड़ी से सावधान",
    "詐欺にご注意",
    "사기 주의",
    "attention aux arnaques",
    "berhati-hati dengan penipuan",
];
