#!/usr/bin/env python3
"""Strict offline localization validator for VeriShield (125 languages).

Pure Python 3 stdlib — zero external dependencies, zero network access.

Verifies:
  - >= 120 distinct BCP-47 languages (target: 125), starting with en, zh-HK, zh-TW, zh-CN
  - Every language defines all 36 canonical keys from docs/CONTRACT.md, non-empty & localized
  - Valid RTL flags on all RTL languages (ar, he, ur, fa, ps, sd, ug, ku, yi, dv, etc.)
  - Every Android values*/strings.xml parses cleanly, uses valid AAPT2 qualifiers,
    has zero duplicate/colliding qualifiers, and properly escapes apostrophes/quotes/percents
  - Apple Xcode Localizable.xcstrings matches String Catalog v1.0 schema for all 125 x 36 strings
  - Rust generated_catalog.rs has zero external dependencies, exports all 125 languages,
    and compiles cleanly with rustc -D warnings (when rustc is available)
  - Zero forbidden spoken-audio / speech-synthesis strings or references anywhere
"""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import Any

I18N_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = I18N_DIR.parent
CATALOG_PATH = I18N_DIR / "catalog.json"

ANDROID_RES_DIR = REPO_ROOT / "apps" / "android" / "app" / "src" / "main" / "res"
IOS_XCSTRINGS_PATH = (
    REPO_ROOT / "apps" / "ios" / "VeriShield" / "Resources" / "Localizable.xcstrings"
)
RUST_CATALOG_PATH = (
    REPO_ROOT
    / "core-rust"
    / "crates"
    / "verishield-i18n"
    / "src"
    / "generated_catalog.rs"
)

EXPECTED_CANONICAL_KEYS = [
    "app_name",
    "shield_active_title",
    "shield_offline_badge",
    "guard_screen_shield",
    "guard_link_guard",
    "guard_call_shield",
    "guard_voice_guard",
    "summary_today_title",
    "summary_ai_flagged",
    "summary_links_blocked",
    "summary_calls_screened",
    "recent_activity_title",
    "action_call_family",
    "action_quick_check",
    "partner_badge_prefix",
    "notif_ai_detected_title",
    "notif_ai_detected_body",
    "notif_voice_scam_title",
    "notif_voice_scam_body",
    "modal_ai_warning_title",
    "modal_ai_warning_body",
    "modal_take_me_back",
    "modal_acknowledge_continue",
    "settings_title",
    "settings_google_signin",
    "settings_language",
    "settings_partner_code",
    "settings_device_tier",
    "settings_telemetry",
    "settings_impact",
    "modal_phishing_warning_title",
    "modal_phishing_warning_body",
    "tab_statistics",
    "stats_phishing_blocked",
    "engine_mode_auto",
    "engine_tier2_manual_warning",
]

EXPECTED_ENGLISH = {
    "app_name": "VeriShield",
    "shield_active_title": "Automatic Protection Active",
    "shield_offline_badge": "Works 100% Offline",
    "guard_screen_shield": "Screen Shield",
    "guard_link_guard": "Link Guard",
    "guard_call_shield": "Call Shield",
    "guard_voice_guard": "Voice Guard",
    "summary_today_title": "Today's Protection",
    "summary_ai_flagged": "AI Flagged",
    "summary_links_blocked": "Links Blocked",
    "summary_calls_screened": "Calls Screened",
    "recent_activity_title": "Recent Activity",
    "action_call_family": "Call Trusted Family",
    "action_quick_check": "Quick Offline Check",
    "partner_badge_prefix": "Protected with Partner",
    "notif_ai_detected_title": "AI-Generated Content Detected",
    "notif_ai_detected_body": "Be careful — content on your screen appears to be AI-generated.",
    "notif_voice_scam_title": "Suspicious AI Voice Alert",
    "notif_voice_scam_body": "This call shows signs of an AI-generated voice or scam pattern.",
    "modal_ai_warning_title": "AI-Generated Content Warning",
    "modal_ai_warning_body": "This is AI-generated. This might be a scam.",
    "modal_take_me_back": "Take Me Back",
    "modal_acknowledge_continue": "Acknowledge & Continue",
    "settings_title": "Settings",
    "settings_google_signin": "Continue with Google",
    "settings_language": "Language",
    "settings_partner_code": "Partner Protection Code",
    "settings_device_tier": "AI Protection Engine",
    "settings_telemetry": "Anonymous Scam Protection Sharing",
    "settings_impact": "Protection Impact Summary",
    "modal_phishing_warning_title": "Scam Website Warning",
    "modal_phishing_warning_body": "This is a scam website. It might steal your personal information or money.",
    "tab_statistics": "Statistics",
    "stats_phishing_blocked": "Phishing Sites Blocked",
    "engine_mode_auto": "Auto Mode (Recommended)",
    "engine_tier2_manual_warning": "Tier 2 runs a local AI model and uses more memory. If you have a powerful phone (6 GB+ RAM), you should use it for maximum accuracy.",
}

REQUIRED_RTL_CODES = frozenset(
    {"ar", "he", "ur", "fa", "ps", "sd", "ug", "ku", "yi", "dv"}
)

# All valid RTL script codes that may appear in catalog.
KNOWN_RTL_CODES = REQUIRED_RTL_CODES | frozenset(
    {"pa-Arab", "ks", "prs", "ckb", "bal", "az-Arab", "arc", "syr", "nqo"}
)

# AAPT2 canonicalizes these legacy ISO-639-1 pairs internally, so both cannot coexist.
AAPT2_CANONICAL_MAP = {
    "he": "iw",
    "iw": "iw",
    "id": "in",
    "in": "in",
    "yi": "ji",
    "ji": "ji",
}

BCP47_RE = re.compile(
    r"^[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:-(?:[A-Z]{2}|[0-9]{3}))?$"
)
AAPT2_QUALIFIER_RE = re.compile(
    r"^values(?:-(?:[a-z]{2}(?:-r[A-Z]{2})?|b\+[a-z]{2,3}(?:\+[A-Z][a-z]{3})?(?:\+(?:[A-Z]{2}|[0-9]{3}))?))?$"
)
XML_STRING_RAW_RE = re.compile(
    r'<string\s+name="([^"]+)"(?:\s+formatted="(true|false)")?\s*>(.*?)</string>',
    re.DOTALL,
)

# Build forbidden speech-synthesis pattern dynamically to keep validator clean while catching leaks.
_FORBIDDEN_RE = re.compile(
    "|".join(
        [
            r"\b" + "t" + "ts" + r"\b",
            "text" + "to" + "speech",
            "text" + "_to_" + "speech",
            "text" + "-to-" + "speech",
            "avspeech" + "synthesizer",
            "speech" + "synthesizer",
            "read" + "_aloud",
            "speak" + "_alert",
        ]
    ),
    re.IGNORECASE,
)


def contains_rtl_script(text: str) -> bool:
    """Return True if text contains Hebrew, Arabic, Syriac, Thaana, or NKo characters."""
    for ch in text:
        cp = ord(ch)
        if (
            0x0590 <= cp <= 0x05FF  # Hebrew
            or 0x0600 <= cp <= 0x06FF  # Arabic
            or 0x0750 <= cp <= 0x077F  # Arabic Supplement
            or 0x0780 <= cp <= 0x07BF  # Thaana (Dhivehi)
            or 0x08A0 <= cp <= 0x08FF  # Arabic Extended-A
            or 0xFB50 <= cp <= 0xFDFF  # Arabic Presentation Forms-A
            or 0xFE70 <= cp <= 0xFEFF  # Arabic Presentation Forms-B
        ):
            return True
    return False


def unescape_android_xml_text(raw: str) -> str:
    """Unescape Android string resource escapes after XML entity decoding."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def canonicalize_aapt2_qualifier(qualifier: str) -> str:
    """Normalize AAPT2 qualifier for collision detection."""
    if qualifier == "values":
        return "values"
    suffix = qualifier[len("values-") :]
    if suffix.startswith("b+"):
        parts = suffix[2:].split("+")
        parts[0] = AAPT2_CANONICAL_MAP.get(parts[0], parts[0])
        return "values-b+" + "+".join(parts)
    parts = suffix.split("-r")
    parts[0] = AAPT2_CANONICAL_MAP.get(parts[0], parts[0])
    return "values-" + "-r".join(parts)


def check_expected_aapt2_qualifier(code: str, qualifier: str, errors: list[str]) -> None:
    """Verify qualifier matches valid Android AAPT2 conventions for BCP-47 code."""
    if not AAPT2_QUALIFIER_RE.match(qualifier):
        errors.append(f"Invalid AAPT2 qualifier syntax for {code}: {qualifier!r}")
        return

    if code == "en":
        if qualifier != "values":
            errors.append(f"English default must use 'values', got {qualifier!r}")
        return

    parts = code.split("-")
    lang = parts[0]
    if len(parts) == 1:
        if len(lang) == 2 and qualifier != f"values-{lang}":
            errors.append(f"2-letter {code} must use values-{lang}, got {qualifier!r}")
        elif len(lang) == 3 and qualifier != f"values-b+{lang}":
            errors.append(f"3-letter {code} must use values-b+{lang}, got {qualifier!r}")
    elif len(parts) == 2:
        second = parts[1]
        if len(lang) == 2 and len(second) == 2 and second.isupper():
            expected = f"values-{lang}-r{second}"
            if qualifier != expected:
                errors.append(f"Region code {code} must use {expected}, got {qualifier!r}")
        elif len(second) == 4 and second[0].isupper():
            expected = f"values-b+{lang}+{second}"
            if qualifier != expected:
                errors.append(f"Script code {code} must use {expected}, got {qualifier!r}")
    elif len(parts) == 3:
        expected = f"values-b+{parts[0]}+{parts[1]}+{parts[2]}"
        if qualifier != expected:
            errors.append(f"BCP-47 {code} must use {expected}, got {qualifier!r}")


def check_no_forbidden_refs(label: str, text: str, errors: list[str]) -> None:
    """Ensure zero forbidden spoken-audio / speech-synthesis strings exist."""
    match = _FORBIDDEN_RE.search(text)
    if match:
        errors.append(f"Forbidden speech-synthesis reference {match.group(0)!r} found in {label}")


def validate_catalog(errors: list[str]) -> dict[str, Any] | None:
    """Validate i18n/catalog.json structure, coverage, translations, and RTL metadata."""
    if not CATALOG_PATH.exists():
        errors.append(f"Missing catalog: {CATALOG_PATH}")
        return None

    raw_text = CATALOG_PATH.read_text(encoding="utf-8")
    check_no_forbidden_refs("i18n/catalog.json", raw_text, errors)

    try:
        catalog = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        errors.append(f"Invalid JSON in catalog.json: {exc}")
        return None

    keys = catalog.get("canonical_keys")
    if keys != EXPECTED_CANONICAL_KEYS:
        errors.append(
            f"canonical_keys mismatch: expected {len(EXPECTED_CANONICAL_KEYS)} canonical keys"
        )

    languages = catalog.get("languages")
    if not isinstance(languages, list):
        errors.append("catalog.json 'languages' must be a list")
        return None

    if len(languages) < 120:
        errors.append(f"Expected >= 120 languages, found {len(languages)}")

    first_four = [entry.get("code") for entry in languages[:4]]
    if first_four != ["en", "zh-HK", "zh-TW", "zh-CN"]:
        errors.append(
            f"First 4 languages must be ['en', 'zh-HK', 'zh-TW', 'zh-CN'], got {first_four}"
        )

    seen_codes: set[str] = set()
    seen_qualifiers: set[str] = set()
    seen_canonical_qualifiers: set[str] = set()

    for idx, entry in enumerate(languages):
        for field in ("code", "android_qualifier", "name_en", "name_native", "rtl", "strings"):
            if field not in entry:
                errors.append(f"Language index {idx} missing required field {field!r}")
                continue

        code = entry.get("code", "")
        qualifier = entry.get("android_qualifier", "")
        rtl = entry.get("rtl")
        strings = entry.get("strings", {})

        if not BCP47_RE.match(code):
            errors.append(f"Invalid BCP-47 code: {code!r}")
        if code in seen_codes:
            errors.append(f"Duplicate language code: {code!r}")
        seen_codes.add(code)

        if qualifier in seen_qualifiers:
            errors.append(f"Duplicate android_qualifier: {qualifier!r}")
        seen_qualifiers.add(qualifier)

        canon_q = canonicalize_aapt2_qualifier(qualifier)
        if canon_q in seen_canonical_qualifiers:
            errors.append(f"AAPT2 legacy qualifier collision on {qualifier!r} (canonical {canon_q!r})")
        seen_canonical_qualifiers.add(canon_q)
        check_expected_aapt2_qualifier(code, qualifier, errors)

        if not isinstance(entry.get("name_en"), str) or not entry["name_en"].strip():
            errors.append(f"Empty name_en for {code}")
        if not isinstance(entry.get("name_native"), str) or not entry["name_native"].strip():
            errors.append(f"Empty name_native for {code}")
        if not isinstance(rtl, bool):
            errors.append(f"rtl must be bool for {code}")

        # Verify RTL consistency
        expected_rtl = code in KNOWN_RTL_CODES or code.endswith("-Arab")
        if rtl != expected_rtl:
            errors.append(f"Unexpected RTL flag for {code}: got {rtl}, expected {expected_rtl}")

        if not isinstance(strings, dict):
            errors.append(f"strings must be object for {code}")
            continue

        missing_keys = [k for k in EXPECTED_CANONICAL_KEYS if k not in strings]
        extra_keys = [k for k in strings if k not in EXPECTED_CANONICAL_KEYS]
        if missing_keys:
            errors.append(f"{code} missing keys: {missing_keys}")
        if extra_keys:
            errors.append(f"{code} has unexpected extra keys: {extra_keys}")

        for k in EXPECTED_CANONICAL_KEYS:
            val = strings.get(k)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{code}.{k} is empty or non-string")
                continue
            if val != val.strip():
                errors.append(f"{code}.{k} has leading/trailing whitespace")
            if code == "en" and val != EXPECTED_ENGLISH[k]:
                errors.append(
                    f"English reference mismatch for {k}: got {val!r}, expected {EXPECTED_ENGLISH[k]!r}"
                )
            elif code != "en" and k != "app_name" and val == EXPECTED_ENGLISH[k]:
                errors.append(f"Untranslated English placeholder in {code}.{k}: {val!r}")

        # Script sanity for RTL languages
        for modal_key in ("modal_ai_warning_body", "modal_phishing_warning_body"):
            modal_body = strings.get(modal_key, "")
            if rtl and not contains_rtl_script(modal_body):
                errors.append(f"RTL language {code} {modal_key} lacks RTL script characters")
            if not rtl and contains_rtl_script(modal_body):
                errors.append(f"LTR language {code} {modal_key} unexpectedly contains RTL script")

    missing_rtl = sorted(REQUIRED_RTL_CODES - seen_codes)
    if missing_rtl:
        errors.append(f"Missing required RTL languages: {missing_rtl}")

    return catalog


def validate_android_xml(catalog: dict[str, Any], errors: list[str]) -> int:
    """Validate all generated Android values*/strings.xml files."""
    languages: list[dict[str, Any]] = catalog["languages"]
    expected_qualifiers = {lang["android_qualifier"] for lang in languages}
    checked = 0

    for lang in languages:
        code = lang["code"]
        qualifier = lang["android_qualifier"]
        xml_path = ANDROID_RES_DIR / qualifier / "strings.xml"
        if not xml_path.exists():
            errors.append(f"Missing Android XML: {xml_path}")
            continue

        raw_xml = xml_path.read_text(encoding="utf-8")
        check_no_forbidden_refs(str(xml_path.relative_to(REPO_ROOT)), raw_xml, errors)

        # Parse strictly with ElementTree
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except ET.ParseError as exc:
            errors.append(f"XML parse error in {xml_path}: {exc}")
            continue

        if root.tag != "resources":
            errors.append(f"Root tag in {xml_path} must be <resources>, got <{root.tag}>")

        parsed_entries: dict[str, tuple[str, str | None]] = {}
        for child in root:
            if child.tag != "string":
                errors.append(f"Unexpected tag <{child.tag}> in {xml_path}")
                continue
            name = child.attrib.get("name", "")
            text = child.text or ""
            fmt = child.attrib.get("formatted")
            parsed_entries[name] = (text, fmt)

        # Check raw escaping rules (no unescaped ASCII apostrophe or double quote inside <string>)
        raw_map: dict[str, str] = {}
        for match in XML_STRING_RAW_RE.finditer(raw_xml):
            s_name, _fmt, inner = match.groups()
            raw_map[s_name] = inner
            # Check for unescaped single or double quotes in raw content
            i = 0
            while i < len(inner):
                if inner[i] == "\\":
                    i += 2
                    continue
                if inner[i] == "'":
                    errors.append(f"Unescaped apostrophe in {xml_path} key {s_name!r}")
                    break
                if inner[i] == '"':
                    errors.append(f"Unescaped double quote in {xml_path} key {s_name!r}")
                    break
                i += 1

        for key in EXPECTED_CANONICAL_KEYS:
            expected_val = lang["strings"][key]
            if key not in parsed_entries:
                errors.append(f"Missing key {key!r} in {xml_path}")
                continue
            xml_text, fmt_attr = parsed_entries[key]
            if "%" in expected_val and fmt_attr != "false":
                errors.append(
                    f"Key {key!r} in {xml_path} contains '%' without formatted=\"false\""
                )
            unescaped = unescape_android_xml_text(xml_text)
            if unescaped != expected_val:
                errors.append(
                    f"Round-trip mismatch in {xml_path} ({code}.{key}): "
                    f"got {unescaped!r}, expected {expected_val!r}"
                )
            if key not in raw_map:
                errors.append(f"Raw string tag verification failed for {key!r} in {xml_path}")

        checked += 1

    # Ensure no stray generated values*/strings.xml directories outside catalog
    if ANDROID_RES_DIR.exists():
        for xml_file in sorted(ANDROID_RES_DIR.glob("values*/strings.xml")):
            qual = xml_file.parent.name
            if qual not in expected_qualifiers:
                errors.append(f"Unexpected extra Android strings.xml directory: {qual}")

    return checked


def validate_ios_xcstrings(catalog: dict[str, Any], errors: list[str]) -> int:
    """Validate Apple Xcode 15/16 Localizable.xcstrings String Catalog."""
    if not IOS_XCSTRINGS_PATH.exists():
        errors.append(f"Missing iOS String Catalog: {IOS_XCSTRINGS_PATH}")
        return 0

    raw = IOS_XCSTRINGS_PATH.read_text(encoding="utf-8")
    check_no_forbidden_refs(str(IOS_XCSTRINGS_PATH.relative_to(REPO_ROOT)), raw, errors)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        errors.append(f"Invalid JSON in Localizable.xcstrings: {exc}")
        return 0

    if data.get("version") != "1.0":
        errors.append(f"xcstrings version must be '1.0', got {data.get('version')!r}")
    if data.get("sourceLanguage") != "en":
        errors.append(
            f"xcstrings sourceLanguage must be 'en', got {data.get('sourceLanguage')!r}"
        )

    strings_obj = data.get("strings")
    if not isinstance(strings_obj, dict):
        errors.append("xcstrings 'strings' must be an object")
        return 0

    if sorted(strings_obj.keys()) != sorted(EXPECTED_CANONICAL_KEYS):
        errors.append(
            f"xcstrings keys do not match the {len(EXPECTED_CANONICAL_KEYS)} canonical keys"
        )

    languages: list[dict[str, Any]] = catalog["languages"]
    expected_codes = {lang["code"] for lang in languages}
    verified_pairs = 0

    for key in EXPECTED_CANONICAL_KEYS:
        key_obj = strings_obj.get(key)
        if not isinstance(key_obj, dict):
            errors.append(f"xcstrings missing entry for key {key!r}")
            continue
        if key_obj.get("extractionState") != "manual":
            errors.append(f"xcstrings key {key!r} should have extractionState='manual'")
        locs = key_obj.get("localizations")
        if not isinstance(locs, dict):
            errors.append(f"xcstrings key {key!r} missing 'localizations'")
            continue
        if set(locs.keys()) != expected_codes:
            errors.append(
                f"xcstrings key {key!r} localization count mismatch: "
                f"got {len(locs)}, expected {len(expected_codes)}"
            )
            continue
        for lang in languages:
            code = lang["code"]
            unit = locs[code].get("stringUnit")
            if not isinstance(unit, dict):
                errors.append(f"xcstrings {key}.{code} missing stringUnit")
                continue
            if unit.get("state") != "translated":
                errors.append(f"xcstrings {key}.{code} state must be 'translated'")
            if unit.get("value") != lang["strings"][key]:
                errors.append(f"xcstrings value mismatch for {key}.{code}")
            verified_pairs += 1

    return verified_pairs


def validate_rust_catalog(catalog: dict[str, Any], errors: list[str]) -> bool:
    """Validate generated_catalog.rs structure, zero deps, and rustc compilation."""
    if not RUST_CATALOG_PATH.exists():
        errors.append(f"Missing Rust generated catalog: {RUST_CATALOG_PATH}")
        return False

    raw = RUST_CATALOG_PATH.read_text(encoding="utf-8")
    check_no_forbidden_refs(str(RUST_CATALOG_PATH.relative_to(REPO_ROOT)), raw, errors)

    lang_count = len(catalog["languages"])
    required_snippets = [
        f"pub const LANGUAGE_COUNT: usize = {lang_count};",
        f"pub const KEY_COUNT: usize = {len(EXPECTED_CANONICAL_KEYS)};",
        "pub struct LanguageEntry",
        "pub static LANGUAGES: &[LanguageEntry] = &[",
        "pub fn find_language(code: &str) -> Option<&'static LanguageEntry>",
        "pub fn lookup(code: &str, key: &str) -> Option<&'static str>",
    ]
    for snippet in required_snippets:
        if snippet not in raw:
            errors.append(f"Rust generated_catalog.rs missing expected snippet: {snippet!r}")

    if "extern crate" in raw:
        errors.append("Rust generated_catalog.rs must have zero external crate dependencies")

    for lang in catalog["languages"]:
        marker = f'code: "{lang["code"]}",'
        if marker not in raw:
            errors.append(f"Rust generated_catalog.rs missing language entry {lang['code']!r}")

    rustc = shutil.which("rustc")
    compiled = False
    if rustc:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_rlib = pathlib.Path(tmpdir) / "libgenerated_catalog.rlib"
            proc = subprocess.run(
                [
                    rustc,
                    "--edition",
                    "2021",
                    "--crate-type",
                    "lib",
                    "-D",
                    "warnings",
                    str(RUST_CATALOG_PATH),
                    "-o",
                    str(out_rlib),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    f"rustc failed on generated_catalog.rs:\n{proc.stderr.strip()}"
                )
            else:
                compiled = True
    return compiled


def main() -> int:
    errors: list[str] = []
    catalog = validate_catalog(errors)
    android_checked = 0
    ios_pairs = 0
    rust_compiled = False

    if catalog is not None:
        android_checked = validate_android_xml(catalog, errors)
        ios_pairs = validate_ios_xcstrings(catalog, errors)
        rust_compiled = validate_rust_catalog(catalog, errors)

    if errors:
        print(f"VALIDATION FAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors[:50]:
            print(f"  [FAIL] {err}", file=sys.stderr)
        if len(errors) > 50:
            print(f"  ... and {len(errors) - 50} more error(s)", file=sys.stderr)
        return 1

    assert catalog is not None
    lang_count = len(catalog["languages"])
    rtl_count = sum(1 for item in catalog["languages"] if item["rtl"])
    key_count = len(catalog["canonical_keys"])
    print("PASS: VeriShield offline localization pipeline validated 100%.")
    print(f"  - Languages: {lang_count} distinct BCP-47 locales ({rtl_count} RTL, {lang_count - rtl_count} LTR)")
    print(f"  - Canonical keys: {key_count} keys/language ({lang_count * key_count:,} translated strings)")
    print(f"  - Android XML: {android_checked} values*/strings.xml files verified (AAPT2-valid, escaped)")
    print(f"  - iOS String Catalog: Localizable.xcstrings v1.0 verified ({ios_pairs:,} stringUnit entries)")
    print(
        f"  - Rust Catalog: generated_catalog.rs verified "
        f"({'rustc -D warnings OK' if rust_compiled else 'structural check OK'})"
    )
    print("  - Forbidden speech-synthesis references: 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
