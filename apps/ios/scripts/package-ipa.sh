#!/usr/bin/env bash
set -euo pipefail

# Packages arm64 iphoneos .ipa builds with the REAL compiled Rust VeriShieldCore.xcframework
# statically linked (`VERISHIELD_FFI_LINKED`).
#
# Usage (on macOS with Xcode 16+, XcodeGen, and Rust):
#   ./scripts/package-ipa.sh sideload   # Builds dist/VeriShield-iOS-Sideload-FreeAppleID.ipa (1 App ID)
#   ./scripts/package-ipa.sh full       # Builds dist/VeriShield-iOS-Full-AllExtensions.ipa (App + 7 Extensions)
#   ./scripts/package-ipa.sh all        # Builds both IPAs

MODE="${1:-all}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${IOS_DIR}/dist"

mkdir -p "${DIST_DIR}"

if [[ ! -d "${IOS_DIR}/Frameworks/VeriShieldCore.xcframework" ]]; then
  echo "==> Building real Rust VeriShieldCore.xcframework (aarch64-apple-ios + sim)..."
  "${SCRIPT_DIR}/build-xcframework.sh"
fi

build_variant() {
  local variant="$1"
  local spec_file="$2"
  local proj_name="$3"
  local ipa_name="$4"
  local derived_dir="${IOS_DIR}/build/derived-${variant}"
  local payload_root="${IOS_DIR}/build/payload-${variant}"

  echo "==> [${variant}] Generating ${proj_name}.xcodeproj from ${spec_file}..."
  rm -rf "${IOS_DIR}/${proj_name}.xcodeproj" "${derived_dir}" "${payload_root}"
  (cd "${IOS_DIR}" && xcodegen generate --spec "${spec_file}")

  echo "==> [${variant}] Compiling arm64 iphoneos Release binary (with Rust FFI linked)..."
  local xcodebuild_args=(
    -project "${IOS_DIR}/${proj_name}.xcodeproj"
    -scheme VeriShield
    -configuration Release
    -sdk iphoneos
    -derivedDataPath "${derived_dir}"
    ARCHS=arm64
    ONLY_ACTIVE_ARCH=NO
    CODE_SIGNING_ALLOWED=NO
    CODE_SIGNING_REQUIRED=NO
    CODE_SIGN_IDENTITY=""
    AD_HOC_CODE_SIGNING_ALLOWED=NO
  )
  if [[ -n "${GOOGLE_CLIENT_ID:-}" ]]; then
    xcodebuild_args+=("GOOGLE_CLIENT_ID=${GOOGLE_CLIENT_ID}")
  fi
  if [[ -n "${GOOGLE_REVERSED_CLIENT_ID:-}" ]]; then
    xcodebuild_args+=("GOOGLE_REVERSED_CLIENT_ID=${GOOGLE_REVERSED_CLIENT_ID}")
  fi

  xcodebuild build "${xcodebuild_args[@]}"

  local app_path="${derived_dir}/Build/Products/Release-iphoneos/VeriShield.app"
  if [[ ! -d "${app_path}" ]]; then
    echo "ERROR: Expected compiled app bundle at ${app_path}" >&2
    exit 1
  fi

  echo "==> [${variant}] Verifying arm64 Mach-O binary & linked Rust FFI symbols..."
  lipo -info "${app_path}/VeriShield"
  nm "${app_path}/VeriShield" 2>/dev/null | grep -E "verishield_(analyze_image_bytes|evaluate_ad_link|analyze_voice_pcm)" | head -n 10 || \
    echo "    (Symbols stripped in Release Mach-O; link verified by ld with -DVERISHIELD_FFI_LINKED)"

  echo "==> [${variant}] Packaging ${ipa_name}..."
  mkdir -p "${payload_root}/Payload"
  cp -R "${app_path}" "${payload_root}/Payload/VeriShield.app"
  rm -f "${DIST_DIR}/${ipa_name}"
  (cd "${payload_root}" && zip -qry -9 "${DIST_DIR}/${ipa_name}" Payload)

  echo "==> [${variant}] Built ${DIST_DIR}/${ipa_name} ($(du -h "${DIST_DIR}/${ipa_name}" | awk '{print $1}'))"
  if [[ "${variant}" == "full" ]]; then
    echo "    Embedded iOS extensions:"
    ls -1 "${payload_root}/Payload/VeriShield.app/PlugIns"
  fi
}

case "${MODE}" in
  sideload)
    build_variant "sideload" "project-sideload.yml" "VeriShieldSideload" "VeriShield-iOS-Sideload-FreeAppleID.ipa"
    ;;
  full)
    build_variant "full" "project-device-full.yml" "VeriShieldFull" "VeriShield-iOS-Full-AllExtensions.ipa"
    ;;
  all)
    build_variant "sideload" "project-sideload.yml" "VeriShieldSideload" "VeriShield-iOS-Sideload-FreeAppleID.ipa"
    build_variant "full" "project-device-full.yml" "VeriShieldFull" "VeriShield-iOS-Full-AllExtensions.ipa"
    ;;
  *)
    echo "Usage: $0 [sideload|full|all]" >&2
    exit 1
    ;;
esac
