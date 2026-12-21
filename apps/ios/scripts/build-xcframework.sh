#!/usr/bin/env bash
set -euo pipefail

# Builds `core-rust/crates/verishield-ffi` for Apple iOS device (aarch64-apple-ios)
# and iOS Simulator (aarch64-apple-ios-sim) and packages `VeriShieldCore.xcframework`
# alongside `VeriShieldFFI.h` and `module.modulemap`.
#
# Usage:
#   ./scripts/build-xcframework.sh            # Builds device + arm64 simulator XCFramework
#   ./scripts/build-xcframework.sh --sim-only # Fast arm64 simulator-only XCFramework

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${IOS_DIR}/../.." && pwd)"
RUST_DIR="${REPO_ROOT}/core-rust"
BRIDGE_DIR="${IOS_DIR}/VeriShield/Bridge"
OUT_DIR="${IOS_DIR}/Frameworks"
STAGE_DIR="${IOS_DIR}/build/xcframework-headers"
XCFRAMEWORK_PATH="${OUT_DIR}/VeriShieldCore.xcframework"

SIM_ONLY=false
if [[ "${1:-}" == "--sim-only" ]]; then
  SIM_ONLY=true
fi

echo "==> Checking prerequisites..."
command -v cargo >/dev/null 2>&1 || { echo "ERROR: cargo not found in PATH." >&2; exit 1; }
command -v rustup >/dev/null 2>&1 || { echo "ERROR: rustup not found in PATH." >&2; exit 1; }
command -v xcodebuild >/dev/null 2>&1 || { echo "ERROR: xcodebuild requires macOS with Xcode installed." >&2; exit 1; }

if [[ ! -f "${BRIDGE_DIR}/VeriShieldFFI.h" ]] || [[ ! -f "${BRIDGE_DIR}/module.modulemap" ]]; then
  echo "ERROR: Missing VeriShieldFFI.h or module.modulemap in ${BRIDGE_DIR}." >&2
  exit 1
fi

echo "==> Installing required Rust iOS targets..."
rustup target add aarch64-apple-ios-sim
if [[ "${SIM_ONLY}" == "false" ]]; then
  rustup target add aarch64-apple-ios
fi

echo "==> Building verishield-ffi for aarch64-apple-ios-sim (release)..."
cargo build --manifest-path "${RUST_DIR}/Cargo.toml" --release -p verishield-ffi --target aarch64-apple-ios-sim

SIM_LIB="${RUST_DIR}/target/aarch64-apple-ios-sim/release/libverishield_ffi.a"
if [[ ! -f "${SIM_LIB}" ]]; then
  echo "ERROR: Expected static library at ${SIM_LIB}." >&2
  exit 1
fi

DEVICE_LIB="${RUST_DIR}/target/aarch64-apple-ios/release/libverishield_ffi.a"
if [[ "${SIM_ONLY}" == "false" ]]; then
  echo "==> Building verishield-ffi for aarch64-apple-ios (release)..."
  cargo build --manifest-path "${RUST_DIR}/Cargo.toml" --release -p verishield-ffi --target aarch64-apple-ios
  if [[ ! -f "${DEVICE_LIB}" ]]; then
    echo "ERROR: Expected static library at ${DEVICE_LIB}." >&2
    exit 1
  fi
fi

echo "==> Staging C-ABI headers and modulemap..."
rm -rf "${STAGE_DIR}" "${XCFRAMEWORK_PATH}"
mkdir -p "${STAGE_DIR}" "${OUT_DIR}"
cp "${BRIDGE_DIR}/VeriShieldFFI.h" "${STAGE_DIR}/VeriShieldFFI.h"
cp "${BRIDGE_DIR}/module.modulemap" "${STAGE_DIR}/module.modulemap"

echo "==> Packaging VeriShieldCore.xcframework..."
if [[ "${SIM_ONLY}" == "true" ]]; then
  xcodebuild -create-xcframework \
    -library "${SIM_LIB}" -headers "${STAGE_DIR}" \
    -output "${XCFRAMEWORK_PATH}"
else
  xcodebuild -create-xcframework \
    -library "${DEVICE_LIB}" -headers "${STAGE_DIR}" \
    -library "${SIM_LIB}" -headers "${STAGE_DIR}" \
    -output "${XCFRAMEWORK_PATH}"
fi

echo "==> Success: Built ${XCFRAMEWORK_PATH}"
echo "    To link against Rust FFI in Xcode, add VeriShieldCore.xcframework and define VERISHIELD_FFI_LINKED."
