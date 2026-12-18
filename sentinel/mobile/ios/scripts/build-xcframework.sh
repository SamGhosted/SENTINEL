#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Builds the Rust core for iOS (device, simulator) and macOS (for `swift
# test`), generates the Swift bindings and packs an XCFramework. Needs a Mac
# with Xcode and the Rust targets aarch64-apple-ios, aarch64-apple-ios-sim,
# aarch64-apple-darwin. Usage: sentinel/mobile/ios/scripts/build-xcframework.sh
set -euo pipefail
IOS="$(cd "$(dirname "$0")/.." && pwd)"
WS="$IOS/../.."
cd "$WS"
for t in aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin; do
  cargo build -p sentinel-ffi --release --target "$t"
done
GEN="$IOS/Generated/SentinelFFI"
HDR="$IOS/build/headers"
rm -rf "$GEN" "$HDR" "$IOS/build/SentinelCore.xcframework"
mkdir -p "$GEN" "$HDR"
cargo run -q -p sentinel-ffi --bin uniffi-bindgen -- generate \
  --library target/aarch64-apple-darwin/release/libsentinel_ffi.a \
  --language swift --no-format --out-dir "$IOS/build/swift"
cp "$IOS/build/swift/SentinelFFI.swift" "$GEN/"
cp "$IOS/build/swift/SentinelFFIFFI.h" "$HDR/"
cp "$IOS/build/swift/SentinelFFIFFI.modulemap" "$HDR/module.modulemap"
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libsentinel_ffi.a -headers "$HDR" \
  -library target/aarch64-apple-ios-sim/release/libsentinel_ffi.a -headers "$HDR" \
  -library target/aarch64-apple-darwin/release/libsentinel_ffi.a -headers "$HDR" \
  -output "$IOS/build/SentinelCore.xcframework"
echo "XCFramework: $IOS/build/SentinelCore.xcframework"
