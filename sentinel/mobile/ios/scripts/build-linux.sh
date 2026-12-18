#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Linux build of the Swift layer for tests (no Mac needed): host build of
# the Rust core, generated bindings, and a module map for the C header.
# Then: swift test -Xlinker -L<workspace>/target/debug (printed below).
set -euo pipefail
IOS="$(cd "$(dirname "$0")/.." && pwd)"
WS="$(cd "$IOS/../.." && pwd)"
cd "$WS"
cargo build -p sentinel-ffi
rm -rf "$IOS/Generated/SentinelFFI" "$IOS/build/linux" "$IOS/build/swift"
mkdir -p "$IOS/Generated/SentinelFFI" "$IOS/build/linux"
cargo run -q -p sentinel-ffi --bin uniffi-bindgen -- generate \
  --library target/debug/libsentinel_ffi.so --language swift --no-format --out-dir "$IOS/build/swift"
cp "$IOS/build/swift/SentinelFFI.swift" "$IOS/Generated/SentinelFFI/"
cp "$IOS/build/swift/SentinelFFIFFI.h" "$IOS/build/linux/"
cat > "$IOS/build/linux/module.modulemap" <<MAP
module SentinelFFIFFI {
    header "SentinelFFIFFI.h"
    link "sentinel_ffi"
    export *
}
MAP
echo "$WS/target/debug"
