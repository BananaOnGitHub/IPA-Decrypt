#!/bin/bash
# Build the pinned StockDevice Rust ABI for iPhone and simulator, then package
# an XCFramework. Requires cargo, rustup targets aarch64-apple-ios and
# aarch64-apple-ios-sim, and Xcode's xcodebuild -create-xcframework.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
manifest="$root/apps/ios/StockDevice/rust/stockdevice-ffi/Cargo.toml"
headers="$root/apps/ios/StockDevice/include"
framework="$root/apps/ios/StockDevice/Vendor/StockDeviceFFI.xcframework"
target_dir="${STOCKDEVICE_CARGO_TARGET_DIR:-$root/.build-work/stockdevice-rust}"

cargo build --locked --release --manifest-path "$manifest" --target aarch64-apple-ios --target-dir "$target_dir"
cargo build --locked --release --manifest-path "$manifest" --target aarch64-apple-ios-sim --target-dir "$target_dir"

rm -rf "$framework"
mkdir -p "$(dirname "$framework")"
xcodebuild -create-xcframework \
  -library "$target_dir/aarch64-apple-ios/release/libstockdevice_ffi.a" \
  -headers "$headers" \
  -library "$target_dir/aarch64-apple-ios-sim/release/libstockdevice_ffi.a" \
  -headers "$headers" \
  -output "$framework"
echo "Built $framework"
