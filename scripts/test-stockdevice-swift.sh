#!/bin/bash
# Compile and run the StockDevice core tests against the real vendored
# ZIPFoundation snapshot. This is an offline host test; it does not touch a
# physical device or an Apple account.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/.build-work/tests-stockdevice"
mkdir -p "$out"
swiftc -parse-as-library -emit-module -emit-library -module-name ZIPFoundation \
  -o "$out/libZIPFoundation.dylib" "$root"/apps/ios/Vendor/ZIPFoundation/Sources/ZIPFoundation/*.swift
swiftc -parse-as-library -I "$out" \
  "$root/apps/ios/StockDevice/Core/PairingRecord.swift" \
  "$root/apps/ios/StockDevice/Core/PairingStore.swift" \
  "$root/apps/ios/StockDevice/Core/BackendError.swift" \
  "$root/apps/ios/StockDevice/Shared/HelperProtocol.swift" \
  "$root/apps/ios/StockDevice/Core/Signing.swift" \
  "$root/apps/ios/StockDevice/Core/HelperPackageBuilder.swift" \
  "$root/apps/ios/StockDevice/Core/HelperResultReader.swift" \
  "$root/apps/ios/StockDevice/Core/DecryptedIPAPublisher.swift" \
  "$root/apps/ios/StockDevice/Tests/StockDeviceCoreTests.swift" \
  -L "$out" -lZIPFoundation -Xlinker -rpath -Xlinker "$out" \
  -o "$out/StockDeviceCoreTests"
"$out/StockDeviceCoreTests"
