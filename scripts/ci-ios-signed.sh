#!/bin/bash
# Codemagic signed development IPA. Signing identities and the development
# profile for local.ipalab.app are supplied by Codemagic's ios_signing block;
# no certificate, profile or password is stored in Git.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

STOCKDEVICE_BUILD=1 STOCKDEVICE_SKIP_UNSIGNED_BUILD=1 bash scripts/ci-ios-baseline.sh

test -f apps/ios/App/StockDeviceHelper.ipa
test -d apps/ios/StockDevice/Vendor/StockDeviceFFI.xcframework

# Applies matching development certificate/provisioning profile to IPALab.
xcode-project use-profiles
xcode-project build-ipa --project "$root/apps/ios/IPALab.xcodeproj" --scheme IPALab

ipa="$(find build/ios/ipa -maxdepth 1 -name '*.ipa' -type f | head -n 1)"
test -n "$ipa"
test -f "$ipa"
mkdir -p "$root/.build-work/artifacts/ios-signed"
cp "$ipa" "$root/.build-work/artifacts/ios-signed/IPA-Decrypt-development.ipa"
(
  cd "$root/.build-work/artifacts/ios-signed"
  shasum -a 256 IPA-Decrypt-development.ipa > SHA256SUMS
  cat SHA256SUMS
)
