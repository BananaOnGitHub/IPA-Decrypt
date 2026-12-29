#!/bin/bash
# Codemagic baseline: build the unchanged upstream iOS app from source.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
work="$root/.build-work"
mkdir -p "$work"

if ! command -v go >/dev/null 2>&1 || [ "$(go env GOVERSION)" != "go1.26.5" ]; then
  archive="$work/go1.26.5.darwin-arm64.tar.gz"
  mkdir -p "$work/toolchain"
  curl -fsSL https://go.dev/dl/go1.26.5.darwin-arm64.tar.gz -o "$archive"
  echo "efb87ff28af9a188d0536ef5d42e63dd52ba8263cd7344a993cc48dd11dedb6a  $archive" | shasum -a 256 -c -
  tar -C "$work/toolchain" -xzf "$archive"
  export PATH="$work/toolchain/go/bin:$PATH"
fi
go version
bash scripts/fetch-ci-assets.sh

# Seven fixed Apple runtime resources. This uses HTTP range requests against
# Apple's pinned restore image and never accesses an Apple account.
(
  cd apps/macos/ThirdPartySource/ipatool
  go run ./cmd/prepare-assets --output "$work/apple-store-assets"
)
python3 scripts/prepare-store-assets.py --from "$work/apple-store-assets"

# Rebuild the existing iOS native libraries from locked source snapshots.
python3 scripts/verify-dependencies.py
python3 scripts/build-native-ios.py --work "$work/native-ios"

# Existing automated tests.
python3 -m unittest discover -s tests -p test_store_assets.py
python3 -m unittest discover -s tests -p test_release_inputs.py
python3 -m unittest discover -s tests -p test_installation_bundle.py
bash scripts/test.sh
(
  cd apps/macos/ThirdPartySource/ipatool
  go test ./internal/sap/assets ./internal/storesession
)
(
  cd apps/macos/ThirdPartySource/UnfairPlay
  go test ./...
)

# Unsigned device build, matching scripts/build.sh ios, then the checked IPA.
xcodebuild \
  -project apps/ios/IPALab.xcodeproj \
  -scheme IPALab \
  -sdk iphoneos \
  -configuration Release \
  -derivedDataPath "$work/ios" \
  -clonedSourcePackagesDirPath "$work/spm" \
  CODE_SIGNING_ALLOWED=NO \
  build
python3 scripts/package-ios.py \
  --app "$work/ios/Build/Products/Release-iphoneos/IPADecrypt.app" \
  --output "$work/artifacts/ios-baseline"
