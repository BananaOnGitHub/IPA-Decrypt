#!/bin/bash
# Build the unsigned helper app template and embed it in the parent app's
# resources as a data IPA. The helper is signed later on-device per run.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${STOCKDEVICE_HELPER_BUILD_DIR:-$root/.build-work/helper-template}"
destination="$root/apps/ios/App/StockDeviceHelper.ipa"

rm -rf "$work"
mkdir -p "$work"
xcodebuild \
  -project "$root/apps/ios/IPALab.xcodeproj" \
  -target StockDeviceHelper \
  -sdk iphoneos \
  -configuration Release \
  -derivedDataPath "$work" \
  CODE_SIGNING_ALLOWED=NO \
  build

app="$work/Build/Products/Release-iphoneos/StockDeviceHelper.app"
test -d "$app"
test -f "$app/Info.plist"
test -x "$app/StockDeviceHelper"
test ! -e "$app/_CodeSignature"

stage="$work/ipa"
mkdir -p "$stage/Payload"
cp -R "$app" "$stage/Payload/StockDeviceHelper.app"
rm -f "$destination"
(
  cd "$stage"
  zip -qry "$destination" Payload
)
unzip -tq "$destination"
echo "Built unsigned helper template: $destination"
