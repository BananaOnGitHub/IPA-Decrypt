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
  SYMROOT="$work/Build/Products" \
  OBJROOT="$work/Build/Intermediates" \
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
python3 - "$destination" <<'PYTHON'
import plistlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    assert archive.testzip() is None, "helper template ZIP integrity failed"
    names = archive.namelist()
    assert "Payload/StockDeviceHelper.app/StockDeviceHelper" in names, "missing helper executable"
    assert not any(n.endswith("embedded.mobileprovision") for n in names), "template unexpectedly carries a profile"
    assert not any(n.startswith("Payload/StockDeviceHelper.app/_CodeSignature/") for n in names), "template unexpectedly signed"
    info = plistlib.loads(archive.read("Payload/StockDeviceHelper.app/Info.plist"))
    assert info["CFBundleIdentifier"] == "local.ipalab.stockhelper", "unexpected helper identifier"
    assert "SDHelperRequest" not in info, "template unexpectedly contains a per-run request"
print("Verified unsigned StockDeviceHelper.ipa template")
PYTHON
echo "Built unsigned helper template: $destination"
