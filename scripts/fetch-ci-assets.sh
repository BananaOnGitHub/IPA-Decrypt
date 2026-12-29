#!/bin/bash
# Fetch generated inputs that are deliberately excluded from the public source
# export, checking the exact SHA-256 values recorded by the repository.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
work="$root/.build-work/fetched-assets"
mkdir -p "$work"

fetch_checked() {
  local url="$1" path="$2" digest="$3"
  if [ ! -f "$path" ] || [ "$(shasum -a 256 "$path" | awk '{print $1}')" != "$digest" ]; then
    mkdir -p "$(dirname "$path")"
    curl -fsSL "$url" -o "$path.tmp"
    echo "$digest  $path.tmp" | shasum -a 256 -c -
    mv "$path.tmp" "$path"
  fi
}

# The bridge's Store session tests import package profile. This file is
# excluded from source exports but pinned in external-assets.lock.json.
fetch_checked \
  "https://raw.githubusercontent.com/majd/ipatool/3e84853e2e5d60540a5022b64895d496910144eb/internal/store/profile/data_generated.go" \
  "$root/apps/macos/ThirdPartySource/ipatool/internal/store/profile/data_generated.go" \
  "0a77c1b8c42f4157befac81779f2233d308b3d67d057d7785f8398021f38d9fc"

# Six unverified-license runtime files are extracted from the pinned archive.
archive="$work/TestFlight.scripting"
archive_digest="6ad897c8e5b36ea13797bb0572697feb5d9c23a3d2fc98da47143abf543be909"
if [ ! -f "$archive" ] || [ "$(shasum -a 256 "$archive" | awk '{print $1}')" != "$archive_digest" ]; then
  curl -fsSL \
    "https://raw.githubusercontent.com/ScriptingApp/Community-Scripts/cb67401c795775a10b7623a6d51b7b7479e45f22/TestFlight%E9%AD%94%E6%B3%95%E6%94%BB%E5%87%BB.scripting" \
    -o "$archive.tmp"
  echo "$archive_digest  $archive.tmp" | shasum -a 256 -c -
  mv "$archive.tmp" "$archive"
fi
runtime="$root/apps/ios/App/NativeStoreRuntime"
while read -r name digest; do
  target="$runtime/$name"
  if [ ! -f "$target" ] || [ "$(shasum -a 256 "$target" | awk '{print $1}')" != "$digest" ]; then
    python3 - "$archive" "assets/store-login/$name" "$target" "$digest" <<'PYTHON'
import hashlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    data = archive.read(sys.argv[2])
actual = hashlib.sha256(data).hexdigest()
if actual != sys.argv[4]:
    raise SystemExit(f"archive member {sys.argv[2]} hash {actual} does not match {sys.argv[4]}")
with open(sys.argv[3], "wb") as destination:
    destination.write(data)
with open(sys.argv[3], "rb") as written:
    if hashlib.sha256(written.read()).hexdigest() != sys.argv[4]:
        raise SystemExit(f"written runtime file hash mismatch: {sys.argv[3]}")
print("extracted", sys.argv[2], len(data), actual)
PYTHON
  fi
done <<'EOF'
state-store.mjs 24584d8d8119a1ca68bd8e7eefec48edb7701fea7a1d19200736d273a0fd7c83
sap.wasm d5cedb84045079836df67f4708572068a4bd79ddc9b6fff46173d169ad8d43c9
crypto-api.mjs 07505667b4a107856a3755b07eaae63759f1210be5532cfbcb9a2852a5ef72ed
unicorn_x86.js e041d2f45fee7ce7d079b254d014d66606c1a5930afc78934d1b9862e856af69
amd-generator.mjs 0101f5829d65ca9b8715067af3eadbe29f29c294bf465b6559d1b686966336ce
crypto-worker.js 69cf6e75b85f3b3435ac79ffeecbea5bbd0e8cd7b1168094ed78bd1453dbc8d8
EOF
echo "Fetched fixed generated inputs for local build validation"
