# Phase 2 — Stock-device decryption backend (implementation checkpoint)

**Branch:** `feature/phase1-stock-device-infrastructure`  
**Base:** Phase 1 final at `fe76e0b`  
**Current implementation:** `d1df21d`  
**Status:** helper-side FairPlay processing, embedding, protocol v2 and processing-method integration are implemented and built. **Physical decryption of an owned encrypted App Store IPA is the remaining proof gate.**

## 1. What is implemented

### 1.1 Processing-method integration

- `ProcessingMethod` is a shared persisted enum: `credentials` (default) and `thisIPhone`.
- New jobs snapshot the current app-wide default; TestFlight continues to use `credentials` for now.
- Existing jobs decode with no method and behave as `credentials`.
- The acquisition screen has a compact two-option selector (“FairPlay Credentials” / “This iPhone”) matching the agreed product model. Selecting `thisIPhone` applies to new App Store and local-IPA jobs; the selector is disabled for TestFlight.
- Imported/failed jobs with an original IPA can change method before retrying. Changing method resets a failed job to `imported`; completed outputs are not rewritten.
- History displays the method tag.
- `LocalLab.decrypt` dispatches on the job’s recorded method. The existing credential implementation is unchanged for the credential path.
- No silent fallback: a device-method job requires its own configuration. If pairing/signing are missing, the job remains imported and offers “Configure This iPhone”.

### 1.2 App-owned device service

`SDStockDeviceCoordinator` now lives for the application lifetime in `Workspace`, is injected into `LocalLab`, and is observed by `StockDeviceSheet`. Closing the sheet no longer destroys the only coordinator/session. The sheet remains the persistent configuration, tunnel/RSD diagnostics and probe screen.

Device jobs use the existing original/decrypted job paths and existing `.decrypting/.ready/.failed` states, original retention, export and redaction flow. A verified helper result is combined with original non-app IPA members by `SDDecryptedIPAPublisher` and moved to the normal `-decrypted.ipa` path. The final output’s actual size/SHA-256 is recorded in the result report.

### 1.3 Helper protocol v2 and target embedding

- `SDHelperProtocol.version = 2`.
- `probe` remains available. `decrypt` requests carry `payloadName`, `outputName`, and input IPA SHA-256.
- Parent extracts the original IPA and embeds its `Payload/<name>.app` as `StockDeviceHelper.app/EmbeddedPayload/<name>` (without `.app` suffix) before signing the helper.
- Nested bundle directories (`.app`, `.appex`, `.framework`, `.xctest`) are encoded with `.fpbundle` while embedded. This prevents zsign from recursively re-signing target binaries as if they were helper sub-bundles.
- `SC_Info/Manifest.plist` is parsed; the main SINF is copied into missing `SinfReplicationPaths` (Watch skipped) before embedding, replicating what `installd` would do.
- Top-level Watch content is omitted for the arm64 iPhone proof.
- Parent hashes every regular file, directory name and symlink in the embedded target before and after zsign and fails if helper signing changed it.
- `targetAppName(inIPA:)` reads the app basename without extracting the target.

### 1.4 Helper-side FairPlay operation

`StockDeviceHelper` now includes:

- `HelperFairPlay.swift`;
- `StockDeviceHelperFairPlay.c` and bridging header.

For a decrypt request the helper:

1. Locates `EmbeddedPayload/<payloadName>` inside its installed bundle.
2. Copies the target to `Documents/Work-<job>/Payload/<payloadName>.app`, decoding `.fpbundle` directory suffixes.
3. Parses fat/thin Mach-O files. Encrypted arm64 slices (`LC_ENCRYPTION_INFO_64`, `cryptid != 0`) are supported. Encrypted non-arm64/32-bit slices fail clearly.
4. Maps the installed-bundle source slice read-only, calls the BSD `mremap_encrypted` service with `cryptid=2`, the slice CPU type/subtype, and the encrypted range.
5. Verifies syscall return, reads every page, confirms bytes changed and entropy decreased.
6. Writes decrypted bytes to the output copy and clears `cryptid` to zero.
7. Re-zips the reconstructed app as `Documents/Result/decrypted.ipa`.
8. Writes `Documents/Result/decryption-report.json` with per-slice CPU, offsets, changed bytes and entropy evidence, then writes the version-2 manifest last.
9. Returns a structured failure manifest when possible if processing throws.

`sd_mremap_encrypted` prefers a dyld-exported `mremap_encrypted` symbol and otherwise issues arm64 syscall 489 with the carry-flag error convention. This is an independent implementation of the publicly documented FairPlayed mechanism; no Decryptonite code or resources are included.

### 1.5 Handback and size handling

- Result reader handles both `probe` and `decrypt` manifests; decrypt requires the requested output IPA entry.
- Retrieval timeout is 60 seconds with one recovery retry for transport/timeout failures.
- Output file allowance is raised to 8 GiB (manifest remains small and bounded).
- Helper output is retrieved via HouseArrest/AFC with absolute path and fallback root probing from Phase 1.
- `SDDecryptedIPAPublisher` creates the final IPA by taking:
  - decrypted `Payload/<name>.app/**` from the helper;
  - every other member (original `Payload/`, `iTunesMetadata.plist`, `META-INF`, etc.) from the original IPA.
- The helper staging IPA is removed after publication; input entry CRCs are verified and the final destination is SHA-256 hashed before the job is marked ready.

## 2. Expected behavior and scope

- Default output keeps original `SC_Info` and metadata, matching the credential backend; optional clean redaction still uses the existing export path.
- App Store and local imported IPAs can select `thisIPhone`; TestFlight remains credential-based until separately tested.
- Device must be signed into the Apple ID that owns the target app, with Developer Mode and a valid development-signed helper/profile.
- Only arm64 iOS app content is in scope. Watch content is omitted. A non-arm64 encrypted slice causes an explicit failure.
- Decrypted output is not re-signed beyond what the original credential backend produces; updating/re-signing for installation remains separate.
- Process observation via CoreDevice AppService is still unavailable on the tested iOS 27.0.1 device; DVT launch and delivered result are the execution evidence.

## 3. Automated checks

Local host checks on the implementation commit range:

- Rust FFI tests: **5 passed** (including AFC absolute path candidates).
- StockDevice Swift core suite: **PASS** with real vendored ZIPFoundation. New checks cover:
  - decrypt request encoding/decoding;
  - target app discovery from IPA;
  - opaque nested bundle names;
  - SINF replication;
  - Watch removal;
  - target executable byte identity;
  - embedded target digest before/after signing;
  - decrypt manifest validator accepting the requested output file;
  - metadata-preserving output publication (decrypted app + original metadata).
- `scripts/check-localization.py`: **PASS** (1083 English translations).
- `scripts/check-source.py`: **PASS**, bounded private-data scan over source/export files.

Codemagic:

| Build | Commit | Result | Artifact |
| --- | --- | --- | --- |
| `6b34c85c82ac2f3f70808b82` | `25965d5` | **success** | initial Phase 2 helper/backend build |
| `6b34cbe6989fe6217d003ebb` | `a185fb9` | **success** | metadata-preserving helper output, 106,307,297 bytes |
| `6b35a4353b6491a2f875a2c6` | `8e837e7` | **success** | latest artifact, 106,308,357 bytes, SHA-256 `060cd16e3998d4c4c517ba7bcf6326e4f8005ab882767c4729bcf20a4260b39c`; skips unreadable embedded SC_Info and restores originals |
| `6b35f71f5028fde01504f0ef` | `d1df21d` | **success** | latest artifact, 106,308,385 bytes, SHA-256 `85b57bcea9dbb1e478fa6b5e25e1e565f0e2a1f8f22efcaec0e943efda787c13`; hides `.dylib` files from zsign and restores names in helper output |

The refreshed unsigned IPA is copied to:

`../IPA-Decrypt-iOS-1.1.7-unsigned-stockdevice.ipa` (workspace root)

## 4. Physical proof gate — initial device run found a sandbox detail

The next reported app issue (YouTube and Canva) was `Helper signing modified the embedded target app`. The pinned zsign implementation recursively collects **every regular file ending in `.dylib` anywhere in the tree** and signs it, even inside `.fpbundle` directories. Parent embedding now also encodes `.dylib` filenames as `<name>.dylib.fpbundle`; the helper already strips `.fpbundle` for any child, so output restores the original filename. A unit fixture covers this. Covering this signer quirk without changing payload bytes is required for apps shipping resource dynamic libraries.

The first licensed ElevenLabs attempt reached helper execution. The helper launched and reported failure because FileManager could not copy `FBAEMKit.sinf` from `SC_Info` inside its installed bundle. This matches the public FairPlayed observation that the app sandbox can deny reading its own embedded `SC_Info`; only `fairplayd` needs those files. The helper now skips `SC_Info` during output copying, and `SDDecryptedIPAPublisher` copies all original `SC_Info` license members from the original IPA into the final output. Unit coverage asserts the original SINF wins over helper data. **No successful encrypted IPA decryption is claimed yet.**


1. Re-sign and install the new unsigned artifact with the existing development identity/profile.
2. Keep the existing external tunnel running and confirm pairing/signing are still shown in Stock iPhone Device (stored in Keychain/persistent files; update install may retain them).
3. Select **This iPhone** as Processing Method on the acquisition screen, or choose it for an imported job via “Change Processing Method”.
4. Use an Apple FairPlay-encrypted **App Store** IPA for an app owned by the Apple ID signed into this iPhone (first choice: an app we control). A locally built development IPA is unencrypted and only proves packaging/import, not FairPlay.
5. Tap **Decrypt IPA** / **Retry Decrypt** or allow automatic processing after download. Keep phone unlocked; helper must show Delivering/Delivered while it handles `mremap_encrypted` slices.
6. Verify:
   - original IPA still exists unchanged;
   - output IPA appears in the existing history/output path and exports normally;
   - all encrypted arm64 app/framework/extension slices in output have `cryptid=0`;
   - decrypted report shows successful slices and fallback wasn’t used;
   - `iTunesMetadata.plist`/top-level metadata and original `SC_Info` are retained by default;
   - helper is uninstalled;
   - mismatch-account test fails clearly rather than producing a falsely “ready” IPA.
7. TestFlight remains on credential backend; test only after App Store proof passes.

Until this device run passes, do not call the stock-device decryption backend physically validated or working.
