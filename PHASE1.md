# Phase 1 — Stock-device infrastructure

**Branch:** `feature/phase1-stock-device-infrastructure`  
**Base:** `710b0432193b9e14d78bbe5b23172e63d2c69751` (fork `BananaOnGitHub/IPA-Decrypt`)  
**Scope:** pairing, external-tunnel/RSD transport, helper signing/install/launch/handback, tests, CI and a minimal diagnostics UI. FairPlay processing is intentionally not implemented in this phase.

## 1. Status

- Implemented: pairing-record validation and Keychain storage; local tunnel/RemotePairing endpoint discovery; Rust `idevice` 0.1.68 RSD session; service diagnostics; versioned development-signed helper template; on-device helper re-signing; installation/launch/process lookup/uninstall; HouseArrest/AFC retrieval with SHA-256 verification; minimal SwiftUI panel; Codemagic build scripts.
- Automated host tests: Rust unit tests and the StockDevice Swift core suite pass (details in section 8).
- Codemagic: see section 8 for the exact build IDs and results. The signed workflow requires the account's existing development signing identity/profile for `local.ipalab.app`; no signing secrets are committed.
- **Core physical-device acceptance succeeded** on the user's iPhone 16 Pro, iOS 27.0.1 (24A446), with the `5b0a28...` unsigned artifact signed by the user. Pairing authentication, external tunnel, RSD, on-device helper signing, helper installation, DVT Instruments launch, helper execution, HouseArrest/AFC result retrieval, SHA-256 verification, atomic publication and helper uninstall all succeeded. The app showed **Verified** for a 65,536-byte payload. Sleep/lock/tunnel-recovery stress tests remain optional follow-ups.

## 2. Implemented architecture

```text
Existing IPA-Decrypt acquisition and credential flows (unchanged)
                         │
              minimal toolbar button → StockDeviceSheet
                         │
             SDStockDeviceCoordinator (@MainActor)
       ┌─────────────────┼─────────────────────┼─────────────────┐
 Pairing parser      Tunnel discovery       Signing store     Helper lifecycle
 Keychain store      NWBrowser + probe      p12/profile + pw   builder + verifier
       │                  │                      │                 │
       └──────────── pairing bytes ──── Rust C ABI ─── RSD session ┘
                                             │
                                     idevice 0.1.68
                              RemotePairing / TLS-PSK / CDTunnel
                                  jktcp userspace adapter
                                             │
                               external local packet tunnel
                                             │
                         installation_proxy / CoreDevice / HouseArrest
                                             │
                           StockDeviceHelper (development-signed)
                           writes Documents/Result/result.json + payload
                                             │
                           parent downloads via HouseArrest/AFC,
                           checks size+SHA-256, publishes atomically,
                           uninstalls helper and removes temporary files
```

No Network Extension exists in IPA-Decrypt. Rust owns network protocol handling; Swift owns app lifecycle, validation, permanent state and presentation.

### 2.1 Source map

Paths are under `apps/ios/`.

| Path | Responsibility |
| --- | --- |
| `StockDevice/Core/PairingRecord.swift` | Parses standalone RPPairing, lockdown and current iLoader merged plist; validates key lengths and required lockdown fields; redacted summary. |
| `StockDevice/Core/PairingStore.swift` | Raw record persistence in a non-synchronizing, ThisDeviceOnly Keychain item; import/replace/remove/reload. |
| `StockDevice/Core/BackendError.swift` | Shared structured backend error and document DTOs. |
| `StockDevice/Core/FFIBridge.swift` | Typed Swift C-ABI wrapper and opaque `SDRSDSession`. Serializes calls; decodes JSON result/error envelopes. |
| `StockDevice/Core/TunnelDiscovery.swift` | Reachability probe, loopback-preferred `_remotepairing._tcp` Bonjour resolution, fallback 49152 and manual port. |
| `StockDevice/Core/Signing.swift` | Development provisioning-profile parsing/validation, p12/profile persistence, Keychain-held password and bundle-ID preference. |
| `StockDevice/Shared/HelperProtocol.swift` | Version 1 request, manifest/file schema and a property-list request codec shared with the helper target. |
| `StockDevice/Core/HelperPackageBuilder.swift` | Unzips helper template IPA, edits bundle ID/request, embeds profile, calls zsign, structurally verifies, creates signed IPA. Also provides hashing. |
| `StockDevice/Core/HelperResultReader.swift` | Manifest validation, polling/timeout, download retry, stale staging cleanup, size/SHA-256 verification and atomic publication. |
| `StockDevice/Core/StockDeviceCoordinator.swift` | Observable UI state; pairing/signing operations; tunnel/RSD open/close; helper install-launch-poll-cleanup; one reconnect/retry policy. |
| `StockDevice/rust/stockdevice-ffi/` | Rust static library and Cargo.lock. Exposes pairing validation, session, install, launch, process list, read/download document, uninstall. |
| `StockDevice/include/StockDeviceFFI.h` | Stable C header for the Rust library. |
| `StockDevice/Tests/StockDeviceCoreTests.swift` | Standalone host test executable for parser/storage/profile/signing/manifest/reader/Mach-O/package logic. |
| `StockDeviceHelper/` | Small unsigned helper-template app target (`StockDeviceHelperApp.swift`, `Info.plist`). |
| `App/StockDeviceView.swift` | Minimal stock-device sheet presented from the existing toolbar; no acquisition view or credential flow was restructured. |

### 2.2 Existing application integration

`apps/ios/App/IPALab.swift` only gained a state flag, a sheet and one toolbar button labelled “Stock iPhone 设备”. The new sheet is `StockDeviceSheet`; no existing case of `Flow`, `LocalJob`, `FairPlay` or `LocalLab` was changed. `Info.plist` adds the `_remotepairing._tcp` Bonjour declaration and updates the local-network usage text. `IPALab-Bridging-Header.h` includes the StockDevice C header.

The existing `FairPlay.decrypt(source:destination:keys:)` path and all acquisition/account code are untouched. Pairing records and helper signing material are independent of `credential.bin`.

## 3. Pairing records

`SDPairingParser` supports:

1. **Standalone RPPairing:** 32-byte `public_key` and `private_key`, nonempty `identifier`, optional 16-byte `alt_irk`.
2. **Lockdown:** nonempty `HostID`, `SystemBUID`, `DeviceCertificate`, `HostCertificate`, `HostPrivateKey`, `RootCertificate`, `RootPrivateKey`; optional nonempty `EscrowBag`.
3. **Merged:** both field sets in one plist. This is what current iLoader (`src-tauri/src/pairing.rs`) produces for iOS 17.4+ by merging its lockdown and RPPairing dictionaries.

A lockdown-only record is accepted and displayed, but opening the RSD RemotePairing session reports that RPPairing keys are missing. Rust calls `RpPairingFile::from_bytes` as a second validation. Extra lockdown fields in merged records are ignored by that parser as intended.

Persistence uses Keychain generic-password service `local.ipalab.stockdevice.pairing`, account `rppairing`, accessibility `AfterFirstUnlockThisDeviceOnly`, synchronizable false. Data is imported into app memory only for session setup. The imported record replaces the previous one only after parsing and Rust validation succeed. Removal closes an active session. No pairing value is logged; `SDPairingSummary.description` is explicitly redacted. The UI can display the host identifier and device UDID, and has an explicit remove confirmation.

There is no expiry field in the RPPairing schema. An expired, stale or mismatched record is detected by the device during pair-verify and surfaces as a connection error; the user replaces it with a fresh iLoader export. A mismatched record does not silently start a new pair-setup because the backend calls `attempt_pair_verify` then `validate_pairing`, not the fallback-capable `connect`.

## 4. External tunnel and RSD

### 4.1 Tunnel detection

No tunnel is created by IPA-Decrypt. The user starts an existing local tunnel app first. `SDTunnelDiscovery`:

1. accepts an optional manual port (`UserDefaults` key `stock-device.remote-pairing-port`);
2. otherwise browses `_remotepairing._tcp` on `local.`, preferring an interface named `lo*`, and resolves the service's port via an `NWConnection` path;
3. confirms TCP reachability to `10.7.0.1:<port>`;
4. if Bonjour yields none, tests the documented same-device fallback `10.7.0.1:49152`;
5. returns `nil` if neither is reachable.

The fallback/service behavior follows public Stock-proxy implementations (`StikDebug`’s RemotePairing port resolver and `idevice`). It is a detection/validation path, not proof that a given tunnel exposes these services. The UI has a manual port override for tunnel apps that choose another port.

### 4.2 Rust `idevice` session

Dependency: `idevice = "=0.1.68"`, Rust 1.90.0, `Cargo.lock` committed. The `idevice-0.1.68` version matches the version identified in the supplied Decryptonite binary. Feature selection is limited to `rustcrypto`, `remote_pairing`, `rsd`, `tcp`, `core_device`, `tunnel_tcp_stack`, `afc`, `house_arrest`, `installation_proxy`. Pure-Rust crypto avoids a host C compiler when cross-building the library.

`sd_session_open` performs, with timeouts:

- TCP connect to the local RemotePairing endpoint;
- RPPairing handshake, pair-verify and public-key validation using the supplied record;
- `createListener` with the negotiated encryption key;
- TCP connect to the returned tunnel port;
- TLS 1.2 PSK and CDTunnel handshake;
- `jktcp` IPv4/IPv6 userspace TCP stack over the returned raw packet stream;
- RSD connection and handshake.

No raw utun interface is opened by the app, so no VPN entitlement is needed in IPA-Decrypt. The external tunnel still has to route the phone's local RemotePairing endpoint to the app.

`sd_session_diagnostics` returns protocol version, RSD UUID, MTU, RSD port and sorted service names/ports/entitlements. This drives the collapsible RSD service list.

### 4.3 Operations and recovery

One session owns one `jktcp` adapter. Service connections are created through the existing RSD handshake. FFI operations are serialized by the coordinator; the Rust side uses one Tokio multi-thread runtime per static library.

| FFI function | Device interface |
| --- | --- |
| `sd_install` | `idevice::utils::installation::install_package_rsd` / `upgrade_package_rsd`: upload `PublicStaging/*.ipa` over AFC RSD then InstallationProxy. |
| `sd_launch` | Tries CoreDevice AppService `launch_application` first. If `com.apple.coredevice.appservice` is absent, falls back to Instruments DVT `ProcessControlClient.launch_app` over `com.apple.instruments.dtservicehub` (not suspended, terminate existing). The result reports `method=coredevice` or `method=dvt`; the UI shows it. |
| `sd_list_processes` | CoreDevice AppService `list_processes`, with optional substring filter; helper uses empty filter and matches exact PID. |
| `sd_read_document` | HouseArrest `vend_documents` then AFC read, bounded. |
| `sd_download_document` | HouseArrest `vend_documents`, chunked AFC read to a `.partial` file, bounded by expected maximum, SHA-256 computed, atomic rename. |
| `sd_uninstall` | InstallationProxy uninstall. |

AFC file paths are sent with a leading slash (the first device run exposed that omitting it makes `open` return `Object not found`). The FFI probes the bounded candidates `/Result/...`, `/Documents/Result/...`, then the bare path, using a fresh HouseArrest vend per attempt. All calls have host-side timeouts (25 seconds control/service, 180 seconds document chunk). Each FFI error is JSON `{"ok":false,"error":{"code","message"}}`, never a pairing value. The coordinator retries a service operation once after reopening the session on `session_invalid` or `*_failed`. Helper launching retries; retrieval retries a second 15-second window only for a transport/timeout result. A lost tunnel requires the user to restart the tunnel and use “Check External Tunnel” again. The helper cleanup path runs on all failures where an install was attempted and uses best-effort reconnect/uninstall.

This recovery policy is deterministic, not an infinite reconnect loop. Device sleep/reconnect was designed for but not physically exercised in this environment.

## 5. Helper application and on-device signing

### 5.1 Minimal helper

`StockDeviceHelper` is a second Xcode application target built **unsigned** as a resource template by `scripts/package-stockdevice-helper.sh`. It is zipped as `Payload/StockDeviceHelper.app` into `apps/ios/App/StockDeviceHelper.ipa`, which becomes a resource of IPALab. The template:

- has placeholder bundle ID `local.ipalab.stockhelper`;
- has one arm64 executable, minimum iOS 16;
- contains no provisioning profile, code signature or run request;
- is unsigned by construction (`CODE_SIGNING_ALLOWED=NO` in its target).

When a run starts, `SDHelperPackageBuilder` unzips the template to a temporary directory, finds exactly one `Payload/*.app`, sets `CFBundleIdentifier` to the validated profile's allowed helper ID, writes `SDHelperRequest` into Info.plist, copies the selected profile to `embedded.mobileprovision`, and calls `zsign(folder, p12, p12, profile, password)` in place. It then structurally verifies bundle ID, request, profile UUID, CodeResources and `LC_CODE_SIGNATURE` in the arm64 Mach-O, creates the signed IPA with ZIPFoundation, and records size and SHA-256.

`SDZSignHelperSigner` uses the pinned Swift package `https://github.com/loyahdev/zsign-swift` at commit `574ad0bc993ecb2b13b170730bd5b196005034b4` (product `ZSignApple`, module `ZSign`, GPL-3.0, includes OpenSSL). It runs entirely on the iPhone; no Mac/Xcode/desktop helper participates in signing. Structure is verified by the parent; `installd` remains authoritative for certificate/profile/signature acceptance.

### 5.2 Signing material

The user supplies once in the UI:

- a development `.p12` and its password;
- a development `.mobileprovision`;
- optionally the helper bundle ID when using a wildcard profile.

The profile parser preflights UUID, name, team, `application-identifier`, expiration, `get-task-allow == true`, provisioned-device count, and bundle-ID compatibility. Explicit profiles ignore the custom preference and resolve to the profile's explicit bundle ID; wildcard profiles use the preference or `local.ipalab.stockhelper`. These are structural checks; Apple signature/device registration acceptance is checked by `installd`.

p12/profile files are stored under `Application Support/IPALab/StockDevice/Signing` with complete file protection and excluded from backup. The password and bundle-ID preference live in Keychain service `local.ipalab.stockdevice.signing`. Credentials are not in UserDefaults or job JSON. No FairPlay credential is requested.

### 5.3 Request/result protocol, version 1

Request (embedded in helper Info.plist under `SDHelperRequest`): `protocolVersion=1`, lowercase job UUID, lowercase nonce, `mode=probe`.

On launch the helper writes to `Documents/Result`:

- `payload.bin`: header (`IPA-Decrypt helper protocol 1`, job ID, nonce) plus deterministic bytes to 65,536 bytes; a real file of non-trivial size for transfer and digest validation;
- metadata inside `result.json`: protocol version, job ID, nonce, helper bundle ID/version/build, `ok`/`failed`, ISO-8601 timestamps, file descriptors `{path,size,sha256}`, and non-secret metadata (`mode`, OS version);
- `result.json` is written last atomically. The helper removes a stale `Documents/Result` on each launch.

Parent validates protocol, job ID, nonce, helper bundle ID, status, file-name whitelist (flat alphanumeric/`._-`, no traversal), non-empty unique files, sha256 shape, and requires `payload.bin` for `probe`. Every file is retrieved according to the manifest, checked for exact size and digest, then the staging directory is atomically moved to `Application Support/IPALab/StockDevice/Results/<jobID>`. Stale staging directories are removed on failure. The manifest and payload are retained as results; helper IPA, extracted helper, and helper install are cleaned up.

### 5.4 Handback choice

AFC through HouseArrest was selected as the Phase 1 handback. It uses the already-required RSD session, requires no extra listening port or App Group, and keeps all traffic on-device. `vend_container` is avoided; the helper's Documents directory is sufficient. FFI rejects remote paths outside `Result/`, and download creates a sibling `.partial` then renames. The UI exposes a `ShareLink` for each verified output file.

Not used in this phase: direct loopback HTTP, App Group container, debug-proxy attachment, testmanagerd, DDI, JIT enablement, or FairPlay. Decryptonite supports other doors (direct handback/JIT), but this implementation does not copy them.

## 6. UI

The existing toolbar gains one icon/button. Its sheet contains six compact sections:

1. pairing import/replace, format/key summary, identifier/UDID, removal;
2. p12/profile selection, password, optional wildcard helper ID, save/validation, parsed profile summary/removal;
3. manual port, external tunnel detection, endpoint/source;
4. connect/disconnect, RSD protocol/MTU/port/UUID, services disclosure;
5. run helper lifecycle probe;
6. verified result metadata, launched PID, process observation, cleanup state, file size/SHA-256 and share buttons.

Errors, activity and the latest verified result appear above the setup sections. The list remains scrollable while background work runs; only action buttons disable. There is no redesign of the acquisition/history screens. English copy for new Chinese UI keys was added to `apps/shared/Localization/en.json`; localization coverage passes.

## 7. Dependencies, licenses and build inputs

| Component | Pin | License/notice |
| --- | --- | --- |
| `idevice` | `=0.1.68`, locked in Cargo.lock | MIT (`licenses/phase1/idevice-LICENSE.txt`) |
| Rust | 1.90.0, targets `aarch64-apple-ios`, `aarch64-apple-ios-sim` | Rust toolchain not redistributed |
| `zsign-swift` | git revision `574ad0bc993ecb2b13b170730bd5b196005034b4` | GPL-3.0 (`zsign-swift-LICENSE.txt`, `zsign-LICENSE.txt`) |
| OpenSSL (in zsign-swift binary target) | packaged by that revision, bundle version metadata observed during resolver | Apache-2.0 notice retained (`OpenSSL-LICENSE.txt`) |
| ZIPFoundation | existing vendored snapshot | existing notice |

`Cargo.lock` pins the 191-crate graph. `scripts/build-stockdevice-rust.sh` creates `StockDevice/Vendor/StockDeviceFFI.xcframework` with device and simulator arm64 slices and the C headers. It is generated, gitignored and embedded by Xcode.

Existing generated iOS inputs remain intentionally outside Git. `scripts/fetch-ci-assets.sh` fetches `data_generated.go` and the six NativeStoreRuntime files from pinned public sources, verifies the lock SHA-256 values, and writes them locally. `scripts/prepare-store-assets.py` and `scripts/build-native-ios.py` remain the upstream paths for AppleStoreAssets and native XCFrameworks. None of these generated artifacts or signing files is committed.

## 8. Codemagic and tests

### 8.1 Workflows

`codemagic.yaml` defines:

- **`ios-unsigned`**: pins Xcode 27.2 / `mac_mini_m2`, installs/go1.26.5 is fetched by checksum, fetches pinned generated inputs, prepares AppleStoreAssets, rebuilds native XCFrameworks, runs existing tests, Rust tests and Swift StockDevice tests, builds Rust XCFramework and helper template, builds an unsigned IPALab IPA, and checks the bundle with `scripts/verify-installation.py`.
- **`ios-development`**: same dependency/test build, then `ios_signing: {distribution_type: development, bundle_identifier: local.ipalab.app}`, `xcode-project use-profiles`, and `xcode-project build-ipa` for a development-signed IPA. Certificates/profiles are managed by Codemagic identities/Developer Portal integration; nothing secret is in YAML or Git. A matching development profile/certificate for `local.ipalab.app` must exist in the Codemagic team.

Build machine caches: Apple SAP resource cache, Go modules, SwiftPM cache, Cargo registry/git, rustup. `.build-work` generated native trees are rebuilt; cached external downloads reduce time.

### 8.2 Exact build results

| Build | Commit | Environment | Result | Evidence |
| --- | --- | --- | --- | --- |
| Historical upstream baseline | `ee9cc39` | Xcode 27.2 | **success** | Codemagic `6b3371851b40518891e13e8f`; artifact `IPA-Decrypt-iOS-1.1.7-unsigned.ipa` (100,800,176 bytes); all existing tests and package checks passed. |
| Initial Phase 1 unsigned infrastructure (`ios-unsigned`) | `815edae` | Xcode 27.2 / `mac_mini_m2` | **success**, but failed on launch | Codemagic `6b337a1cfd302ebfd724e830`; artifact 105,958,013 bytes, SHA-256 `7d3421ba954b4c6711ea411cbe42fa7181d9bdaf8b946476fe9f6d4a877e4d32`; all tests and bundle validation passed. Externally signed copy crashed in dyld (missing frameworks rpath) before app code ran. |
| Rpath-fix unsigned infrastructure (`ios-unsigned`) | `f331353` | Xcode 27.2 / `mac_mini_m2` | **success** | Codemagic `6b33f4faad00b1f1ae098cb2`; artifact 105,958,022 bytes, SHA-256 `d1e5129e2e4e366f2623cde6f0e3ec7a3454005f7c93419aaf4b218594eb4168`; verifier resolves `@rpath/OpenSSL.framework/OpenSSL` via `@executable_path/Frameworks`. Launched successfully on the phone. |
| DVT launch-fallback unsigned (`ios-unsigned`) | `ac30397` | Xcode 27.2 / `mac_mini_m2` | **success** | Codemagic `6b33fe4ad94a0e1512a1a782`; artifact 106,099,580 bytes, SHA-256 `0c895763eb40e8a49b04edc51f6c74714bc368f5db99a4ee5325f5fbb6f4e9e0`; rpath retained; contains CoreDevice + DVT Instruments launch paths. Launched helper successfully through `dvt` on the phone. |
| Interactive-result unsigned (`ios-unsigned`) | `526a9eb` | Xcode 27.2 / `mac_mini_m2` | **success** | Codemagic `6b3408ebba42a6823ff12172`; artifact 106,100,884 bytes, SHA-256 `387b601719135573f3ad2c029251f2f633943e13563fafb4de09414ba9ee7d9b`; list no longer globally disabled, result shown above setup. Used for the physical attempt that exposed the AFC path bug. |
| Absolute-AFC-path unsigned (`ios-unsigned`) | `d22fdea` | Xcode 27.2 / `mac_mini_m2` | **success** | Codemagic `6b34234627e443d305b35680`; artifact 106,101,292 bytes, SHA-256 `5b0a28bb4b2eb5b68187fce087ab06b5d9ba557b5e879e71d493d6038eb82bfd`; five Rust tests pass. **Physically validated**: helper result Verified, payload verified, helper uninstalled. |
| Signed development (`ios-development`) | `815edae` | Xcode 27.2 / Codemagic team | **blocked before build**: `No matching profiles found for bundle identifier "local.ipalab.app" and distribution type "development"` | Codemagic `6b337a22fd302ebfd724e83e`; the Codemagic team needs a development certificate/profile for this bundle ID (and a registered test device) before this workflow can run. |

The first build attempts were useful CI diagnostics: the public source export omitted `data_generated.go` and six runtime assets, the Codemagic image did not have Ninja, and a codemagic.yaml duration above 120 minutes is rejected. The committed CI scripts now fetch/check all pinned inputs and install Ninja. The historical baseline then passed on `ee9cc39` with the unmodified application before final infrastructure commits. Later full-app attempts in this session are recorded in the table as they complete.

**Launch-crash diagnosis and fix.** After the initial build, the user signed the artifact themselves and launched it on an iPhone 16 Pro (iPhone17,1), iOS 27.0.1 (24A446), Developer Mode, Team `4RVYU38Y85`. It terminated in `dyld` before `main` with `Library not loaded: @rpath/OpenSSL.framework/OpenSSL`, trying only `/usr/lib/swift/OpenSSL.framework/OpenSSL`. The old downloaded main executable had only the `/usr/lib/swift` rpath despite the framework being correctly embedded. Old `verify-installation.py` wrongly accepted any `/usr/lib/` candidate without checking that the file exists; it now requires the resolved path to exist. Commit `f331353` adds `@executable_path/Frameworks` to the app's `LD_RUNPATH_SEARCH_PATHS` and tightens the verifier. The rebuilt artifact's main executable has rpaths `/usr/lib/swift` and `@executable_path/Frameworks`, and the CI bundle verifier passed. No claim is made that the new artifact has been retried on the phone yet.

The current unsigned artifact in the investigation directory has SHA-256 `5b0a28bb4b2eb5b68187fce087ab06b5d9ba557b5e879e71d493d6038eb82bfd` (106,101,292 bytes), replacing the `387b60...` interactive-result build. Direct read-only inspection confirmed 25 ZIP entries, valid ZIP CRCs, app ID `local.ipalab.app` / version 1.1.7 (17), Bonjour declaration `_remotepairing._tcp`, embedded `Frameworks/OpenSSL.framework/OpenSSL`, bundled `StockDeviceHelper.ipa` with only `Info.plist`/executable/PkgInfo, and no root `_CodeSignature`/embedded profile (unsigned as intended). The test suite passed in both builds, including the five Rust tests and the StockDevice Swift core suite.

The signed workflow was intentionally attempted separately after the unsigned build and stopped at Codemagic profile resolution before compiling. No signed IPA was produced in this environment. That is a configured-credential blocker, not a build-script failure.

**Codemagic application:** `IPA-Decrypt`, app ID `6b336cf7cf11c6257c83d88d`, owned by the existing team/token. No secrets were added to the repository or printed here.


### 8.3 Automated host tests observed in this environment

- `cargo test --locked` for `stockdevice-ffi`: **4 passed**. Covers remote path allow-list, AFC document path candidates, lowercase hex, C-ABI version JSON, RPPairing validation and structured invalid-pairing error, including ignored extra lockdown fields.
- StockDevice Swift core suite through the real vendored ZIPFoundation: **PASS**. Covers pairing standalone/merged/lockdown/invalid/oversize and redacted descriptions; in-memory persistence/import-replace-remove; explicit/wildcard/expired/non-development profiles; signing-store files and secret store; request/manifest codec; manifest wrong job/nonce/bundle/failure/unsafe path; successful retrieval; missing-manifest timeout retry; one interrupted transfer retry; corruption rejection/no publication; invalid-session propagation; thin/fat Mach-O signature command detection; helper package request/profile/CodeResources injection and signed IPA digest.
- Swift typecheck of all new core files including coordinator/FFI against local C/Combine/Network stubs: passed. These stubs are only a host typecheck; real iOS build is exercised by Codemagic.
- `python3 scripts/check-localization.py`: **PASS** (1073 English translations).
- `python3 scripts/check-source.py`: **PASS** bounded private-data scan (2193 source/export files).

### 8.4 Mocked versus actual

| Layer | Evidence |
| --- | --- |
| Pairing parser/store, profile parsing/signing store, manifest/reader/timeouts/integrity, Mach-O detection, helper package assembly | Automated host tests; transport signer no-op in package test; crypto package digest real; parser format derived from public idevice/iLoader structures. |
| Rust FFI argument/path validation and error JSON | Rust unit tests. |
| `idevice` network session/RSD/service behavior | **Physically exercised**: RPPairing/RSD, AFC/InstallationProxy, HouseArrest and Instruments DVT launch succeeded. CoreDevice AppService was not advertised on this phone; `sd_launch` used DVT and reported `method=dvt`, while process listing/observation remained unconfirmed. |
| zsign actual signing | **Physically exercised**: helper was re-signed on-device, passed parent structural checks, installed through InstallationProxy, launched by DVT and delivered its result. Device ID chosen from wildcard profile was `app.panda9896.persimmon4840`. |
| App UI | **Physically exercised**: pairing/signing/tunnel/session/helper controls and verified result section were driven by the user on the phone. Earlier global disabling and retrieval path bugs were fixed and retested. |
| External tunnel, RSD, helper install/launch/retrieval | **Physically succeeded** on iPhone 16 Pro / iOS 27.0.1. Process observation was not confirmed because CoreDevice AppService was absent; output delivery and verified result proved execution. Recovery stress cases remain follow-up checks. |

## 9. Physical-device acceptance procedure and current results

Target: iPhone 16 Pro (iPhone17,1), iOS 27.0.1 (24A446), Developer Mode. The user externally signed each unsigned artifact and performed the launch/retry sequence. The final `5b0a28...` artifact completed the core acceptance path. Earlier failures and their fixes are retained below as evidence. The repeatable path is:

1. Sign/install the development IPA from Codemagic (or a local Xcode signed build) on the iPhone. Confirm Developer Mode and trusted developer certificate.
2. Start an external local tunnel app (for example TunnelBox/LocalDevVPN/local WireGuard) on the iPhone.
3. On the phone, open Stock iPhone Device, import the current iLoader record (merged plist), select a development p12/profile, enter password, save.
4. Tap “Check External Tunnel”. Expect `10.7.0.1` plus discovered/manual port, usually 49152 fallback.
5. Tap “Connect and Read RSD Diagnostics”. Verify protocol, MTU, UUID and service list. If service names are missing, the session is not proven usable.
6. Tap “Install, Run and Collect Helper”. Expect progress: sign → install → launch → retrieve → verify → remove.
7. Confirm screen reports verified, helper uninstalled, and correct 64 KiB payload size/SHA-256. Tap ShareLink and inspect the file.
8. Repeat after lock/sleep and with the tunnel toggled. Expect the one reconnect/retry policy to recover when the device session is still recoverable; restart tunnel and re-check if it is not.
9. Negative cases: remove/replace pairing, lockdown-only record, invalid p12 password/profile expiry, missing tunnel, locked device, second run duplicate cleanup, cancellation/low storage where practical.

Record per-run device model/build, tunnel app/signing profile, RSD service count, helper PID/process observation, manifest digest, helper removal, and recovery result privately. Do not include pairing/full UUID/profile/cert data in public logs.

Current physical result table:

| Step | Result |
| --- | --- |
| 1. Initial launch attempt | **Failed** with externally signed build `7d3421...`: `dyld` `Library missing`, `@rpath/OpenSSL.framework/OpenSSL`; crash before app code/UI. Fix in `f331353`; rebuilt artifact launched successfully on the phone. |
| Pairing, tunnel, RSD, helper signing/install | **Reached on iPhone 16 Pro / iOS 27.0.1** using the `d1e512...` build: the run reached helper launch, so the pairing record authenticated, external tunnel/RSD connected, signing profile was accepted by zsign's structural checks, and InstallationProxy reported installation complete. |
| Helper launch | **Failed** with `CoreDevice app service unavailable: service not found (launch_failed)`. The RSD handshake did not advertise `com.apple.coredevice.appservice`; launch had no fallback. Commit `ac30397` adds Instruments DVT process-control fallback and reports which launch method succeeded. Rebuilt artifact awaits device retest. |
| Helper launch and completion | **Observed on iPhone 16 Pro / iOS 27.0.1** with the DVT-fallback artifact: helper installed, launched via Instruments, and displayed **Delivered** (“The result is ready for IPA-Decrypt”). |
| Parent result display | Parent sheet disabled its whole list while busy, so the user could not scroll/see whether retrieval completed. Fixed by keeping the list scrollable, disabling only action buttons, surfacing the result above setup, and shortening each retrieval window to 15 s. |
| Handback attempt | With the UI fix, HouseArrest/AFC was reached but `Result/result.json` returned `AFC Object not found`. Root cause: Rust called AFC `open` without the required leading slash. FFI now prefixes `/` and probes `/Documents/...`/bare fallbacks (five Rust tests pass). Retested successfully with final artifact. |
| Final successful run (`5b0a28...`) | **Verified** result for helper `app.panda9896.persimmon4840`, job `6ecee389-e6d3-464d-9503-a9e42f64e89a`, launched PID `75930`, launch method `dvt`, helper uninstalled **Yes**, `payload.bin` **65,536 B**, SHA-256 `8a8ee7b9a31ee131f90d33bac0d613fae78464f3c65bab31d011ecbabe380646`, mode `probe`, osVersion `27.0.1 (24A446)`. Process observed was “Not confirmed” because CoreDevice process listing was unavailable. |
| Recovery stress cases | Lock/sleep, tunnel-toggle, and mid-transfer interruption tests are still manual follow-up checks; the successful run already used the one-reconnect/retry-capable implementation. |

## 10. Remaining blockers and Phase 2 requirements

1. **Core physical-device acceptance is complete; recovery evidence is thinner.** The successful run proves the main path on iOS 27.0.1. CoreDevice AppService was missing, so DVT launch was used and process observation remained unconfirmed. Still exercise lock/sleep, tunnel toggle/restart, reconnection and interrupted transfer before calling recovery hardened. No physical run was performed by the implementation host itself or against another iOS version.
2. **Signing identity availability.** `ios-development` needs a Codemagic-managed Apple Developer integration/certificate and a development profile for `local.ipalab.app` plus the target iPhone. Without those, only the unsigned build is reproducible. `zsign-swift`’s older rev may need replacement if iOS 27 rejects its signature; signature rejection will be an `installd`/InstallationProxy error.
3. **Physical recovery validation.** The code retries one operation/retrieval window; it cannot reproduce a VPN route that is gone. Validate device sleep, lock/unlock, tunnel restart and helper timeout behavior.
4. **TestFlight intentionally untouched.** No TestFlight path was modified or claimed compatible with future FairPlay processing.
5. **No FairPlay backend yet.** Phase 2 must add the helper's actual FairPlay processing separately, preserve this Phase 1 transport/result protocol (bump version only if schema changes), and independently validate licensed App Store and then TestFlight artifacts. Do not call current probe output decrypted.
6. **Device service variability risk.** Public `idevice` 0.1.68 is pre-1.0 and RSD service availability can change across iOS. Keep the FFI boundary narrow and errors explicit; pin updates and retest.
7. **Licensing review.** idevice (MIT), zsign/OpenSSL notices are filed. Cargo dependency transitive notices should be included in any binary redistribution review; zsign-swift itself is GPL-3.0. No Decryptonite code/resources are included.

## 11. Commands

Local checks used:

```sh
cargo test --locked --manifest-path apps/ios/StockDevice/rust/stockdevice-ffi/Cargo.toml
bash scripts/test-stockdevice-swift.sh
python3 scripts/check-localization.py
python3 scripts/check-source.py
python3 scripts/verify-installation.py --platform ios /path/to/IPADecrypt.app
```

Codemagic entrypoints:

```sh
bash scripts/ci-ios-baseline.sh              # existing + Phase 1 unsigned
bash scripts/ci-ios-signed.sh                # after Codemagic applies profiles
python3 scripts/verify-installation.py --platform ios .build-work/ios/Build/Products/Release-iphoneos/IPADecrypt.app
```

To regenerate infrastructure assets locally on macOS with Rust/Xcode installed:

```sh
bash scripts/fetch-ci-assets.sh
python3 scripts/prepare-store-assets.py --from .build-work/apple-store-assets
python3 scripts/build-native-ios.py --work .build-work/native-ios
bash scripts/build-stockdevice-rust.sh
bash scripts/package-stockdevice-helper.sh
```
