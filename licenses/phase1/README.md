# Phase 1 notices

- `idevice-LICENSE.txt`: upstream `jkcoxson/idevice` MIT license, matching the `=0.1.68` dependency in `apps/ios/StockDevice/rust/stockdevice-ffi/Cargo.lock`.
- `zsign-LICENSE.txt`: upstream `zhlynn/zsign` MIT license.
- `zsign-swift-LICENSE.txt`: `loyahdev/zsign-swift` GPL-3.0 license; the Xcode project pins commit `574ad0bc993ecb2b13b170730bd5b196005034b4`.
- `OpenSSL-LICENSE.txt`: Apache-2.0 text for the OpenSSL framework redistributed by the pinned `zsign-swift` package.

`Cargo.lock` is the authoritative transitive Rust dependency pin. A complete binary redistribution review should also collect notices for those crates and confirm the exact OpenSSL version in the resolved `zsign-swift` binary.
