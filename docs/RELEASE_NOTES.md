# IPA Decrypt · macOS 1.2.8 / iOS 1.1.7

This maintenance release improves App Store request diagnostics on both platforms and adds dark and tinted app icons on iOS.

## macOS 1.2.8 (build 20)

- Failed store requests now show redacted Apple failure codes and HTTP status values in error messages and failed processing records. This covers free-license acquisition, version lookup and download requests.
- Preserve the numeric Apple failure code when a `2059` temporarily-unavailable response triggers a fallback purchase attempt that also fails.

## iOS 1.1.7 (build 17)

- Include the same App Store request diagnostics and retry-code preservation as macOS.
- Add dark and tinted app icon variants for iOS 18 and later appearance modes. The icons were originally designed and contributed by [@zclg7766-beep](https://github.com/zclg7766-beep) ([#14](https://github.com/Re13orn/IPA-Decrypt/issues/14)).

## Validation

- macOS and iOS Release builds pass.
- Go tests cover numeric failure-code classification, fallback retry metadata preservation and redaction of raw error text; the offline Swift suite passes.
- iOS `Assets.car` contains light, `UIAppearanceDark` and `ISAppearanceTintable` 1024×1024 AppIcon renditions.
- The packaged macOS app passes ad-hoc signature verification and offline startup/helper checks; the DMG is mounted and verified.
- The unsigned iOS device IPA passes installation-resource and platform checks.
- Release source, dependency-lock and installation checks pass.
- The failure-diagnostic path was verified with synthetic metadata and bridge tests. The account-specific authorization failure reported in #13 was not reproduced with a real account during this release validation.

## 中文

本次维护更新改进了两端的 App Store 请求诊断，并为 iOS 增加深色与着色应用图标。

- 商店请求失败时，错误提示与失败任务记录会显示脱敏的 Apple 错误码或 HTTP 状态，覆盖免费授权获取、版本查询与下载请求。
- Apple 返回 `2059` 临时不可用并触发备用购买参数重试时，如果重试仍失败，会保留首次返回的数字错误码。
- iOS 1.1.7 同步上述诊断修复，并新增适用于 iOS 18 及以上外观模式的深色与着色图标。图标由 [@zclg7766-beep](https://github.com/zclg7766-beep) 原创设计并贡献（[#14](https://github.com/Re13orn/IPA-Decrypt/issues/14)）。

## Downloads / 下载

- `IPA-Decrypt-macOS-1.2.8-arm64.dmg` · Apple Silicon · macOS 15+. Ad-hoc signed and not notarized.
- `IPA-Decrypt-iOS-1.1.7-unsigned.ipa` · iOS 16+. Sign with a method supported by your device before installation.
- `IPA-Decrypt-source.zip` · Source preparation archive. Generated runtime resources must be prepared as described in the build guide.
- `SHA256SUMS` · SHA-256 checksums for all release assets.

The iOS package is unsigned. macOS uses an ad-hoc signature and requires the standard Gatekeeper confirmation documented in the installation guide.
