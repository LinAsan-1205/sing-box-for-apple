# MinkProxy iOS Integration & Private Distribution Guide

`apps/client-apple` is our fork of `SagerNet/sing-box-for-apple`. All MinkProxy customizations live inside the isolated local Swift Package `MinkProxyExtension/` and `Config/` so upstream SagerNet updates rebase/merge cleanly with near-zero conflicts.

## 1. Prerequisites

1. **Build or place `Libbox.xcframework`**:
   - Run `scripts/sing-box/build-core.sh --target ios` (which outputs `apps/client-apple/Frameworks/Libbox.xcframework` with `with_low_memory` and omits heavyweight tags to protect iOS's 50 MiB `NEPacketTunnelProvider` RAM limit).
   - Upstream `sing-box.xcodeproj` references `Libbox.xcframework` at the `apps/client-apple/` root (already ignored by upstream `.gitignore`), so create a local symlink before opening Xcode:
     ```bash
     cd apps/client-apple
     ln -sfn Frameworks/Libbox.xcframework Libbox.xcframework
     ```
   - `Frameworks/.gitignore` also ignores `Libbox.xcframework/` so the ~215 MB binary framework stays untracked.
   - Note: Upstream `sing-box-for-apple` (`276e7fd`) references `LibboxTailscaleStatusHandlerProtocol` in its optional Tailscale UI (`Library/Network/TaildropTargets.swift`). When compiling the full upstream `SFI` Xcode target without removing upstream Tailscale views, include `with_tailscale` in `Libbox.xcframework` tags; for pure low-memory custom targets, link `MinkProxyExtension` directly against the slim `with_low_memory` `Libbox.xcframework`.
2. **Prepare local signing configuration (gitignored)**:
   ```bash
   cd apps/client-apple
   cp Config/MinkProxy.xcconfig.example Config/MinkProxy.xcconfig
   # Edit Config/MinkProxy.xcconfig and set DEVELOPMENT_TEAM, BASE_PACKAGE_IDENTIFIER, APP_GROUP_ID
   ```
   Ensure the App Group (`group.<BASE_PACKAGE_IDENTIFIER>`), Network Extension (`packet-tunnel-provider`), and Keychain Sharing entitlements are enabled for both `$(PRODUCT_BUNDLE_IDENTIFIER)` and `$(PACKET_TUNNEL_BUNDLE_ID)` in your Apple Developer portal.

## 2. Minimal-Diff Xcode Project Wiring (`sing-box.xcodeproj`)

Attach the local Swift Package without altering upstream `ApplicationLibrary` or `Library` internals:

1. In Xcode, open `apps/client-apple/sing-box.xcodeproj`.
2. Go to **Project `sing-box` -> Package Dependencies -> `+` -> Add Local...** and select `apps/client-apple/MinkProxyExtension`.
3. Link products to targets:
   - **`SFI` target**: link `MinkProxyCrypto`, `MinkProxyClient`, and `MinkProxyUI`.
   - **`Extension` target (`PacketTunnelProvider`)**: link `MinkProxyClient`.
4. **Hook `Extension/PacketTunnelProvider.swift`** (3-line memory hardening before `LibboxSetup`):
   ```swift
   import Foundation
   import Library
   import MinkProxyClient

   class PacketTunnelProvider: ExtensionProvider {
       override init() {
           PacketTunnelMemoryHelper.applyGoMemoryLimit(limitMiB: 32)
           super.init()
       }
   }
   ```
   Pre-fetching `.srs` rule-sets into the App Group container via `RuleSetPrefetcher` from the main `SFI` app before tunnel start + applying `GOMEMLIMIT=32MiB` keeps `NEPacketTunnelProvider` comfortably below Apple's 50 MiB Jetsam limit.
5. **Hook `SFI/Application.swift`** (wrap `MainView()` with `MinkProxyRootContainerView` while preserving all upstream SFI Profile & QR import flows):
   ```swift
   import MinkProxyClient
   import MinkProxyUI

   // Inside Application:
   // Construct MinkProxyViewModel with:
   //   - KeychainCredentialStore(service: AppConfiguration.packageName, accessGroup: AppConfiguration.appGroupID)
   //   - RuleSetPrefetcher(cacheDirectory: RuleSetPrefetcher.appGroupRulesetsDirectory(appGroupID: AppConfiguration.appGroupID)!)
   //   - A MinkProxyTunnelBridge adapter forwarding applyPreparedConfig/startTunnel/stopTunnel to ProfileManager & ExtensionProfile
   // Render:
   //   MinkProxyRootContainerView(viewModel: minkProxyViewModel) {
   //       MainView() // Upstream SFI Dashboard, Profiles & QR scanner remain 100% intact
   //   }
   ```

## 3. Running Unit Tests (No Signing or Xcode Project Required)

```bash
cd apps/client-apple/MinkProxyExtension
swift test
```

This runs:
- Cross-language `X25519 + HKDF-SHA256 + AES-256-GCM` golden vector parity tests matching `apps/backend/utility/crypto/api_crypto_test.go`, `packages/api-crypto`, and `apps/client-desktop`.
- `CredentialStore` & stable `HWIDProvider` tests.
- Encrypted `ControlPlaneClient` lifecycle, `If-None-Match` ETag `304`, fallback endpoint failover, and `API_CRYPTO_KEY_EXPIRED` self-heal tests.
- `.srs` `RuleSetPrefetcher` SHA-256 verification, App Group config rewriting, and `PacketTunnelMemoryHelper` `GOMEMLIMIT` tests.
- `@MainActor` `MinkProxyViewModel` hybrid onboarding/dashboard/standalone flow tests.

## 4. Build & Distribution Commands

### Debug Build Check (Requires `Frameworks/Libbox.xcframework`)
```bash
cd apps/client-apple
xcodebuild build \
  -project sing-box.xcodeproj \
  -scheme SFI \
  -configuration Debug \
  -destination 'generic/platform=iOS' \
  -xcconfig Config/MinkProxy.xcconfig \
  -skipMacroValidation \
  -skipPackagePluginValidation
```

### TestFlight Release
```bash
cp Config/ExportOptions-TestFlight.plist.example Config/ExportOptions-TestFlight.plist
xcodebuild archive \
  -project sing-box.xcodeproj \
  -scheme SFI \
  -configuration Release \
  -destination 'generic/platform=iOS' \
  -archivePath build/MinkProxy-iOS.xcarchive \
  -xcconfig Config/MinkProxy.xcconfig \
  -skipMacroValidation -skipPackagePluginValidation

xcodebuild -exportArchive \
  -archivePath build/MinkProxy-iOS.xcarchive \
  -exportOptionsPlist Config/ExportOptions-TestFlight.plist \
  -exportPath build/TestFlight
```

### Ad-Hoc `.ipa` + OTA `manifest.plist` (for `minkAdmin` `updater` `proxy-ios`)
```bash
cp Config/ExportOptions-AdHoc.plist.example Config/ExportOptions-AdHoc.plist
xcodebuild -exportArchive \
  -archivePath build/MinkProxy-iOS.xcarchive \
  -exportOptionsPlist Config/ExportOptions-AdHoc.plist \
  -exportPath build/AdHoc
```
Upload the exported `.ipa` and `manifest.plist` to `minkAdmin`'s `updater` release channel (`appKey = proxy-ios`) so `apps/frontend/download` serves one-tap `itms-services://` OTA installs.

### Local Sideloading (AltStore / SideStore / TrollStore)
```bash
cp Config/ExportOptions-Sideload.plist.example Config/ExportOptions-Sideload.plist
xcodebuild -exportArchive \
  -archivePath build/MinkProxy-iOS.xcarchive \
  -exportOptionsPlist Config/ExportOptions-Sideload.plist \
  -exportPath build/Sideload
```
