# MinkProxyExtension

Isolated Swift Package (`swift-tools-version: 6.0`) implementing Milestone 5 MinkProxy customizations for `apps/client-apple` (`SagerNet/sing-box-for-apple`) without modifying upstream files.

## Modules

- **`MinkProxyCrypto`**: Pure Swift Apple `CryptoKit` implementation of `X25519 + HKDF-SHA256 + AES-256-GCM` matching `packages/api-crypto`, `apps/backend/utility/crypto/api_crypto.go`, and `apps/client-desktop/crates/crypto` byte-for-byte.
- **`MinkProxyClient`**:
  - `KeychainCredentialStore` (App Group Keychain) + `InMemoryCredentialStore` test double + `HWIDProvider`.
  - Encrypted async `URLSession` `ControlPlaneClient` for `/api/proxy/client/{bind,refresh,profile,config,devices,devices/:id,unbind,report-unreachable,heartbeat,notifications,notifications/ack}` with `If-None-Match` ETag caching, crypto self-healing, and `fallbackApiEndpoints` failover.
  - `RuleSetPrefetcher` for downloading and SHA-256 verifying `.srs` files into the shared App Group container before tunnel launch.
  - `PacketTunnelMemoryHelper` enforcing `GOMEMLIMIT=32MiB` and local `.srs` config rewriting to stay well under Apple's 50 MiB `NEPacketTunnelProvider` RAM limit.
  - `AlertNotificationCoordinator` for deduplicated local OS quota/expiry/security notifications.
- **`MinkProxyUI`**: Native SwiftUI views following Apple HIG:
  - `ControlPlaneOnboardingView` (Server URL + Bind Code + Standalone / Third-Party Mode hybrid bypass)
  - `MinkProxyDashboardView` (Connect hero, quota/expiry/devices card, 4-mode routing switcher, Node selector with unreachable report, `.srs` mirror sync card, shortcut to upstream SFI Profiles & QR import)
  - `MinkProxyDeviceListView` & `MinkProxyRootContainerView`

## Testing

```bash
cd apps/client-apple/MinkProxyExtension
swift test
```

See `../Config/INTEGRATION.md` for Xcode wiring, signing templates, and TestFlight / Ad-Hoc / Sideload build commands.
