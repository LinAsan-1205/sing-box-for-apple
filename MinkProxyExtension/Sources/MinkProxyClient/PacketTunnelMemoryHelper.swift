import Darwin
import Foundation

/// Memory-budget and tunnel-config hardening helper for iOS `NEPacketTunnelProvider`,
/// which is terminated by Jetsam if resident memory exceeds Apple's 50 MiB ceiling.
public enum PacketTunnelMemoryHelper {
    /// Conservative Go runtime memory ceiling (32 MiB) leaving ~18 MiB headroom for iOS
    /// runtime overhead, NEPacketTunnelProvider buffers, and TLS state.
    public static let defaultGoMemLimitMiB: Int = 32
    public static let minimumGoMemLimitMiB: Int = 24
    public static let maximumGoMemLimitMiB: Int = 38
    public static let defaultGoGCPercent: Int = 50

    /// Clamps a requested `GOMEMLIMIT` MiB value into the safe iOS Network Extension range (`24...38`).
    public static func clampedLimitMiB(_ requestedMiB: Int) -> Int {
        min(max(requestedMiB, minimumGoMemLimitMiB), maximumGoMemLimitMiB)
    }

    /// Formats the Go runtime `GOMEMLIMIT` string (e.g. `"32MiB"`).
    public static func goMemoryLimitString(limitMiB: Int = defaultGoMemLimitMiB) -> String {
        "\(clampedLimitMiB(limitMiB))MiB"
    }

    /// Returns the recommended memory limit in bytes for `LibboxSetupOptions.oomMemoryLimit`.
    public static func recommendedOOMMemoryLimitBytes(limitMiB: Int = defaultGoMemLimitMiB) -> Int64 {
        Int64(clampedLimitMiB(limitMiB)) * 1024 * 1024
    }

    /// Applies `GOMEMLIMIT` and `GOGC` process environment variables before initializing `LibboxSetup`.
    /// Call at the earliest entry point of `PacketTunnelProvider.init()` / `startTunnel(...)`.
    @discardableResult
    public static func applyGoMemoryLimit(
        limitMiB: Int = defaultGoMemLimitMiB,
        goGCPercent: Int = defaultGoGCPercent
    ) -> String {
        let limitValue = goMemoryLimitString(limitMiB: limitMiB)
        let clampedGC = min(max(goGCPercent, 20), 100)
        setenv("GOMEMLIMIT", limitValue, 1)
        setenv("GOGC", String(clampedGC), 1)
        return limitValue
    }

    /// Prepares a `sing-box` JSON configuration for low-memory `NEPacketTunnelProvider` execution:
    /// 1. Rewrites remote `.srs` rule-sets to local pre-fetched files in the shared App Group container.
    /// 2. Places `experimental.cache_file` in the App Group cache directory when provided.
    /// 3. Ensures `log.level` is capped to `"warn"` when unspecified so log buffers stay compact.
    public static func prepareTunnelConfigData(
        _ rawConfigData: Data,
        localRuleSetPaths: [String: URL],
        appGroupCacheDirectory: URL? = nil
    ) throws -> Data {
        let rewrittenData = try RuleSetPrefetcher.rewriteConfigForLocalRuleSets(
            rawConfigData,
            cachedPaths: localRuleSetPaths
        )
        guard var root = try JSONSerialization.jsonObject(with: rewrittenData) as? [String: Any] else {
            return rewrittenData
        }

        if root["log"] == nil {
            root["log"] = ["level": "warn", "timestamp": true]
        }

        if let cacheDir = appGroupCacheDirectory {
            var experimental = (root["experimental"] as? [String: Any]) ?? [:]
            var cacheFile = (experimental["cache_file"] as? [String: Any]) ?? [:]
            cacheFile["enabled"] = true
            cacheFile["path"] = cacheDir.appendingPathComponent("cache.db").path
            experimental["cache_file"] = cacheFile
            root["experimental"] = experimental
        }

        return try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
    }
}
