import Foundation
import MinkProxyClient
import Testing

@Suite("CredentialStore & Stable HWID")
struct KeychainAndHWIDTests {
    @Test("InMemoryCredentialStore persists, updates, and deletes credentials cleanly")
    func inMemoryStoreRoundTrip() async throws {
        let store = InMemoryCredentialStore()
        #expect(try await store.loadSessionCredentials() == nil)

        let initial = ManagedSessionCredentials(
            serverURL: "https://panel.example.com",
            fallbackEndpoints: ["https://cdn.example.com"],
            accessToken: "access-1",
            refreshToken: "refresh-1",
            deviceID: "dev-1",
            groupID: "grp-1",
            expiresAt: "2026-12-26T00:00:00Z",
            configETag: "\"etag-1\"",
            selectedRoutingMode: .rule
        )
        try await store.saveSessionCredentials(initial)
        let loaded = try await store.loadSessionCredentials()
        #expect(loaded == initial)

        var updated = initial
        updated.accessToken = "access-2"
        updated.selectedRoutingMode = .global
        try await store.saveSessionCredentials(updated)
        #expect(try await store.loadSessionCredentials() == updated)

        try await store.clearSessionCredentials()
        #expect(try await store.loadSessionCredentials() == nil)
    }

    @Test("HWIDProvider generates a stable 64-char hex identifier persisted across calls")
    func stableHWIDGenerationAndPersistence() async throws {
        let storeA = InMemoryCredentialStore()
        let providerA = HWIDProvider(store: storeA)

        let first = try await providerA.stableHWID()
        let second = try await providerA.stableHWID()
        #expect(first == second)
        #expect(first.count == 64)
        #expect(first.allSatisfy { $0.isHexDigit })

        let storeB = InMemoryCredentialStore()
        let providerB = HWIDProvider(store: storeB)
        let other = try await providerB.stableHWID()
        #expect(other != first)
    }
}
