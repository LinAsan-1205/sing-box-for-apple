import CryptoKit
import Foundation
import MinkProxyCrypto
import Security

/// Abstraction over secure credential and device identity persistence (Keychain in production,
/// `InMemoryCredentialStore` in tests).
public protocol CredentialStore: Sendable {
    func saveData(_ data: Data, forKey key: String) async throws
    func loadData(forKey key: String) async throws -> Data?
    func delete(forKey key: String) async throws
}

/// Standard storage keys shared between the main `SFI` app and `NEPacketTunnelProvider`.
public enum MinkProxyStorageKey {
    public static let sessionCredentials = "minkproxy.session.credentials.v1"
    public static let deviceHWID = "minkproxy.device.hwid.v1"
    public static let operatingMode = "minkproxy.app.operating_mode.v1"
}

public extension CredentialStore {
    func saveSessionCredentials(_ credentials: ManagedSessionCredentials) async throws {
        let encoded = try JSONEncoder().encode(credentials)
        try await saveData(encoded, forKey: MinkProxyStorageKey.sessionCredentials)
    }

    func loadSessionCredentials() async throws -> ManagedSessionCredentials? {
        guard let raw = try await loadData(forKey: MinkProxyStorageKey.sessionCredentials) else {
            return nil
        }
        return try JSONDecoder().decode(ManagedSessionCredentials.self, from: raw)
    }

    func clearSessionCredentials() async throws {
        try await delete(forKey: MinkProxyStorageKey.sessionCredentials)
    }
}

/// Apple Security.framework Keychain store supporting shared App Group `accessGroup`
/// so both the main iOS app and the `NEPacketTunnelProvider` extension share credentials securely.
public struct KeychainCredentialStore: CredentialStore {
    public let service: String
    public let accessGroup: String?

    public init(service: String = "com.minkproxy.ios", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func saveData(_ data: Data, forKey key: String) async throws {
        var query = baseQuery(forKey: key)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let addStatus = SecItemAdd(query as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            let searchQuery = baseQuery(forKey: key)
            let attributesToUpdate: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            let updateStatus = SecItemUpdate(searchQuery as CFDictionary, attributesToUpdate as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw ControlPlaneClientError.keychainError(updateStatus)
            }
            return
        }
        guard addStatus == errSecSuccess else {
            throw ControlPlaneClientError.keychainError(addStatus)
        }
    }

    public func loadData(forKey key: String) async throws -> Data? {
        var query = baseQuery(forKey: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw ControlPlaneClientError.keychainError(status)
        }
        return item as? Data
    }

    public func delete(forKey key: String) async throws {
        let status = SecItemDelete(baseQuery(forKey: key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw ControlPlaneClientError.keychainError(status)
        }
    }

    private func baseQuery(forKey key: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
        if let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}

/// Actor-isolated in-memory `CredentialStore` test double requiring zero Keychain entitlements.
public actor InMemoryCredentialStore: CredentialStore {
    private var storage: [String: Data] = [:]

    public init(initial: [String: Data] = [:]) {
        storage = initial
    }

    public func saveData(_ data: Data, forKey key: String) async throws {
        storage[key] = data
    }

    public func loadData(forKey key: String) async throws -> Data? {
        storage[key]
    }

    public func delete(forKey key: String) async throws {
        storage.removeValue(forKey: key)
    }

    public func allKeys() -> [String] {
        Array(storage.keys).sorted()
    }
}

/// Generates and persists a stable, privacy-preserving 64-char hex HWID in the App Group Keychain.
/// Re-binding the same device reuses the identical HWID and never consumes an extra `hwid_limit` slot.
public struct HWIDProvider: Sendable {
    private let store: any CredentialStore
    private let namespace: String

    public init(store: any CredentialStore, namespace: String = "minkproxy:ios:hwid:v1") {
        self.store = store
        self.namespace = namespace
    }

    /// Returns the persisted HWID, generating and saving a new random SHA-256-derived identifier on first call.
    public func stableHWID() async throws -> String {
        if let existing = try await store.loadData(forKey: MinkProxyStorageKey.deviceHWID),
           let decoded = String(data: existing, encoding: .utf8),
           !decoded.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        {
            return decoded
        }

        let seed = try APICrypto.randomBytes(count: 32)
        var material = Data(namespace.utf8)
        material.append(seed)
        let digest = SHA256.hash(data: material)
        let hexHWID = digest.map { String(format: "%02x", $0) }.joined()

        try await store.saveData(Data(hexHWID.utf8), forKey: MinkProxyStorageKey.deviceHWID)
        return hexHWID
    }
}
