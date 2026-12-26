import Foundation

/// Protocol constants matching `packages/api-crypto/src/primitives.ts`,
/// `apps/backend/utility/crypto/api_crypto.go`, and `apps/client-desktop/crates/crypto/src/api_crypto.rs`.
public enum APICryptoConstants {
    public static let protocolVersion: Int = 1
    public static let algorithmName: String = "X25519-AES256GCM"

    public static let keyByteLength: Int = 32
    public static let nonceByteLength: Int = 12
    public static let gcmTagByteLength: Int = 16
    public static let requestNonceByteLength: Int = 16

    public static let requestKeyLabel = Data("minkadmin:api-crypto:v1:request".utf8)
    public static let responseKeyLabel = Data("minkadmin:api-crypto:v1:response".utf8)
}

/// Wire HTTP headers exchanged with `apps/backend/internal/middleware/api_crypto.go`.
public enum APICryptoHeader {
    public static let version = "x-crypto-version"
    public static let keyID = "x-crypto-key-id"
    public static let clientKey = "x-crypto-client-key"
    public static let payload = "x-crypto-payload"
    public static let timestamp = "x-crypto-timestamp"
    public static let nonce = "x-crypto-nonce"
    public static let encrypted = "x-crypto-encrypted"
    public static let enabled = "x-crypto-enabled"
    public static let keyStale = "x-crypto-key-stale"
    public static let serverTime = "x-crypto-server-time"
}

/// Machine error codes emitted by `apps/backend` API crypto middleware.
public enum APICryptoErrorCode {
    public static let required = "API_CRYPTO_REQUIRED"
    public static let keyExpired = "API_CRYPTO_KEY_EXPIRED"
    public static let timestampExpired = "API_CRYPTO_TIMESTAMP_EXPIRED"
    public static let replayDetected = "API_CRYPTO_REPLAY_DETECTED"
    public static let decryptFailed = "API_CRYPTO_DECRYPT_FAILED"
}

/// Direction tag bound into AES-256-GCM Additional Authenticated Data (AAD).
public enum APICryptoDirection: String, Sendable, Equatable {
    case request
    case response
}

/// Server-configured encryption mode returned by `GET /api/public/crypto`.
public enum APICryptoMode: String, Codable, Sendable, Equatable {
    case response
    case both
}

/// Public API encryption configuration returned by `GET /api/public/crypto`.
public struct PublicAPICryptoConfig: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let mode: APICryptoMode
    public let scopes: [String]
    public let algorithm: String
    public let version: Int
    public let keyId: String?
    public let publicKey: String?
    public let replayProtection: Bool
    public let serverTime: Int64

    public init(
        enabled: Bool,
        mode: APICryptoMode = .response,
        scopes: [String] = [],
        algorithm: String = APICryptoConstants.algorithmName,
        version: Int = APICryptoConstants.protocolVersion,
        keyId: String? = nil,
        publicKey: String? = nil,
        replayProtection: Bool = false,
        serverTime: Int64 = 0
    ) {
        self.enabled = enabled
        self.mode = mode
        self.scopes = scopes
        self.algorithm = algorithm
        self.version = version
        self.keyId = keyId
        self.publicKey = publicKey
        self.replayProtection = replayProtection
        self.serverTime = serverTime
    }

    private enum CodingKeys: String, CodingKey {
        case enabled
        case mode
        case scopes
        case algorithm
        case version
        case keyId
        case publicKey
        case replayProtection
        case serverTime
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try container.decode(Bool.self, forKey: .enabled)
        mode = try container.decodeIfPresent(APICryptoMode.self, forKey: .mode) ?? .response
        scopes = try container.decodeIfPresent([String].self, forKey: .scopes) ?? []
        algorithm = try container.decodeIfPresent(String.self, forKey: .algorithm) ?? APICryptoConstants.algorithmName
        version = try container.decodeIfPresent(Int.self, forKey: .version) ?? APICryptoConstants.protocolVersion
        keyId = try container.decodeIfPresent(String.self, forKey: .keyId)
        publicKey = try container.decodeIfPresent(String.self, forKey: .publicKey)
        replayProtection = try container.decodeIfPresent(Bool.self, forKey: .replayProtection) ?? false
        serverTime = try container.decodeIfPresent(Int64.self, forKey: .serverTime) ?? 0
    }
}

/// JSON wire envelope carrying an AES-256-GCM encrypted payload (`{ "v": 1, "iv": "...", "ct": "..." }`).
public struct APICryptoEnvelope: Codable, Sendable, Equatable {
    public let v: Int
    public let iv: String
    public let ct: String

    public init(v: Int = APICryptoConstants.protocolVersion, iv: String, ct: String) {
        self.v = v
        self.iv = iv
        self.ct = ct
    }
}
