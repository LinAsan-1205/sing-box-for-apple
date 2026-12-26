import Foundation

/// Errors thrown by `MinkProxyCrypto` cryptographic operations.
public enum APICryptoError: Error, LocalizedError, Sendable, Equatable {
    case invalidBase64URL
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidIVLength(expected: Int, actual: Int)
    case emptyKeyID
    case unsupportedEnvelopeVersion(Int)
    case ciphertextTooShort(actual: Int)
    case invalidEnvelopeJSON
    case keyAgreementFailed
    case encryptionFailed
    case decryptionFailed
    case randomGenerationFailed

    public var errorDescription: String? {
        switch self {
        case .invalidBase64URL:
            "Invalid unpadded Base64URL encoding"
        case let .invalidKeyLength(expected, actual):
            "Invalid key length: expected \(expected) bytes, got \(actual)"
        case let .invalidIVLength(expected, actual):
            "Invalid IV length: expected \(expected) bytes, got \(actual)"
        case .emptyKeyID:
            "API crypto key ID must not be empty"
        case let .unsupportedEnvelopeVersion(version):
            "Unsupported API crypto envelope version: \(version)"
        case let .ciphertextTooShort(actual):
            "Encrypted ciphertext is too short: \(actual) bytes"
        case .invalidEnvelopeJSON:
            "Encrypted API crypto envelope JSON is invalid"
        case .keyAgreementFailed:
            "X25519 key agreement failed"
        case .encryptionFailed:
            "AES-256-GCM encryption failed"
        case .decryptionFailed:
            "AES-256-GCM authentication or decryption failed"
        case .randomGenerationFailed:
            "Secure random byte generation failed"
        }
    }
}
