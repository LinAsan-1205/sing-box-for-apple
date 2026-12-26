import CryptoKit
import Foundation
import Security

/// Client-side derived directional AES-256-GCM keys and ephemeral X25519 public key.
public struct DerivedAPICryptoKeys: Sendable, Equatable {
    public let clientPublicKey: Data
    public let requestKey: Data
    public let responseKey: Data

    public init(clientPublicKey: Data, requestKey: Data, responseKey: Data) {
        self.clientPublicKey = clientPublicKey
        self.requestKey = requestKey
        self.responseKey = responseKey
    }
}

/// Server-side derived directional AES-256-GCM keys and server X25519 public key.
public struct ServerDerivedAPICryptoKeys: Sendable, Equatable {
    public let serverPublicKey: Data
    public let requestKey: Data
    public let responseKey: Data

    public init(serverPublicKey: Data, requestKey: Data, responseKey: Data) {
        self.serverPublicKey = serverPublicKey
        self.requestKey = requestKey
        self.responseKey = responseKey
    }
}

/// Per-request cryptographic exchange context retained to decrypt the matching HTTP response.
public struct APICryptoExchange: Sendable, Equatable {
    public let keyID: String
    public let responseKey: Data
    public let responseAAD: Data

    public init(keyID: String, responseKey: Data, responseAAD: Data) {
        self.keyID = keyID
        self.responseKey = responseKey
        self.responseAAD = responseAAD
    }
}

/// Prepared HTTP request headers, optional encrypted body, and response decryption context.
public struct PreparedEncryptedRequest: Sendable, Equatable {
    public let headers: [String: String]
    public let body: Data?
    public let encryptedEnvelope: APICryptoEnvelope?
    public let exchange: APICryptoExchange

    public init(
        headers: [String: String],
        body: Data?,
        encryptedEnvelope: APICryptoEnvelope?,
        exchange: APICryptoExchange
    ) {
        self.headers = headers
        self.body = body
        self.encryptedEnvelope = encryptedEnvelope
        self.exchange = exchange
    }
}

/// Pure Swift Apple `CryptoKit` implementation of `X25519 + HKDF-SHA256 + AES-256-GCM`
/// matching `packages/api-crypto` and `apps/backend/utility/crypto/api_crypto.go` byte-for-byte.
public enum APICrypto {
    /// Generates cryptographically secure random bytes via `SecRandomCopyBytes`.
    public static func randomBytes(count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            throw APICryptoError.randomGenerationFailed
        }
        return Data(bytes)
    }

    /// Generates a fresh random X25519 key pair `(privateKey, publicKey)` (each 32 raw bytes).
    public static func generateX25519KeyPair() -> (privateKey: Data, publicKey: Data) {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return (key.rawRepresentation, key.publicKey.rawRepresentation)
    }

    /// Derives the 32-byte X25519 public key corresponding to a 32-byte private key.
    public static func deriveX25519PublicKey(privateKey: Data) throws -> Data {
        guard privateKey.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: privateKey.count
            )
        }
        do {
            let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
            return key.publicKey.rawRepresentation
        } catch {
            throw APICryptoError.keyAgreementFailed
        }
    }

    /// Decodes a Base64URL-encoded 32-byte X25519 key.
    public static func decodeKeyBase64URL(_ encoded: String) throws -> Data {
        let raw = try Base64URL.decode(encoded)
        guard raw.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: raw.count
            )
        }
        return raw
    }

    /// Derives client-side directional AES-256-GCM keys from `(clientPrivateKey, serverPublicKey, keyID)`.
    ///
    /// Salt is `clientPublicKey || serverPublicKey || utf8(keyID.trim())`, with HKDF-SHA256 info labels
    /// `minkadmin:api-crypto:v1:request` and `minkadmin:api-crypto:v1:response`.
    public static func deriveDirectionalKeys(
        clientPrivateKey: Data,
        serverPublicKey: Data,
        keyID: String
    ) throws -> DerivedAPICryptoKeys {
        guard clientPrivateKey.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: clientPrivateKey.count
            )
        }
        guard serverPublicKey.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: serverPublicKey.count
            )
        }
        let trimmedKeyID = keyID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKeyID.isEmpty else {
            throw APICryptoError.emptyKeyID
        }

        let privKey: Curve25519.KeyAgreement.PrivateKey
        let peerPubKey: Curve25519.KeyAgreement.PublicKey
        let sharedSecret: SharedSecret
        do {
            privKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: clientPrivateKey)
            peerPubKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPublicKey)
            sharedSecret = try privKey.sharedSecretFromKeyAgreement(with: peerPubKey)
        } catch {
            throw APICryptoError.keyAgreementFailed
        }

        let clientPublicKey = privKey.publicKey.rawRepresentation
        let (requestKey, responseKey) = expandDirectionalKeys(
            sharedSecret: sharedSecret,
            clientPublicKey: clientPublicKey,
            serverPublicKey: serverPublicKey,
            trimmedKeyID: trimmedKeyID
        )
        return DerivedAPICryptoKeys(
            clientPublicKey: clientPublicKey,
            requestKey: requestKey,
            responseKey: responseKey
        )
    }

    /// Derives server-side directional AES-256-GCM keys from `(serverPrivateKey, clientPublicKey, keyID)`.
    public static func deriveServerDirectionalKeys(
        serverPrivateKey: Data,
        clientPublicKey: Data,
        keyID: String
    ) throws -> ServerDerivedAPICryptoKeys {
        guard serverPrivateKey.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: serverPrivateKey.count
            )
        }
        guard clientPublicKey.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: clientPublicKey.count
            )
        }
        let trimmedKeyID = keyID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKeyID.isEmpty else {
            throw APICryptoError.emptyKeyID
        }

        let privKey: Curve25519.KeyAgreement.PrivateKey
        let peerPubKey: Curve25519.KeyAgreement.PublicKey
        let sharedSecret: SharedSecret
        do {
            privKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: serverPrivateKey)
            peerPubKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientPublicKey)
            sharedSecret = try privKey.sharedSecretFromKeyAgreement(with: peerPubKey)
        } catch {
            throw APICryptoError.keyAgreementFailed
        }

        let serverPublicKey = privKey.publicKey.rawRepresentation
        let (requestKey, responseKey) = expandDirectionalKeys(
            sharedSecret: sharedSecret,
            clientPublicKey: clientPublicKey,
            serverPublicKey: serverPublicKey,
            trimmedKeyID: trimmedKeyID
        )
        return ServerDerivedAPICryptoKeys(
            serverPublicKey: serverPublicKey,
            requestKey: requestKey,
            responseKey: responseKey
        )
    }

    /// Constructs canonical AES-GCM AAD: `minkadmin:v1|<direction>|<keyID>|<timestamp>|<nonce>`.
    public static func buildAdditionalData(
        direction: APICryptoDirection,
        keyID: String,
        timestamp: String,
        nonce: String
    ) -> Data {
        let canonical = "minkadmin:v\(APICryptoConstants.protocolVersion)"
            + "|\(direction.rawValue)"
            + "|\(keyID.trimmingCharacters(in: .whitespacesAndNewlines))"
            + "|\(timestamp.trimmingCharacters(in: .whitespacesAndNewlines))"
            + "|\(nonce.trimmingCharacters(in: .whitespacesAndNewlines))"
        return Data(canonical.utf8)
    }

    /// Encrypts `plainBytes` with AES-256-GCM using an explicit 12-byte IV.
    public static func sealEnvelope(
        key: Data,
        plainBytes: Data,
        additionalData: Data,
        iv: Data
    ) throws -> APICryptoEnvelope {
        guard key.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: key.count
            )
        }
        guard iv.count == APICryptoConstants.nonceByteLength else {
            throw APICryptoError.invalidIVLength(
                expected: APICryptoConstants.nonceByteLength,
                actual: iv.count
            )
        }

        let sealedBox: AES.GCM.SealedBox
        do {
            let nonce = try AES.GCM.Nonce(data: iv)
            let symmetricKey = SymmetricKey(data: key)
            sealedBox = try AES.GCM.seal(
                plainBytes,
                using: symmetricKey,
                nonce: nonce,
                authenticating: additionalData
            )
        } catch {
            throw APICryptoError.encryptionFailed
        }

        var combinedCipherAndTag = Data(capacity: sealedBox.ciphertext.count + sealedBox.tag.count)
        combinedCipherAndTag.append(sealedBox.ciphertext)
        combinedCipherAndTag.append(sealedBox.tag)

        return APICryptoEnvelope(
            v: APICryptoConstants.protocolVersion,
            iv: Base64URL.encode(iv),
            ct: Base64URL.encode(combinedCipherAndTag)
        )
    }

    /// Encrypts `plainBytes` with AES-256-GCM using a fresh random 12-byte IV.
    public static func sealEnvelope(
        key: Data,
        plainBytes: Data,
        additionalData: Data
    ) throws -> APICryptoEnvelope {
        let iv = try randomBytes(count: APICryptoConstants.nonceByteLength)
        return try sealEnvelope(key: key, plainBytes: plainBytes, additionalData: additionalData, iv: iv)
    }

    /// Validates and decrypts an `APICryptoEnvelope` using AES-256-GCM.
    public static func openEnvelope(
        key: Data,
        envelope: APICryptoEnvelope,
        additionalData: Data
    ) throws -> Data {
        guard envelope.v == APICryptoConstants.protocolVersion else {
            throw APICryptoError.unsupportedEnvelopeVersion(envelope.v)
        }
        guard key.count == APICryptoConstants.keyByteLength else {
            throw APICryptoError.invalidKeyLength(
                expected: APICryptoConstants.keyByteLength,
                actual: key.count
            )
        }

        let ivBytes = try Base64URL.decode(envelope.iv)
        guard ivBytes.count == APICryptoConstants.nonceByteLength else {
            throw APICryptoError.invalidIVLength(
                expected: APICryptoConstants.nonceByteLength,
                actual: ivBytes.count
            )
        }

        let combined = try Base64URL.decode(envelope.ct)
        guard combined.count >= APICryptoConstants.gcmTagByteLength else {
            throw APICryptoError.ciphertextTooShort(actual: combined.count)
        }

        let splitOffset = combined.count - APICryptoConstants.gcmTagByteLength
        let ciphertext = combined.prefix(splitOffset)
        let tag = combined.suffix(APICryptoConstants.gcmTagByteLength)

        do {
            let nonce = try AES.GCM.Nonce(data: ivBytes)
            let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            let symmetricKey = SymmetricKey(data: key)
            return try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: additionalData)
        } catch {
            throw APICryptoError.decryptionFailed
        }
    }

    /// Prepares encrypted request headers, optional encrypted body, and response decryption context
    /// using caller-provided randomness (for deterministic golden-vector testing).
    public static func prepareEncryptedRequestDeterministic(
        serverPublicKey: Data,
        keyID: String,
        mode: APICryptoMode,
        serializedBody: Data?,
        timestampMillis: Int64,
        clientPrivateKey: Data,
        nonceBytes: Data,
        payloadIV: Data?
    ) throws -> PreparedEncryptedRequest {
        let trimmedKeyID = keyID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKeyID.isEmpty else {
            throw APICryptoError.emptyKeyID
        }

        let derived = try deriveDirectionalKeys(
            clientPrivateKey: clientPrivateKey,
            serverPublicKey: serverPublicKey,
            keyID: trimmedKeyID
        )
        let timestamp = String(timestampMillis)
        let nonce = Base64URL.encode(nonceBytes)

        var headers: [String: String] = [
            APICryptoHeader.version: String(APICryptoConstants.protocolVersion),
            APICryptoHeader.keyID: trimmedKeyID,
            APICryptoHeader.clientKey: Base64URL.encode(derived.clientPublicKey),
            APICryptoHeader.timestamp: timestamp,
            APICryptoHeader.nonce: nonce,
        ]

        var outgoingBody = serializedBody
        var encryptedEnvelope: APICryptoEnvelope?

        if mode == .both, let plainBody = serializedBody, !plainBody.isEmpty {
            let requestAAD = buildAdditionalData(
                direction: .request,
                keyID: trimmedKeyID,
                timestamp: timestamp,
                nonce: nonce
            )
            let envelope: APICryptoEnvelope
            if let explicitIV = payloadIV {
                envelope = try sealEnvelope(
                    key: derived.requestKey,
                    plainBytes: plainBody,
                    additionalData: requestAAD,
                    iv: explicitIV
                )
            } else {
                envelope = try sealEnvelope(
                    key: derived.requestKey,
                    plainBytes: plainBody,
                    additionalData: requestAAD
                )
            }
            let encodedEnvelope = try JSONEncoder().encode(envelope)
            headers[APICryptoHeader.payload] = "1"
            outgoingBody = encodedEnvelope
            encryptedEnvelope = envelope
        }

        let responseAAD = buildAdditionalData(
            direction: .response,
            keyID: trimmedKeyID,
            timestamp: timestamp,
            nonce: nonce
        )

        return PreparedEncryptedRequest(
            headers: headers,
            body: outgoingBody,
            encryptedEnvelope: encryptedEnvelope,
            exchange: APICryptoExchange(
                keyID: trimmedKeyID,
                responseKey: derived.responseKey,
                responseAAD: responseAAD
            )
        )
    }

    /// Prepares encrypted request headers and optional encrypted body using OS CSPRNG randomness.
    public static func prepareEncryptedRequest(
        serverPublicKey: Data,
        keyID: String,
        mode: APICryptoMode,
        serializedBody: Data?,
        timestampMillis: Int64
    ) throws -> PreparedEncryptedRequest {
        let (clientPrivateKey, _) = generateX25519KeyPair()
        let nonceBytes = try randomBytes(count: APICryptoConstants.requestNonceByteLength)
        return try prepareEncryptedRequestDeterministic(
            serverPublicKey: serverPublicKey,
            keyID: keyID,
            mode: mode,
            serializedBody: serializedBody,
            timestampMillis: timestampMillis,
            clientPrivateKey: clientPrivateKey,
            nonceBytes: nonceBytes,
            payloadIV: nil
        )
    }

    /// Parses and decrypts an encrypted JSON response body using the request's `APICryptoExchange`.
    public static func openEncryptedResponse(
        exchange: APICryptoExchange,
        envelopeData: Data
    ) throws -> Data {
        let envelope: APICryptoEnvelope
        do {
            envelope = try JSONDecoder().decode(APICryptoEnvelope.self, from: envelopeData)
        } catch {
            throw APICryptoError.invalidEnvelopeJSON
        }
        return try openEnvelope(
            key: exchange.responseKey,
            envelope: envelope,
            additionalData: exchange.responseAAD
        )
    }

    private static func expandDirectionalKeys(
        sharedSecret: SharedSecret,
        clientPublicKey: Data,
        serverPublicKey: Data,
        trimmedKeyID: String
    ) -> (requestKey: Data, responseKey: Data) {
        let keyIDBytes = Data(trimmedKeyID.utf8)
        var salt = Data(capacity: clientPublicKey.count + serverPublicKey.count + keyIDBytes.count)
        salt.append(clientPublicKey)
        salt.append(serverPublicKey)
        salt.append(keyIDBytes)

        let requestSymmetric = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: APICryptoConstants.requestKeyLabel,
            outputByteCount: APICryptoConstants.keyByteLength
        )
        let responseSymmetric = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: APICryptoConstants.responseKeyLabel,
            outputByteCount: APICryptoConstants.keyByteLength
        )

        let requestKey = requestSymmetric.withUnsafeBytes { Data($0) }
        let responseKey = responseSymmetric.withUnsafeBytes { Data($0) }
        return (requestKey, responseKey)
    }
}
