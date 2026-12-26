import Foundation
import MinkProxyCrypto
import Testing

/// Golden test vectors shared verbatim across:
/// - `packages/api-crypto/src/primitives.ts` (TypeScript)
/// - `apps/backend/utility/crypto/api_crypto_test.go` (Go)
/// - `apps/client-desktop/crates/crypto/src/api_crypto.rs` (Rust)
/// - `apps/client-apple/MinkProxyExtension` (Swift / Apple CryptoKit)
@Suite("APICrypto Golden Vector Cross-Language Parity")
struct APICryptoGoldenVectorTests {
    private static let goldenClientPrivHex =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    private static let goldenServerPrivHex =
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    private static let goldenClientPubB64 =
        "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"
    private static let goldenServerPubB64 =
        "ST6C_HRGSlkmiBdiPSBTxeuOLMSpiLT-4XnsawENUx0"
    private static let goldenKeyID = "key-2026-v1"
    private static let goldenTimestamp = "1766660000000"
    private static let goldenNonce = "goldenNonce123456"
    private static let goldenRequestKeyHex =
        "a6ec69b93bec7e0dc1cfd37dd352ff3203b0a861c7ed04bb8e97cdd0d42dae98"
    private static let goldenResponseKeyHex =
        "62f87d365dbf9294e19f7410040dec9c21c8064fa7354db42a5e3943986be120"
    private static let goldenReqAAD =
        "minkadmin:v1|request|key-2026-v1|1766660000000|goldenNonce123456"
    private static let goldenRespAAD =
        "minkadmin:v1|response|key-2026-v1|1766660000000|goldenNonce123456"
    private static let goldenReqIVHex = "101112131415161718191a1b"
    private static let goldenRespIVHex = "202122232425262728292a2b"
    private static let goldenReqPlain =
        #"{"bindCode":"BIND-TEST-01","hwid":"hwid-abc","platform":"macos"}"#
    private static let goldenReqEnvIV = "EBESExQVFhcYGRob"
    private static let goldenReqEnvCT =
        "UyZw0XAQHLRu8dVI55RdywnaUdIIk1lN3mKWcRv-B6AEk2CdugYvaU5MpJI3ltz-AXUJMHoXuXbWanK-JFWbUt1AbesmC9j0jzIZNu7BRJ4"
    private static let goldenRespPlain =
        #"{"accessToken":"tok-1","deviceId":"dev-1"}"#
    private static let goldenRespEnvIV = "ICEiIyQlJicoKSor"
    private static let goldenRespEnvCT =
        "ZvPeMFBtWW8YGvX0nyTWfPV0_jI8jpRHuKtev1M6bcv9uxv6xFugrvrTBxwtL21IcdLjECd3AzQJ3g"

    @Test("Matches Go/TS/Rust golden test vectors byte-for-byte")
    func goldenVectorsMatchByteForByte() throws {
        let clientPriv = try decodeHex(Self.goldenClientPrivHex)
        let serverPriv = try decodeHex(Self.goldenServerPrivHex)

        let clientPub = try APICrypto.deriveX25519PublicKey(privateKey: clientPriv)
        let serverPub = try APICrypto.deriveX25519PublicKey(privateKey: serverPriv)

        #expect(Base64URL.encode(clientPub) == Self.goldenClientPubB64)
        #expect(Base64URL.encode(serverPub) == Self.goldenServerPubB64)

        let clientKeys = try APICrypto.deriveDirectionalKeys(
            clientPrivateKey: clientPriv,
            serverPublicKey: serverPub,
            keyID: Self.goldenKeyID
        )
        let serverKeys = try APICrypto.deriveServerDirectionalKeys(
            serverPrivateKey: serverPriv,
            clientPublicKey: clientPub,
            keyID: Self.goldenKeyID
        )

        #expect(Base64URL.encode(clientKeys.clientPublicKey) == Self.goldenClientPubB64)
        #expect(encodeHex(clientKeys.requestKey) == Self.goldenRequestKeyHex)
        #expect(encodeHex(clientKeys.responseKey) == Self.goldenResponseKeyHex)
        #expect(encodeHex(serverKeys.requestKey) == Self.goldenRequestKeyHex)
        #expect(encodeHex(serverKeys.responseKey) == Self.goldenResponseKeyHex)

        let reqAAD = APICrypto.buildAdditionalData(
            direction: .request,
            keyID: Self.goldenKeyID,
            timestamp: Self.goldenTimestamp,
            nonce: Self.goldenNonce
        )
        let respAAD = APICrypto.buildAdditionalData(
            direction: .response,
            keyID: Self.goldenKeyID,
            timestamp: Self.goldenTimestamp,
            nonce: Self.goldenNonce
        )
        #expect(String(decoding: reqAAD, as: UTF8.self) == Self.goldenReqAAD)
        #expect(String(decoding: respAAD, as: UTF8.self) == Self.goldenRespAAD)

        let reqEnv = try APICrypto.sealEnvelope(
            key: clientKeys.requestKey,
            plainBytes: Data(Self.goldenReqPlain.utf8),
            additionalData: reqAAD,
            iv: try decodeHex(Self.goldenReqIVHex)
        )
        #expect(reqEnv.v == APICryptoConstants.protocolVersion)
        #expect(reqEnv.iv == Self.goldenReqEnvIV)
        #expect(reqEnv.ct == Self.goldenReqEnvCT)

        let openedReq = try APICrypto.openEnvelope(
            key: serverKeys.requestKey,
            envelope: reqEnv,
            additionalData: reqAAD
        )
        #expect(String(decoding: openedReq, as: UTF8.self) == Self.goldenReqPlain)

        let respEnv = try APICrypto.sealEnvelope(
            key: serverKeys.responseKey,
            plainBytes: Data(Self.goldenRespPlain.utf8),
            additionalData: respAAD,
            iv: try decodeHex(Self.goldenRespIVHex)
        )
        #expect(respEnv.v == APICryptoConstants.protocolVersion)
        #expect(respEnv.iv == Self.goldenRespEnvIV)
        #expect(respEnv.ct == Self.goldenRespEnvCT)

        let openedResp = try APICrypto.openEnvelope(
            key: clientKeys.responseKey,
            envelope: respEnv,
            additionalData: respAAD
        )
        #expect(String(decoding: openedResp, as: UTF8.self) == Self.goldenRespPlain)
    }

    @Test("Base64URL unpadded round-trip and invalid input rejection")
    func base64URLRoundTripAndValidation() throws {
        let samples: [Data] = [
            Data(),
            Data("a".utf8),
            Data("ab".utf8),
            Data("abc".utf8),
            Data([0xFB, 0xFF, 0xFE, 0x00, 0x3F, 0x80]),
        ]
        for sample in samples {
            let encoded = Base64URL.encode(sample)
            #expect(!encoded.contains("="))
            #expect(!encoded.contains("+"))
            #expect(!encoded.contains("/"))
            let decoded = try Base64URL.decode("  \(encoded)\n")
            #expect(decoded == sample)
        }

        #expect(throws: APICryptoError.invalidBase64URL) {
            _ = try Base64URL.decode("not+valid/base64=")
        }
        #expect(throws: APICryptoError.invalidBase64URL) {
            _ = try Base64URL.decode("A")
        }
    }

    @Test("Prepare request and decrypt response round-trip")
    func prepareRequestAndOpenResponseRoundTrip() throws {
        let (serverPriv, serverPub) = APICrypto.generateX25519KeyPair()
        let requestBody = Data(#"{"hello":"minkproxy-ios"}"#.utf8)

        let prepared = try APICrypto.prepareEncryptedRequest(
            serverPublicKey: serverPub,
            keyID: "k-ios-prod-1",
            mode: .both,
            serializedBody: requestBody,
            timestampMillis: 1_766_660_000_000
        )

        #expect(prepared.headers[APICryptoHeader.version] == "1")
        #expect(prepared.headers[APICryptoHeader.keyID] == "k-ios-prod-1")
        #expect(prepared.headers[APICryptoHeader.payload] == "1")

        let clientPubHeader = try #require(prepared.headers[APICryptoHeader.clientKey])
        let timestamp = try #require(prepared.headers[APICryptoHeader.timestamp])
        let nonce = try #require(prepared.headers[APICryptoHeader.nonce])
        #expect(nonce.count >= 12)

        let clientPub = try APICrypto.decodeKeyBase64URL(clientPubHeader)
        let serverKeys = try APICrypto.deriveServerDirectionalKeys(
            serverPrivateKey: serverPriv,
            clientPublicKey: clientPub,
            keyID: "k-ios-prod-1"
        )

        let requestEnvelope = try JSONDecoder().decode(
            APICryptoEnvelope.self,
            from: try #require(prepared.body)
        )
        let requestAAD = APICrypto.buildAdditionalData(
            direction: .request,
            keyID: "k-ios-prod-1",
            timestamp: timestamp,
            nonce: nonce
        )
        let decryptedReq = try APICrypto.openEnvelope(
            key: serverKeys.requestKey,
            envelope: requestEnvelope,
            additionalData: requestAAD
        )
        #expect(decryptedReq == requestBody)

        let responsePlain = Data(#"{"ok":true,"platform":"ios"}"#.utf8)
        let responseAAD = APICrypto.buildAdditionalData(
            direction: .response,
            keyID: "k-ios-prod-1",
            timestamp: timestamp,
            nonce: nonce
        )
        let responseEnvelope = try APICrypto.sealEnvelope(
            key: serverKeys.responseKey,
            plainBytes: responsePlain,
            additionalData: responseAAD
        )
        let responseJSON = try JSONEncoder().encode(responseEnvelope)
        let decryptedResp = try APICrypto.openEncryptedResponse(
            exchange: prepared.exchange,
            envelopeData: responseJSON
        )
        #expect(decryptedResp == responsePlain)
    }

    @Test("Tampered ciphertext, wrong AAD, bad version, and short IV fail closed")
    func tamperAndInvalidParametersFailClosed() throws {
        let clientPriv = try decodeHex(Self.goldenClientPrivHex)
        let serverPub = try APICrypto.decodeKeyBase64URL(Self.goldenServerPubB64)

        #expect(throws: APICryptoError.emptyKeyID) {
            _ = try APICrypto.deriveDirectionalKeys(
                clientPrivateKey: clientPriv,
                serverPublicKey: serverPub,
                keyID: "   "
            )
        }

        let derived = try APICrypto.deriveDirectionalKeys(
            clientPrivateKey: clientPriv,
            serverPublicKey: serverPub,
            keyID: Self.goldenKeyID
        )
        let reqAAD = APICrypto.buildAdditionalData(
            direction: .request,
            keyID: Self.goldenKeyID,
            timestamp: Self.goldenTimestamp,
            nonce: Self.goldenNonce
        )
        let validEnv = APICryptoEnvelope(v: 1, iv: Self.goldenReqEnvIV, ct: Self.goldenReqEnvCT)

        let wrongAAD = APICrypto.buildAdditionalData(
            direction: .response,
            keyID: Self.goldenKeyID,
            timestamp: Self.goldenTimestamp,
            nonce: Self.goldenNonce
        )
        #expect(throws: APICryptoError.decryptionFailed) {
            _ = try APICrypto.openEnvelope(key: derived.requestKey, envelope: validEnv, additionalData: wrongAAD)
        }

        let badVersion = APICryptoEnvelope(v: 2, iv: validEnv.iv, ct: validEnv.ct)
        #expect(throws: APICryptoError.unsupportedEnvelopeVersion(2)) {
            _ = try APICrypto.openEnvelope(key: derived.requestKey, envelope: badVersion, additionalData: reqAAD)
        }

        let badIV = APICryptoEnvelope(v: 1, iv: Base64URL.encode(Data([1, 2, 3, 4])), ct: validEnv.ct)
        #expect(throws: APICryptoError.invalidIVLength(expected: 12, actual: 4)) {
            _ = try APICrypto.openEnvelope(key: derived.requestKey, envelope: badIV, additionalData: reqAAD)
        }

        var tamperedBytes = try Base64URL.decode(validEnv.ct)
        tamperedBytes[0] ^= 0xFF
        let tamperedEnv = APICryptoEnvelope(v: 1, iv: validEnv.iv, ct: Base64URL.encode(tamperedBytes))
        #expect(throws: APICryptoError.decryptionFailed) {
            _ = try APICrypto.openEnvelope(key: derived.requestKey, envelope: tamperedEnv, additionalData: reqAAD)
        }
    }

    // MARK: - Hex helpers

    private func decodeHex(_ raw: String) throws -> Data {
        let chars = Array(raw)
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        var index = 0
        while index + 1 < chars.count {
            let pair = String(chars[index...(index + 1)])
            let value = try #require(UInt8(pair, radix: 16))
            bytes.append(value)
            index += 2
        }
        return Data(bytes)
    }

    private func encodeHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
