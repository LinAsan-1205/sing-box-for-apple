import Foundation

/// Strict RFC 4648 §5 unpadded Base64URL encoder and decoder matching
/// `packages/api-crypto/src/primitives.ts` and Go `base64.RawURLEncoding`.
public enum Base64URL {
    private static let alphabet: [UInt8] = Array(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8
    )

    private static let decodeTable: [Int8] = {
        var table = [Int8](repeating: -1, count: 128)
        for (index, ascii) in alphabet.enumerated() {
            table[Int(ascii)] = Int8(index)
        }
        return table
    }()

    /// Encodes `data` into unpadded Base64URL without `=`, `+`, or `/`.
    public static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        let bytes = [UInt8](data)
        var output = [UInt8]()
        output.reserveCapacity(((bytes.count + 2) / 3) * 4)

        var index = 0
        while index + 2 < bytes.count {
            let combined = (UInt32(bytes[index]) << 16)
                | (UInt32(bytes[index + 1]) << 8)
                | UInt32(bytes[index + 2])
            output.append(alphabet[Int((combined >> 18) & 0x3F)])
            output.append(alphabet[Int((combined >> 12) & 0x3F)])
            output.append(alphabet[Int((combined >> 6) & 0x3F)])
            output.append(alphabet[Int(combined & 0x3F)])
            index += 3
        }

        let remaining = bytes.count - index
        if remaining == 1 {
            let combined = UInt32(bytes[index]) << 16
            output.append(alphabet[Int((combined >> 18) & 0x3F)])
            output.append(alphabet[Int((combined >> 12) & 0x3F)])
        } else if remaining == 2 {
            let combined = (UInt32(bytes[index]) << 16) | (UInt32(bytes[index + 1]) << 8)
            output.append(alphabet[Int((combined >> 18) & 0x3F)])
            output.append(alphabet[Int((combined >> 12) & 0x3F)])
            output.append(alphabet[Int((combined >> 6) & 0x3F)])
        }

        return String(decoding: output, as: UTF8.self)
    }

    /// Decodes an unpadded Base64URL string (trimming surrounding whitespace).
    /// Rejects padding `=`, standard `+`/`/`, invalid lengths (`len % 4 == 1`),
    /// non-canonical trailing bits, and non-Base64URL characters.
    public static func decode(_ encoded: String) throws -> Data {
        let trimmed = encoded.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return Data() }

        let utf8 = Array(trimmed.utf8)
        let remainder = utf8.count % 4
        if remainder == 1 {
            throw APICryptoError.invalidBase64URL
        }

        let outputLength = (utf8.count / 4) * 3 + (remainder == 2 ? 1 : 0) + (remainder == 3 ? 2 : 0)
        var output = [UInt8]()
        output.reserveCapacity(outputLength)

        var index = 0
        while index < utf8.count {
            let first = try decodeDigit(utf8[index])
            let second = try decodeDigit(utf8[index + 1])
            let hasThird = (index + 2) < utf8.count
            let hasFourth = (index + 3) < utf8.count
            let third = hasThird ? try decodeDigit(utf8[index + 2]) : -1
            let fourth = hasFourth ? try decodeDigit(utf8[index + 3]) : -1

            output.append(UInt8((first << 2) | (second >> 4)))
            if hasThird {
                output.append(UInt8(((second & 0x0F) << 4) | (third >> 2)))
            }
            if hasFourth {
                output.append(UInt8(((third & 0x03) << 6) | fourth))
            }
            index += 4
        }

        return Data(output)
    }

    private static func decodeDigit(_ byte: UInt8) throws -> Int {
        guard byte < 128 else {
            throw APICryptoError.invalidBase64URL
        }
        let value = decodeTable[Int(byte)]
        guard value >= 0 else {
            throw APICryptoError.invalidBase64URL
        }
        return Int(value)
    }
}
