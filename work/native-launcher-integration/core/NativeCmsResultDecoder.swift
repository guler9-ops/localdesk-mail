import Foundation
import CryptoKit

// A tiny exact-schema parser, not JSONSerialization's duplicate-key/NSNumber coercion.
private indirect enum CmsJSON {
    case string(String), number(Int), bool(Bool), array([CmsJSON]), object([(String, CmsJSON)])
}
private struct CmsJSONParser {
    let bytes: [UInt8]
    var offset = 0
    var tokens = 0
    mutating func value(depth: Int = 0) throws -> CmsJSON {
        tokens += 1
        guard depth <= 8, tokens <= 256, offset < bytes.count else { throw NativeCmsBridgeError.protocolViolation }
        switch bytes[offset] {
        case 34: return .string(try string())
        case 123:
            offset += 1; var fields = [(String, CmsJSON)](); var seen = Set<String>()
            if take(125) { return .object(fields) }
            while true {
                let key = try string()
                guard seen.insert(key).inserted, take(58) else { throw NativeCmsBridgeError.protocolViolation }
                fields.append((key, try value(depth: depth + 1)))
                if take(125) { break }
                guard take(44) else { throw NativeCmsBridgeError.protocolViolation }
            }
            return .object(fields)
        case 91:
            offset += 1; var values = [CmsJSON]()
            if take(93) { return .array(values) }
            while true {
                values.append(try value(depth: depth + 1))
                if take(93) { break }
                guard take(44) else { throw NativeCmsBridgeError.protocolViolation }
            }
            return .array(values)
        case 116:
            guard literal("true") else { throw NativeCmsBridgeError.protocolViolation }; return .bool(true)
        case 102:
            guard literal("false") else { throw NativeCmsBridgeError.protocolViolation }; return .bool(false)
        case 48...57:
            let start = offset; var number = 0
            while offset < bytes.count, (48...57).contains(bytes[offset]) {
                guard offset - start < 10, number <= (Int.max - 9) / 10 else { throw NativeCmsBridgeError.protocolViolation }
                number = number * 10 + Int(bytes[offset] - 48); offset += 1
            }
            guard offset - start == 1 || bytes[start] != 48 else { throw NativeCmsBridgeError.protocolViolation }
            return .number(number)
        default: throw NativeCmsBridgeError.protocolViolation
        }
    }
    mutating func take(_ byte: UInt8) -> Bool {
        if offset < bytes.count, bytes[offset] == byte { offset += 1; return true }; return false
    }
    mutating func literal(_ text: String) -> Bool {
        let value = Array(text.utf8)
        guard bytes.count - offset >= value.count, Array(bytes[offset..<(offset + value.count)]) == value else { return false }
        offset += value.count; return true
    }
    mutating func string() throws -> String {
        guard take(34) else { throw NativeCmsBridgeError.protocolViolation }
        let start = offset
        while offset < bytes.count, bytes[offset] != 34 {
            guard bytes[offset] >= 32, bytes[offset] <= 126, bytes[offset] != 92 else { throw NativeCmsBridgeError.protocolViolation }
            offset += 1
        }
        guard take(34) else { throw NativeCmsBridgeError.protocolViolation }
        return String(decoding: bytes[start..<(offset - 1)], as: UTF8.self)
    }
}

enum NativeCmsChain: String { case valid, invalid, unconfigured }
enum NativeCmsFacts {
    case signed(detached: Bool)
    case verified(chain: NativeCmsChain, signerFingerprint: String)
    case encrypted(bits: Int)
    case authenticated(bits: Int)
}
enum NativeCmsJobResult {
    case complete(payload: Data, facts: NativeCmsFacts)
    case failed(code: String, quarantinedBytesDiscarded: Int)
}
struct NativeCmsResultDecoder {
    static let payloadMax = 24 * 1024 * 1024
    static let metadataMax = 16384
    static let frameMax = payloadMax + metadataMax + 12
    static func lengths(_ bytes: Data) throws -> (metadata: Int, payload: Int) {
        guard bytes.count >= 12, Array(bytes.prefix(4)) == [83, 67, 77, 49] else { throw NativeCmsBridgeError.protocolViolation }
        let b = [UInt8](bytes.prefix(12))
        func number(_ p: Int) -> Int { Int(b[p]) << 24 | Int(b[p+1]) << 16 | Int(b[p+2]) << 8 | Int(b[p+3]) }
        let m = number(4), n = number(8)
        guard m > 0, m <= metadataMax, n <= payloadMax else { throw NativeCmsBridgeError.protocolViolation }
        return (m, n)
    }
    static func decode(_ bytes: Data, expected: NativeCmsFrame, exitCode: Int32) throws -> NativeCmsJobResult {
        let size = try lengths(bytes)
        guard bytes.count == 12 + size.metadata + size.payload else { throw NativeCmsBridgeError.protocolViolation }
        var parser = CmsJSONParser(bytes: Array(bytes[12..<(12 + size.metadata)]))
        let object = try parser.value()
        guard parser.offset == parser.bytes.count, case .object(let fields) = object else { throw NativeCmsBridgeError.protocolViolation }
        let names = fields.map { $0.0 }
        guard fields.count >= 6, integer(fields[0].1) == 1,
              string(fields[1].1) == expected.jobID, string(fields[2].1) == expected.operation.rawValue,
              string(fields[3].1) == expected.profile.rawValue, string(fields[4].1) == expected.inputDigest else { throw NativeCmsBridgeError.protocolViolation }
        if string(fields[5].1) == "failed" {
            guard names == ["v","jobId","operation","profile","inputDigest","state","errorCode","quarantinedBytesDiscarded"],
                  size.payload == 0, exitCode == 2,
                  let code = string(fields[6].1), ["protocol","limit","unsupported","identity","integrity","chain","crypto","io","cancelled"].contains(code),
                  let discarded = integer(fields[7].1), discarded <= 20 * 1024 * 1024 else { throw NativeCmsBridgeError.protocolViolation }
            return .failed(code: code, quarantinedBytesDiscarded: discarded)
        }
        guard names == ["v","jobId","operation","profile","inputDigest","state","resultDigest","resultLength","facts"],
              string(fields[5].1) == "complete", exitCode == 0, integer(fields[7].1) == size.payload,
              let digest = string(fields[6].1), hex(digest) else { throw NativeCmsBridgeError.protocolViolation }
        let payload = bytes.subdata(in: (12 + size.metadata)..<bytes.count)
        guard SHA256.hash(data: payload).map({ String(format: "%02x", $0) }).joined() == digest else { throw NativeCmsBridgeError.protocolViolation }
        let facts = try decodeFacts(fields[8].1, operation: expected.operation, profile: expected.profile)
        return .complete(payload: payload, facts: facts)
    }
    private static func decodeFacts(_ value: CmsJSON, operation: NativeCmsOperation, profile: NativeCmsProfile) throws -> NativeCmsFacts {
        guard case .object(let fields) = value else { throw NativeCmsBridgeError.facts }
        let names = fields.map { $0.0 }
        switch operation {
        case .sign:
            guard names == ["integrity","signatureAlgorithm","detached"], string(fields[0].1) == "signed", string(fields[1].1) == "RSA-SHA256",
                  (profile == .detached || profile == .opaque), case .bool(let detached) = fields[2].1,
                  detached == (profile == .detached) else { throw NativeCmsBridgeError.facts }
            return .signed(detached: detached)
        case .verify:
            guard names == ["integrity","chain","signatureAlgorithm","signerFingerprints","revocation"], string(fields[0].1) == "verified",
                  let chainText = string(fields[1].1), let chain = NativeCmsChain(rawValue: chainText), string(fields[2].1) == "RSA-SHA256",
                  profile == .detached || profile == .opaque, case .array(let fingerprints) = fields[3].1, fingerprints.count == 1,
                  let fp = string(fingerprints[0]), hex(fp), string(fields[4].1) == "not-evaluated" else { throw NativeCmsBridgeError.facts }
            return .verified(chain: chain, signerFingerprint: fp)
        case .encrypt, .decrypt:
            let decrypt = operation == .decrypt
            let expected = decrypt ? ["integrity","contentType","cipher","tagBytes"] : ["contentType","cipher","tagBytes"]
            guard names == expected, profile == .aes128 || profile == .aes256 else { throw NativeCmsBridgeError.facts }
            let offset = decrypt ? 1 : 0, bits = profile == .aes128 ? 128 : 256
            guard !decrypt || string(fields[0].1) == "authenticated", string(fields[offset].1) == "1.2.840.113549.1.9.16.1.23",
                  string(fields[offset+1].1) == "AES-\(bits)-GCM", integer(fields[offset+2].1) == 16 else { throw NativeCmsBridgeError.facts }
            return decrypt ? .authenticated(bits: bits) : .encrypted(bits: bits)
        }
    }
    private static func string(_ value: CmsJSON) -> String? { if case .string(let x) = value { return x }; return nil }
    private static func integer(_ value: CmsJSON) -> Int? { if case .number(let x) = value { return x }; return nil }
    private static func hex(_ value: String) -> Bool { value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }
}
