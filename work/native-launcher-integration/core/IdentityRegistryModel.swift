import Foundation
import CryptoKit

enum IdentityRegistryCommitError: Error { case uncertain, acceptedButUnavailable }
enum IdentityRegistryError: Error { case invalid, stale }
struct NativeIdentityEntry: Codable, Equatable {
    let id: String
    let generation: String
    let accountSource: String
    let mailbox: String
    let certificateFingerprint: String
    let blobDigest: String
    let blobSize: Int
    var publicCertificateDER: Data? = nil
}
struct NativeIdentityRegistry: Codable {
    let version: Int
    let generation: String
    let entries: [NativeIdentityEntry]
}
struct NativeIdentityRegistryPlan {
    let expectedRevision: String?
    let nextRevision: String
    let document: Data
}
enum IdentityRegistryModel {
    static func sha(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    private static func uuid(_ text: String) -> Bool { UUID(uuidString: text)?.uuidString.lowercased() == text }
    private static func hex(_ text: String) -> Bool { text.count == 64 && text.allSatisfy { "0123456789abcdef".contains($0) } }
    private static func valid(_ value: NativeIdentityRegistry) throws {
        guard value.version == 1, uuid(value.generation), value.entries.count <= 50 else { throw IdentityRegistryError.invalid }
        var ids = Set<String>(), bindings = Set<String>()
        for entry in value.entries {
            if let der = entry.publicCertificateDER { guard try NativePublicCertificate(der: der).fingerprint == entry.certificateFingerprint else { throw IdentityRegistryError.invalid } }
            guard uuid(entry.id), uuid(entry.generation), !entry.accountSource.isEmpty, entry.accountSource.utf8.count <= 2048,
                  entry.accountSource.utf8.allSatisfy({ $0 >= 33 && $0 <= 126 }),
                  entry.mailbox.count <= 254, entry.mailbox == entry.mailbox.lowercased(),
                  entry.mailbox.range(of: #"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#, options: .regularExpression) != nil,
                  hex(entry.certificateFingerprint), hex(entry.blobDigest), entry.blobSize > 0, entry.blobSize <= 1_048_576,
                  ids.insert(entry.id).inserted,
                  bindings.insert(entry.accountSource + "\0" + entry.mailbox + "\0" + entry.certificateFingerprint).inserted else { throw IdentityRegistryError.invalid }
        }
    }
    static func encode(_ value: NativeIdentityRegistry) throws -> Data {
        try valid(value)
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let bytes = try encoder.encode(value)
        guard bytes.count <= 524288 else { throw IdentityRegistryError.invalid }
        return bytes
    }
    static func decode(_ bytes: Data) throws -> NativeIdentityRegistry {
        guard !bytes.isEmpty, bytes.count <= 524288 else { throw IdentityRegistryError.invalid }
        let value = try JSONDecoder().decode(NativeIdentityRegistry.self, from: bytes)
        // Our persisted format is canonical. This also rejects unknown/duplicate
        // fields, alternate numeric representations and trailing data.
        guard try encode(value) == bytes else { throw IdentityRegistryError.invalid }
        return value
    }
    // Pure preparation only: actual locked disk-CAS and native authority are separate.
    static func prepare(current: Data?, expectedRevision: String?, entries: [NativeIdentityEntry]) throws -> NativeIdentityRegistryPlan {
        if let expectedRevision, !hex(expectedRevision) { throw IdentityRegistryError.invalid }
        let previous: NativeIdentityRegistry?
        if let current { previous = try decode(current) } else { previous = nil }
        guard current.map(sha) == expectedRevision else { throw IdentityRegistryError.stale }
        if let previous {
            for entry in entries {
                if let old = previous.entries.first(where: { $0.id == entry.id }), old != entry, old.generation == entry.generation { throw IdentityRegistryError.invalid }
            }
        }
        let next = NativeIdentityRegistry(version: 1, generation: UUID().uuidString.lowercased(), entries: entries)
        let bytes = try encode(next)
        return NativeIdentityRegistryPlan(expectedRevision: expectedRevision, nextRevision: sha(bytes), document: bytes)
    }
}
