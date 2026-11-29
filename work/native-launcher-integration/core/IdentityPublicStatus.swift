import Foundation

// A native settings projection, not an API permission or private-key grant.
// Never retain the registry entry/blob reference inside a public row.
struct IdentityPublicEntry: Codable {
 let id: String
 let generation: String
 let mailbox: String
 let fingerprint: String
 let subject: String?
 let publicCertificateAvailable: Bool
}
struct IdentityPublicSnapshot: Codable {
 let registryPresent: Bool
 let entries: [IdentityPublicEntry]
}
final class IdentityPublicStatus {
 private let store: PrivateIdentityBlobStore
 private let context: () -> IdentityImportContext?
 init(store: PrivateIdentityBlobStore, context: @escaping () -> IdentityImportContext?) {
  self.store = store; self.context = context
 }
 func read() throws -> IdentityPublicSnapshot {
  guard let principal = context(), principal.owner.utf8.count == 64,
        principal.owner.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
        UUID(uuidString:principal.generation)?.uuidString.lowercased() == principal.generation,
        !principal.accountSource.isEmpty, principal.accountSource.utf8.count <= 2048,
        principal.accountSource.utf8.allSatisfy({ (33...126).contains($0) }),
        principal.mailbox.utf8.count <= 254, principal.mailbox == principal.mailbox.lowercased(),
        principal.mailbox.utf8.allSatisfy({ (33...126).contains($0) }),
        principal.mailbox.range(of: #"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#, options:.regularExpression) != nil else { throw IdentityImportError.unavailable }
  let raw = try store.readRegistry()
  guard context() == principal else { throw IdentityImportError.stale }
  let registry = try raw.map(IdentityRegistryModel.decode)
  let rows = try (registry?.entries ?? []).filter {
   $0.accountSource == principal.accountSource && $0.mailbox == principal.mailbox
  }.map { entry -> IdentityPublicEntry in
   let certificate = try entry.publicCertificateDER.map { try NativePublicCertificate(der:$0) }
   return IdentityPublicEntry(id:entry.id,generation:entry.generation,mailbox:entry.mailbox,
    fingerprint:entry.certificateFingerprint,subject:certificate?.subject,
    publicCertificateAvailable:certificate != nil)
  }.sorted { $0.id < $1.id }
  guard context() == principal else { throw IdentityImportError.stale }
  return IdentityPublicSnapshot(registryPresent:raw != nil,entries:rows)
 }
}
