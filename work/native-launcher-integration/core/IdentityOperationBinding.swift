import Foundation

enum PrivateIdentityOperation { case sign, decrypt }
enum IdentityOperationError: Error { case unavailable }
// Native-only identity/policy fence. This does not prove PFX possession or grant
// a renderer/API capability. The native broker must construct the matching job.
final class IdentityOperationBinding {
 private let mutex = NSLock()
 private var retired = false
 private let store: PrivateIdentityBlobStore
 private let context: () -> IdentityImportContext?
 private let policy: (PrivateIdentityOperation, NativeIdentityEntry) -> Bool
 private let principal: IdentityImportContext
 private let entry: NativeIdentityEntry
 private let registryRevision: String
 let operation: PrivateIdentityOperation
 var certificateFingerprint: String { entry.certificateFingerprint }
 var mailbox: String { entry.mailbox }
 let identityID: String
 init(store: PrivateIdentityBlobStore, identityID: String, expectedGeneration: String, operation: PrivateIdentityOperation, context: @escaping () -> IdentityImportContext?, policy: @escaping (PrivateIdentityOperation, NativeIdentityEntry) -> Bool) throws {
  guard let principal = context(), principal.owner.count == 64, principal.owner.allSatisfy({ "0123456789abcdef".contains($0) }), UUID(uuidString: principal.generation)?.uuidString.lowercased() == principal.generation,
        let data = try store.readRegistry() else { throw IdentityOperationError.unavailable }
  let rows = try IdentityRegistryModel.decode(data).entries
  guard let entry = rows.first(where: { $0.id == identityID && $0.generation == expectedGeneration && $0.accountSource == principal.accountSource && $0.mailbox == principal.mailbox }),
        let der = entry.publicCertificateDER, try NativePublicCertificate(der: der).fingerprint == entry.certificateFingerprint,
        policy(operation, entry), context() == principal else { throw IdentityOperationError.unavailable }
  self.store = store; self.context = context; self.policy = policy; self.principal = principal; self.entry = entry
  self.operation = operation; self.identityID = identityID; registryRevision = IdentityRegistryModel.sha(data)
 }
 func isCurrent() -> Bool {
  mutex.lock(); defer { mutex.unlock() }
  guard !retired else { return false }
  guard context() == principal, policy(operation, entry) else { retired = true; return false }
  do {
   guard let data = try store.readRegistry(), IdentityRegistryModel.sha(data) == registryRevision else { retired = true; return false }
   let rows = try IdentityRegistryModel.decode(data).entries
   guard rows.contains(entry), context() == principal, policy(operation, entry) else { retired = true; return false }
   return true
  } catch { retired = true; return false }
 }
 func authorizes(frame: NativeCmsFrame) -> Bool {
  let matches = operation == .sign ? frame.operation == .sign : frame.operation == .decrypt
  guard matches, isCurrent(), let certificate = try? frame.identityCertificate() else { return false }
  return certificate.fingerprint == entry.certificateFingerprint && isCurrent()
 }
 func readEncryptedBlob() throws -> Data {
  guard isCurrent() else { throw IdentityOperationError.unavailable }
  let bytes = try store.read(IdentityBlobReference(digest: entry.blobDigest, size: entry.blobSize))
  guard isCurrent() else { throw IdentityOperationError.unavailable }
  return bytes
 }
}
