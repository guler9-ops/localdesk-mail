import Foundation

enum IdentityImportError: Error { case unavailable, invalid, expired, stale, busy }
struct IdentityImportContext: Equatable {
 let owner: String
 let accountSource: String
 let mailbox: String
 let generation: String
}
enum IdentityImportAction { case add, replace, revoke }
struct IdentityImportPreview {
 let action: IdentityImportAction
 let previousFingerprint: String?
 let id: String
 let planDigest: String
 let identityID: String
 let mailbox: String
 let fingerprint: String
}
// Internal coordinator AFTER native PFX verification. Fingerprint/input parameters
// are not a possession proof. No renderer/API may directly construct this boundary.
final class IdentityImportCoordinator {
 private struct Intent {
  let context: IdentityImportContext
  let issued: Double
  let encryptedBlob: Data?
  let plan: NativeIdentityRegistryPlan
  let preview: IdentityImportPreview
 }
 private let mutex = NSLock()
 private let store: PrivateIdentityBlobStore
 private let context: () -> IdentityImportContext?
 private let monotonic: () -> Double
 private var intents: [String: Intent] = [:]
 // Run off the UI thread; context/clock callbacks are pure non-reentrant snapshots.
 init(store: PrivateIdentityBlobStore, context: @escaping () -> IdentityImportContext?, monotonic: @escaping () -> Double = { ProcessInfo.processInfo.systemUptime }) {
  self.store = store; self.context = context; self.monotonic = monotonic
 }
 private func live(_ intent: Intent) -> Bool {
  let now = monotonic()
  return now.isFinite && now >= intent.issued && now - intent.issued <= 300 && context() == intent.context
 }
 func prepareAfterVerifiedNativeImport(encryptedBlob: Data, certificate: NativePublicCertificate, replacing: (id: String, generation: String)? = nil) throws -> IdentityImportPreview {
  mutex.lock(); defer { mutex.unlock() }
  guard let principal = context(), principal.owner.count == 64, principal.owner.allSatisfy({ "0123456789abcdef".contains($0) }), UUID(uuidString: principal.generation)?.uuidString.lowercased() == principal.generation else { throw IdentityImportError.unavailable }
  let now = monotonic();guard now.isFinite && now >= 0 else { throw IdentityImportError.invalid }
  intents = intents.filter { live($0.value) }
  guard intents.count < 10 else { throw IdentityImportError.busy }
  guard !encryptedBlob.isEmpty && encryptedBlob.count <= 1_048_576 else { throw IdentityImportError.invalid }
  let current = try store.readRegistry()
  let existing = try current.map(IdentityRegistryModel.decode)?.entries ?? []
  let previous = replacing.flatMap { selected in existing.first { $0.id == selected.id && $0.generation == selected.generation && $0.accountSource == principal.accountSource && $0.mailbox == principal.mailbox } }
  if replacing != nil && previous == nil { throw IdentityImportError.stale }
  let identityID = previous?.id ?? UUID().uuidString.lowercased()
  let entry = NativeIdentityEntry(id: identityID, generation: UUID().uuidString.lowercased(), accountSource: principal.accountSource, mailbox: principal.mailbox, certificateFingerprint: certificate.fingerprint, blobDigest: PrivateIdentityBlobStore.digest(encryptedBlob), blobSize: encryptedBlob.count, publicCertificateDER: certificate.der)
  let plan = try IdentityRegistryModel.prepare(current: current, expectedRevision: current.map(IdentityRegistryModel.sha), entries: existing.filter { $0.id != identityID } + [entry])
  guard context() == principal else { throw IdentityImportError.stale }
  let id = UUID().uuidString.lowercased()
  let preview = IdentityImportPreview(action: previous == nil ? .add : .replace, previousFingerprint: previous?.certificateFingerprint, id: id, planDigest: plan.nextRevision, identityID: identityID, mailbox: principal.mailbox, fingerprint: certificate.fingerprint)
  intents[id] = Intent(context: principal, issued: now, encryptedBlob: encryptedBlob, plan: plan, preview: preview)
  return preview
 }
 func prepareRevocation(identityID: String, expectedGeneration: String) throws -> IdentityImportPreview {
  mutex.lock(); defer { mutex.unlock() }
  guard let principal = context(), principal.owner.count == 64, principal.owner.allSatisfy({ "0123456789abcdef".contains($0) }), UUID(uuidString: principal.generation)?.uuidString.lowercased() == principal.generation else { throw IdentityImportError.unavailable }
  let now = monotonic();guard now.isFinite && now >= 0 else { throw IdentityImportError.invalid }
  intents = intents.filter { live($0.value) };guard intents.count < 10 else { throw IdentityImportError.busy }
  guard let current = try store.readRegistry() else { throw IdentityImportError.unavailable }
  let existing = try IdentityRegistryModel.decode(current).entries
  guard let entry = existing.first(where: { $0.id == identityID && $0.generation == expectedGeneration && $0.accountSource == principal.accountSource && $0.mailbox == principal.mailbox }) else { throw IdentityImportError.stale }
  let plan = try IdentityRegistryModel.prepare(current: current, expectedRevision: IdentityRegistryModel.sha(current), entries: existing.filter { $0.id != identityID })
  guard context() == principal else { throw IdentityImportError.stale }
  let id = UUID().uuidString.lowercased()
  let preview = IdentityImportPreview(action: .revoke, previousFingerprint: entry.certificateFingerprint, id: id, planDigest: plan.nextRevision, identityID: identityID, mailbox: entry.mailbox, fingerprint: entry.certificateFingerprint)
  intents[id] = Intent(context: principal, issued: now, encryptedBlob: nil, plan: plan, preview: preview)
  return preview
 }
 // True only for an undispatched preview; false never promises a cancelled commit.
 @discardableResult func cancel(id: String) -> Bool { mutex.lock(); defer { mutex.unlock() }; return intents.removeValue(forKey: id) != nil }
 func confirm(id: String, planDigest: String, acknowledge: Bool) throws -> String {
  mutex.lock(); defer { mutex.unlock() }
  guard let intent = intents[id] else { throw IdentityImportError.unavailable }
  guard live(intent) else { intents.removeValue(forKey: id); throw IdentityImportError.expired }
  guard acknowledge && planDigest == intent.preview.planDigest else { throw IdentityImportError.invalid }
  // Consumed before any durable mutation. Errors require a fresh explicit preview.
  intents.removeValue(forKey: id)
  let current = try store.readRegistry()
  guard current.map(IdentityRegistryModel.sha) == intent.plan.expectedRevision, live(intent) else { throw IdentityImportError.stale }
  if let encryptedBlob = intent.encryptedBlob {
   let blob = try store.putConfirmedEncryptedBlob(encryptedBlob)
   guard blob.digest == PrivateIdentityBlobStore.digest(encryptedBlob), live(intent) else { throw IdentityImportError.stale }
  }
  try store.commitRegistry(intent.plan, isCurrent: { self.live(intent) })
  guard live(intent) else { throw IdentityRegistryCommitError.acceptedButUnavailable }
  return intent.preview.identityID
 }
}
