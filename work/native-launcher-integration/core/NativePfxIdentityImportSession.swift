import Foundation

enum NativePfxIdentityImportError: Error { case unavailable, invalidSelection, worker(String) }
struct NativePfxIdentityImportPreview {
 let commit: IdentityImportPreview
 let subject: String
 let signAllowed: Bool
 let decryptAllowed: Bool
}

// Native broker only: no password is retained between calls, and a selected
// receipt is accepted only from this session's concrete pinned worker parent.
// The encrypted file is never supplied through a renderer/API request.
final class NativePfxIdentityImportSession {
 private enum Phase: Equatable { case initial, inspected, prepared, confirming, finished }
 private let operationLock = NSLock()
 private let stateLock = NSLock()
 private var phase: Phase = .initial
 private var retired = false
 private var fingerprints = Set<String>()
 private var prepared: IdentityImportPreview?
 private let parent: NativePfxWorkerParent
 private let store: PrivateIdentityBlobStore
 private let encryptedBlob: Data
 private let blobDigest: String
 private let principal: IdentityImportContext
 private let context: () -> IdentityImportContext?
 private let monotonic: () -> Double
 private let issued: Double
 private var lastClock: Double
 private lazy var coordinator = IdentityImportCoordinator(store:store,context:{ [weak self] in
  guard let self=self, self.current() else { return nil }; return self.principal
 },monotonic:monotonic)

 init(parent:NativePfxWorkerParent,store:PrivateIdentityBlobStore,encryptedBlob:Data,
      context:@escaping () -> IdentityImportContext?,
      monotonic:@escaping () -> Double = { ProcessInfo.processInfo.systemUptime }) throws {
  guard !encryptedBlob.isEmpty,encryptedBlob.count<=1_048_576,let principal=context(),
        principal.owner.utf8.count==64,
        principal.owner.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),
        UUID(uuidString:principal.generation)?.uuidString.lowercased()==principal.generation,
        !principal.accountSource.isEmpty,principal.accountSource.utf8.count<=2048,
        principal.accountSource.utf8.allSatisfy({(33...126).contains($0)}),
        principal.mailbox.utf8.count<=254,principal.mailbox==principal.mailbox.lowercased(),
        principal.mailbox.utf8.allSatisfy({(33...126).contains($0)}),
        principal.mailbox.range(of:#"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil
        else { throw NativePfxIdentityImportError.unavailable }
  let now=monotonic();guard now.isFinite,now>=0 else { throw NativePfxIdentityImportError.unavailable }
  self.parent=parent;self.store=store;self.encryptedBlob=Data(encryptedBlob)
  blobDigest=PrivateIdentityBlobStore.digest(encryptedBlob)
  self.principal=principal;self.context=context;self.monotonic=monotonic;issued=now;lastClock=now
  guard context()==principal else { throw NativePfxIdentityImportError.unavailable }
 }
 // Clock is a pure snapshot. Context may perform bounded private IPC on the
 // worker thread; never hold the cancellation mutex across that operation.
 private func current() -> Bool {
  stateLock.lock()
  if retired {stateLock.unlock();return false}
  let now=monotonic()
  guard now.isFinite,now>=lastClock,now>=issued,now-issued<=300 else {retired=true;stateLock.unlock();return false}
  lastClock=now;stateLock.unlock()
  let actual=context()
  stateLock.lock();defer{stateLock.unlock()}
  guard !retired else{return false}
  let checked=monotonic()
  guard checked.isFinite,checked>=lastClock,checked>=issued,checked-issued<=300,actual==principal else{retired=true;return false}
  lastClock=checked;return true
 }
 private func require(_ allowed:[Phase]) throws {
  guard current() else {throw NativePfxIdentityImportError.unavailable}
  stateLock.lock();defer {stateLock.unlock()}
  guard !retired,allowed.contains(phase) else {throw NativePfxIdentityImportError.unavailable}
 }
 private func setPhase(_ next:Phase) {stateLock.lock();phase=next;stateLock.unlock()}
 private func run(_ operation:NativePfxOperation,_ profile:NativePfxProfile,_ fingerprint:String,password:Data) throws -> (NativePfxFrame,NativePfxJobResult) {
  let frame=try NativePfxFrame(jobID:UUID().uuidString.lowercased(),operation:operation,profile:profile,
   mailbox:principal.mailbox,selectedFingerprint:fingerprint,
   segments:[NativePfxSegment(role:.pfx,bytes:encryptedBlob),NativePfxSegment(role:.passwordUtf8,bytes:password)])
  let result=try parent.perform(frame:frame,ownerCurrent:{self.current()},cancelled:{self.stateLock.lock();defer{self.stateLock.unlock()};return self.retired})
  guard current() else {throw NativePfxIdentityImportError.unavailable}
  if case .failed(let code)=result {throw NativePfxIdentityImportError.worker(code)}
  return (frame,result)
 }
 func inspect(password:Data) throws -> [NativePfxInspectedIdentity] {
  guard operationLock.try() else {throw IdentityImportError.busy};defer{operationLock.unlock()}
  try require([.initial,.inspected])
  let (_,result)=try run(.inspect,.inspect,"",password:password)
  guard case .inspected(let identities)=result else {throw NativePfxIdentityImportError.invalidSelection}
  fingerprints=Set(identities.map{$0.fingerprint});setPhase(.inspected)
  guard current() else {throw NativePfxIdentityImportError.unavailable}
  return identities
 }
 func prepareSelection(fingerprint:String,password:Data,replacing:(id:String,generation:String)?=nil) throws -> NativePfxIdentityImportPreview {
  guard operationLock.try() else {throw IdentityImportError.busy};defer{operationLock.unlock()}
  try require([.inspected])
  guard fingerprints.contains(fingerprint) else {throw NativePfxIdentityImportError.invalidSelection}
  let (frame,result)=try run(.select,.select,fingerprint,password:password)
  guard case .selected(let selection)=result,selection.pfxDigest==blobDigest,
        selection.inputDigest==frame.inputDigest,selection.mailbox==principal.mailbox,
        selection.fingerprint==fingerprint,selection.signAllowed||selection.decryptAllowed
        else {throw NativePfxIdentityImportError.invalidSelection}
  let certificate=try NativePublicCertificate(der:selection.certificateDER)
  guard certificate.fingerprint==fingerprint,current() else {throw NativePfxIdentityImportError.invalidSelection}
  let preview=try coordinator.prepareAfterVerifiedNativeImport(encryptedBlob:encryptedBlob,certificate:certificate,replacing:replacing)
  prepared=preview;setPhase(.prepared)
  guard current() else {throw NativePfxIdentityImportError.unavailable}
  return NativePfxIdentityImportPreview(commit:preview,subject:certificate.subject,
   signAllowed:selection.signAllowed,decryptAllowed:selection.decryptAllowed)
 }
 func confirm(id:String,planDigest:String,acknowledge:Bool) throws -> String {
  guard operationLock.try() else {throw IdentityImportError.busy};defer{operationLock.unlock()}
  try require([.prepared])
  guard let preview=prepared,preview.id==id,preview.planDigest==planDigest,acknowledge else {throw IdentityImportError.invalid}
  setPhase(.confirming)
  // All exceptions after dispatch consume this import; registry CAS distinguishes
  // unconfirmed/accepted-but-unavailable outcomes instead of promising rollback.
  defer{setPhase(.finished);prepared=nil}
  return try coordinator.confirm(id:id,planDigest:planDigest,acknowledge:true)
 }
 // During a commit, false explicitly avoids promising that storage was undone.
 @discardableResult func cancel() -> Bool {
  stateLock.lock();defer{stateLock.unlock()}
  let uncommitted=phase != .confirming && phase != .finished
  let first = !retired;retired=true;return first && uncommitted
 }
}
