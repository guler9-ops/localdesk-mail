import Foundation

enum NativeIdentityManagementError:Error {case unavailable,mainThread,invalidSelection}
struct NativeIdentityRemovalPreview {
 let commit:IdentityImportPreview
 let entry:IdentityPublicEntry
}

// Native local settings only. Public rows contain no private blob reference.
// Cancellation changes local state only; it never calls a coordinator mutex/IPC.
final class NativeIdentityManagementBroker {
 private enum Phase {case initial,listed,preparing,prepared,confirming,finished}
 private let operationLock=NSLock(),stateLock=NSLock()
 private let store:PrivateIdentityBlobStore,principal:IdentityImportContext
 private let context:()->IdentityImportContext?,clock:()->Double
 private let issued:Double
 private var last:Double,retired=false,phase:Phase = .initial
 private var listed:[IdentityPublicEntry]=[]
 private var prepared:NativeIdentityRemovalPreview?
 private lazy var publicStatus=IdentityPublicStatus(store:store,context:{[weak self]in self?.currentContext()})
 private lazy var coordinator=IdentityImportCoordinator(store:store,context:{[weak self]in self?.currentContext()},monotonic:clock)
 init(store:PrivateIdentityBlobStore,context:@escaping()->IdentityImportContext?,clock:@escaping()->Double={ProcessInfo.processInfo.systemUptime})throws{
  guard !Thread.isMainThread else{throw NativeIdentityManagementError.mainThread}
  guard let principal=context() else{throw NativeIdentityManagementError.unavailable};let now=clock()
  guard now.isFinite,now>=0,context()==principal else{throw NativeIdentityManagementError.unavailable}
  self.store=store;self.principal=principal;self.context=context;self.clock=clock;issued=now;last=now
 }
 private func currentContext()->IdentityImportContext?{
  stateLock.lock();let now=clock();guard !retired,now.isFinite,now>=last,now>=issued,now-issued<=300 else{retired=true;stateLock.unlock();return nil};last=now;stateLock.unlock()
  let actual=context()
  stateLock.lock();defer{stateLock.unlock()};let checked=clock()
  guard !retired,actual==principal,checked.isFinite,checked>=last,checked>=issued,checked-issued<=300 else{retired=true;return nil};last=checked;return principal
 }
 private func enter(_ allowed:[Phase])throws{
  guard !Thread.isMainThread else{throw NativeIdentityManagementError.mainThread}
  guard operationLock.try() else{throw IdentityImportError.busy}
  guard currentContext() != nil else{operationLock.unlock();throw NativeIdentityManagementError.unavailable}
  stateLock.lock();let valid = !retired && allowed.contains(phase);stateLock.unlock()
  if !valid{operationLock.unlock();throw NativeIdentityManagementError.unavailable}
 }
 func read()throws->IdentityPublicSnapshot{
  try enter([.initial,.listed]);defer{operationLock.unlock()};let snapshot=try publicStatus.read()
  guard currentContext() != nil else{throw NativeIdentityManagementError.unavailable}
  stateLock.lock();defer{stateLock.unlock()};guard !retired else{throw NativeIdentityManagementError.unavailable};listed=snapshot.entries;phase = .listed;return snapshot
 }
 func prepareRemoval(id:String,generation:String)throws->NativeIdentityRemovalPreview{
  try enter([.listed]);defer{operationLock.unlock()};stateLock.lock();let selected=listed.first{$0.id==id && $0.generation==generation};phase = .preparing;stateLock.unlock()
  var success=false;defer{if !success{stateLock.lock();phase = .finished;retired=true;listed=[];stateLock.unlock()}}
  guard let entry=selected else{throw NativeIdentityManagementError.invalidSelection}
  let commit=try coordinator.prepareRevocation(identityID:entry.id,expectedGeneration:entry.generation)
  guard commit.action == .revoke,commit.identityID==entry.id,commit.mailbox==entry.mailbox,commit.fingerprint==entry.fingerprint,currentContext() != nil else{throw NativeIdentityManagementError.invalidSelection}
  let preview=NativeIdentityRemovalPreview(commit:commit,entry:entry)
  stateLock.lock();defer{stateLock.unlock()};guard !retired else{throw NativeIdentityManagementError.unavailable};prepared=preview;listed=[];phase = .prepared;success=true;return preview
 }
 func confirm(_ preview:NativeIdentityRemovalPreview)throws->String{
  try enter([.prepared]);defer{operationLock.unlock()};stateLock.lock()
  guard !retired,let exact=prepared,exact.commit.id==preview.commit.id,exact.commit.planDigest==preview.commit.planDigest,preview.commit.action == .revoke,exact.commit.identityID==preview.commit.identityID,exact.commit.mailbox==preview.commit.mailbox,exact.commit.fingerprint==preview.commit.fingerprint,exact.commit.previousFingerprint==preview.commit.previousFingerprint,exact.entry.id==preview.entry.id,exact.entry.generation==preview.entry.generation,exact.entry.mailbox==preview.entry.mailbox,exact.entry.fingerprint==preview.entry.fingerprint,exact.entry.subject==preview.entry.subject,exact.entry.publicCertificateAvailable==preview.entry.publicCertificateAvailable else{stateLock.unlock();throw NativeIdentityManagementError.invalidSelection}
  phase = .confirming;prepared=nil;stateLock.unlock()
  defer{stateLock.lock();phase = .finished;retired=true;stateLock.unlock()}
  return try coordinator.confirm(id:preview.commit.id,planDigest:preview.commit.planDigest,acknowledge:true)
 }
 @discardableResult func cancel()->Bool{
  stateLock.lock();defer{stateLock.unlock()};let first = !retired,uncommitted=phase != .confirming && phase != .finished;retired=true;listed=[];prepared=nil;return first && uncommitted
 }
}
