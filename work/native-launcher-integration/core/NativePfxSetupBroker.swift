import Foundation

enum NativePfxSetupError: Error {case unavailable, invalidPassword, mainThread}

// Native-only, short-lived password retention between inspect and explicit
// certificate selection. Data sent to a bounded worker necessarily has copies;
// wiping this owned buffer is not a physical-erasure guarantee for those copies.
private final class NativePfxSetupPassword {
 private let lock=NSLock()
 private var bytes:[UInt8]
 private var retired=false
 private let issued:Double,clock:()->Double
 private var last:Double
 init(_ password:Data,clock:@escaping()->Double)throws {
  let now=clock()
  guard !password.isEmpty,password.count<=1024,!password.contains(0),now.isFinite,now>=0 else{throw NativePfxSetupError.invalidPassword}
  bytes=Array(password);issued=now;last=now;self.clock=clock
 }
 private func wipe(){for i in bytes.indices{bytes[i]=0};bytes.removeAll(keepingCapacity:false);retired=true}
 func copyForWorker()throws->Data {
  lock.lock();defer{lock.unlock()}
  let now=clock()
  guard !retired,now.isFinite,now>=last,now>=issued,now-issued<=120 else{wipe();throw NativePfxSetupError.unavailable}
  last=now;return Data(bytes)
 }
 func retire(){lock.lock();wipe();lock.unlock()}
 deinit{wipe()}
}

// Concrete bridge from a native chosen file to the real PFX worker and registry
// coordinator. No renderer, HTTP request or JS callback receives the password.
// All operations except cancel run off the UI thread. context performs the
// fresh native account query; cancellation never holds a lock across that IPC.
final class NativePfxSetupBroker {
 private let operationLock=NSLock(),stateLock=NSLock()
 private let session:NativePfxIdentityImportSession
 private var password:NativePfxSetupPassword?
 private var retired=false
 private var expiry:DispatchSourceTimer?
 init(parent:NativePfxWorkerParent,store:PrivateIdentityBlobStore,file:NativeChosenEncryptedPfx,
      password:Data,context:@escaping()->IdentityImportContext?,
      clock:@escaping()->Double={ProcessInfo.processInfo.systemUptime})throws {
  guard !Thread.isMainThread else{throw NativePfxSetupError.mainThread}
  let lease=try NativePfxSetupPassword(password,clock:clock)
  do{session=try NativePfxIdentityImportSession(parent:parent,store:store,encryptedBlob:file.bytes,context:context,monotonic:clock)}
  catch{lease.retire();throw error}
  self.password=lease
  let timer=DispatchSource.makeTimerSource(queue:DispatchQueue.global(qos:.utility))
  expiry=timer;timer.schedule(deadline:.now()+120)
  timer.setEventHandler{[weak self]in self?.expirePassword()};timer.resume()
 }
 private func expirePassword(){stateLock.lock();let p=password;password=nil;stateLock.unlock();p?.retire()}
 private func enter()throws {
  guard !Thread.isMainThread else{throw NativePfxSetupError.mainThread}
  guard operationLock.try() else{throw IdentityImportError.busy}
  stateLock.lock();let unavailable=retired;stateLock.unlock()
  if unavailable{operationLock.unlock();throw NativePfxSetupError.unavailable}
 }
 private func passwordForWorker()throws->Data{
  stateLock.lock();let p=retired ? nil:password;stateLock.unlock()
  guard let p=p else{throw NativePfxSetupError.unavailable};return try p.copyForWorker()
 }
 private func requireCurrent()throws{stateLock.lock();defer{stateLock.unlock()};if retired{throw NativePfxSetupError.unavailable}}
 func inspect()throws->[NativePfxInspectedIdentity]{
  try enter();defer{operationLock.unlock()}
  var p=try passwordForWorker();defer{p.resetBytes(in:0..<p.count)}
  let values=try session.inspect(password:p);try requireCurrent();return values
 }
 func prepare(fingerprint:String)throws->NativePfxIdentityImportPreview{
  try enter();defer{operationLock.unlock()}
  // Selection is one attempt. Failure needs a new explicit native setup flow.
  defer{expirePassword();expiry?.cancel()}
  var p=try passwordForWorker();defer{p.resetBytes(in:0..<p.count)}
  let preview=try session.prepareSelection(fingerprint:fingerprint,password:p)
  try requireCurrent();return preview
 }
 func confirm(_ preview:NativePfxIdentityImportPreview)throws->String{
  try enter();defer{operationLock.unlock()}
  return try session.confirm(id:preview.commit.id,planDigest:preview.commit.planDigest,acknowledge:true)
 }
 // False during/after a dispatched commit: cancellation is not rollback.
 @discardableResult func cancel()->Bool{
  stateLock.lock();retired=true;stateLock.unlock()
  expirePassword();expiry?.cancel();return session.cancel()
 }
 deinit{expiry?.cancel();password?.retire();_ = session.cancel()}
}
