import Foundation

enum NativeLegacyDecryptError:Error {case unavailable,consumed,failed}
struct NativeLegacyPlaintext {
 let content:Data
 let cipherBits:Int
 // PFX integrity is verified, but CBC ciphertext has no authentication tag.
 let integrity = "not-provided"
 fileprivate init(content:Data,cipherBits:Int){self.content=content;self.cipherBits=cipherBits}
}
// Native-only bounded private operation. It accepts a real existing binding,
// never a caller-supplied PFX or a renderer permission flag.
final class NativeLegacyDecryptJob {
 private let lock=NSLock(),binding:IdentityOperationBinding,profile:NativeLegacyPfxProfile,cms:Data
 private let requestCurrent:()->Bool,cancelled:()->Bool
 private var password:Data,used=false
 init(binding:IdentityOperationBinding,password:Data,cmsDER:Data,profile:NativeLegacyPfxProfile,requestCurrent:@escaping()->Bool,cancelled:@escaping()->Bool)throws{
  guard binding.operation == .decrypt,!password.isEmpty,password.count<=1024,!password.contains(0),String(data:password,encoding:.utf8) != nil,!cmsDER.isEmpty,cmsDER.count<=24*1024*1024,requestCurrent(),!cancelled(),binding.isCurrent(),requestCurrent(),!cancelled() else{throw NativeLegacyDecryptError.unavailable}
  self.binding=binding;self.password=password;cms=cmsDER;self.profile=profile;self.requestCurrent=requestCurrent;self.cancelled=cancelled
 }
 deinit{password.resetBytes(in:password.startIndex..<password.endIndex)}
 private func current()->Bool{!cancelled() && requestCurrent() && binding.isCurrent() && requestCurrent() && !cancelled()}
 func perform(runtime:NativeCmsRuntime)throws->NativeLegacyPlaintext{
  lock.lock();guard !used else{lock.unlock();throw NativeLegacyDecryptError.consumed};used=true;var secret=password;password.resetBytes(in:password.startIndex..<password.endIndex);password.removeAll(keepingCapacity:false);lock.unlock()
  defer{secret.resetBytes(in:secret.startIndex..<secret.endIndex)}
  return try PrivateCryptoSlotGate.shared.withSlot(current:{self.current()},cancelled:cancelled){
   guard self.current() else{throw NativeLegacyDecryptError.unavailable};var blob=try self.binding.readEncryptedBlob();defer{blob.resetBytes(in:blob.startIndex..<blob.endIndex)}
   guard self.current() else{throw NativeLegacyDecryptError.unavailable}
   let frame=try NativeLegacyPfxFrame(jobID:UUID().uuidString.lowercased(),operation:.decrypt,profile:self.profile,mailbox:self.binding.mailbox,selectedFingerprint:self.binding.certificateFingerprint,segments:[NativeLegacyPfxSegment(role:.pfx,bytes:blob),NativeLegacyPfxSegment(role:.passwordUtf8,bytes:secret),NativeLegacyPfxSegment(role:.cmsDer,bytes:self.cms)])
   guard self.current() else{throw NativeLegacyDecryptError.unavailable}
   let result=try NativeLegacyPfxWorkerTransport(runtime:runtime).perform(frame:frame,ownerCurrent:{self.current()},cancelled:self.cancelled)
   guard self.current() else{throw NativeLegacyDecryptError.unavailable}
   guard case .decrypted(let clear,let bits)=result,bits==(self.profile == .aes128 ? 128:256) else{throw NativeLegacyDecryptError.failed}
   return NativeLegacyPlaintext(content:clear,cipherBits:bits)
  }
 }
}
