import Foundation

#if PFX_BOUND_TESTING
enum NativePfxBoundTesting {static var checkpoint:((String)->Void)?}
#endif
private func pfxBoundCheckpoint(_ label:String){
 #if PFX_BOUND_TESTING
 NativePfxBoundTesting.checkpoint?(label)
 #endif
}

enum NativeIdentityPfxError: Error {case consumed,unavailable,mismatchedResult,worker(String)}
struct NativeIdentityPfxSigned {
 let cmsDER:Data
 let detached:Bool
 let certificateFingerprint:String
 fileprivate init(cmsDER:Data,detached:Bool,certificateFingerprint:String){self.cmsDER=cmsDER;self.detached=detached;self.certificateFingerprint=certificateFingerprint}
}
// This base owns only native input copies. It never accepts a caller-supplied PFX.
private final class NativeIdentityPfxInput {
 private let mutex=NSLock()
 private var consumed=false
 private var password:Data
 let binding:IdentityOperationBinding
 let requestCurrent:()->Bool
 let cancelled:()->Bool
 init(binding:IdentityOperationBinding,password:Data,operation:PrivateIdentityOperation,requestCurrent:@escaping()->Bool,cancelled:@escaping()->Bool)throws{
  guard !password.isEmpty,password.count<=1024,!password.contains(0),String(data:password,encoding:.utf8) != nil,binding.operation==operation,requestCurrent(),!cancelled(),binding.isCurrent(),requestCurrent(),!cancelled() else{throw NativeIdentityPfxError.unavailable}
  self.binding=binding;self.password=password;self.requestCurrent=requestCurrent;self.cancelled=cancelled
 }
 deinit {password.resetBytes(in:password.startIndex..<password.endIndex)}
 func current()->Bool{!cancelled() && requestCurrent() && binding.isCurrent() && requestCurrent() && !cancelled()}
 func consume()throws->Data{
  mutex.lock();defer{mutex.unlock()};guard !consumed else{throw NativeIdentityPfxError.consumed};consumed=true
  let bytes=password;password.resetBytes(in:password.startIndex..<password.endIndex);password.removeAll(keepingCapacity:false);return bytes
 }
 func frame(password:Data,operation:NativePfxOperation,profile:NativePfxProfile,role:NativePfxRole,bytes:Data)throws->NativePfxFrame{
  pfxBoundCheckpoint("before-blob")
  guard current() else{throw NativeIdentityPfxError.unavailable}
  let blob=try binding.readEncryptedBlob()
  pfxBoundCheckpoint("after-blob")
  guard current() else{throw NativeIdentityPfxError.unavailable}
  let frame=try NativePfxFrame(jobID:UUID().uuidString.lowercased(),operation:operation,profile:profile,mailbox:binding.mailbox,selectedFingerprint:binding.certificateFingerprint,segments:[NativePfxSegment(role:.pfx,bytes:blob),NativePfxSegment(role:.passwordUtf8,bytes:password),NativePfxSegment(role:role,bytes:bytes)])
  pfxBoundCheckpoint("after-frame")
  guard current(),frame.selectedFingerprint==binding.certificateFingerprint,frame.mailbox==binding.mailbox else{throw NativeIdentityPfxError.unavailable}
  return frame
 }
}
final class NativeIdentityPfxSignJob {
 private let input:NativeIdentityPfxInput
 private let content:Data
 private let profile:NativePfxProfile
 init(binding:IdentityOperationBinding,password:Data,content:Data,profile:NativePfxProfile,requestCurrent:@escaping()->Bool,cancelled:@escaping()->Bool)throws{
  guard profile == .detached || profile == .opaque,content.count<=20*1024*1024 else{throw NativeIdentityPfxError.unavailable}
  self.input=try NativeIdentityPfxInput(binding:binding,password:password,operation:.sign,requestCurrent:requestCurrent,cancelled:cancelled);self.content=content;self.profile=profile
 }
 func perform(pfxRuntime:NativeCmsRuntime,verificationParent:NativeCmsWorkerParent)throws->NativeIdentityPfxSigned{
  var password=try input.consume();defer{password.resetBytes(in:password.startIndex..<password.endIndex)}
  return try PrivateCryptoSlotGate.shared.withSlot(current:{self.input.current()},cancelled:input.cancelled){
   let frame=try self.input.frame(password:password,operation:.sign,profile:self.profile,role:.content,bytes:self.content)
   guard self.input.current() else{throw NativeIdentityPfxError.unavailable}
   let result=try NativePfxWorkerTransport(runtime:pfxRuntime).perform(frame:frame,ownerCurrent:{self.input.current()},cancelled:self.input.cancelled)
   pfxBoundCheckpoint(self.input.binding.operation == .sign ? "after-sign":"after-decrypt")
   guard self.input.current() else{throw NativeIdentityPfxError.unavailable}
   if case .failed(let code)=result{throw NativeIdentityPfxError.worker(code)}
   guard case .signed(let cms,let detached)=result,detached==(self.profile == .detached) else{throw NativeIdentityPfxError.mismatchedResult}
   var segments=[NativeCmsSegment(role:.der,bytes:cms)]
   if detached{segments.append(NativeCmsSegment(role:.detachedContent,bytes:self.content))}
   let verification=try NativeCmsFrame(jobID:UUID().uuidString.lowercased(),operation:.verify,profile:detached ? .detached:.opaque,segments:segments)
   guard self.input.current() else{throw NativeIdentityPfxError.unavailable}
   let verified=try verificationParent.perform(frame:verification,ownerCurrent:{self.input.current()},cancelled:self.input.cancelled)
   pfxBoundCheckpoint("after-verify")
   guard self.input.current(),case .complete(let actualContent,let facts)=verified,actualContent==self.content,case .verified(_,let fp)=facts,fp==self.input.binding.certificateFingerprint else{throw NativeIdentityPfxError.mismatchedResult}
   return NativeIdentityPfxSigned(cmsDER:cms,detached:detached,certificateFingerprint:fp)
  }
 }
}
final class NativeIdentityPfxDecryptJob {
 private let input:NativeIdentityPfxInput
 private let cms:Data
 private let profile:NativePfxProfile
 init(binding:IdentityOperationBinding,password:Data,cmsDER:Data,profile:NativePfxProfile,requestCurrent:@escaping()->Bool,cancelled:@escaping()->Bool)throws{
  guard profile == .aes128 || profile == .aes256,!cmsDER.isEmpty,cmsDER.count<=24*1024*1024 else{throw NativeIdentityPfxError.unavailable}
  self.input=try NativeIdentityPfxInput(binding:binding,password:password,operation:.decrypt,requestCurrent:requestCurrent,cancelled:cancelled);self.cms=cmsDER;self.profile=profile
 }
 func perform(pfxRuntime:NativeCmsRuntime)throws->Data{
  var password=try input.consume();defer{password.resetBytes(in:password.startIndex..<password.endIndex)}
  return try PrivateCryptoSlotGate.shared.withSlot(current:{self.input.current()},cancelled:input.cancelled){
   let frame=try self.input.frame(password:password,operation:.decrypt,profile:self.profile,role:.cmsDer,bytes:self.cms)
   guard self.input.current() else{throw NativeIdentityPfxError.unavailable}
   let result=try NativePfxWorkerTransport(runtime:pfxRuntime).perform(frame:frame,ownerCurrent:{self.input.current()},cancelled:self.input.cancelled)
   pfxBoundCheckpoint(self.input.binding.operation == .sign ? "after-sign":"after-decrypt")
   guard self.input.current() else{throw NativeIdentityPfxError.unavailable}
   if case .failed(let code)=result{throw NativeIdentityPfxError.worker(code)}
   guard case .decrypted(let content,let bits)=result,bits==(self.profile == .aes128 ? 128:256) else{throw NativeIdentityPfxError.mismatchedResult}
   return content
  }
 }
}
