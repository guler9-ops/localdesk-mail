import Foundation
import CryptoKit

enum NativeComposeSignError:Error {case unavailable,mainThread,selection,consumed}
func composeSignHash(_ data:Data)->String{SHA256.hash(data:data).map{String(format:"%02x",$0)}.joined()}
struct NativeComposeSignRequest:Sendable {
 let operationID:String,revision:String,pairedOwner:String,accountID:String,accountSource:String,mailbox:String
 let draftDigest:String,mimeDigest:String,envelopeDigest:String,entityDigest:String
 let content:Data
 // Constructed by the strict private NSC1 decoder; never an HTTP approval.
 init(operationID:String,revision:String,pairedOwner:String,accountID:String,accountSource:String,mailbox:String,draftDigest:String,mimeDigest:String,envelopeDigest:String,entityDigest:String,content:Data)throws{
  let digests=[operationID,revision,pairedOwner,draftDigest,mimeDigest,envelopeDigest,entityDigest]
  guard digests.allSatisfy({$0.count==64 && $0.allSatisfy{"0123456789abcdef".contains($0)}}),UUID(uuidString:accountID) != nil,accountSource.count==32,accountSource.allSatisfy({"0123456789abcdef".contains($0)}),mailbox==mailbox.lowercased(),mailbox.utf8.count<=254,mailbox.range(of:#"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil,!content.isEmpty,content.count<=8_000_000,composeSignHash(content)==entityDigest else{throw NativeComposeSignError.unavailable}
  self.operationID=operationID;self.revision=revision;self.pairedOwner=pairedOwner;self.accountID=accountID;self.accountSource=accountSource;self.mailbox=mailbox;self.draftDigest=draftDigest;self.mimeDigest=mimeDigest;self.envelopeDigest=envelopeDigest;self.entityDigest=entityDigest;self.content=content
 }
}
struct NativeComposeSignedReceipt:@unchecked Sendable {
 let request:NativeComposeSignRequest
 let identityID:String,identityGeneration:String,fingerprint:String,nativeGeneration:String,registryRevision:String
 let signed:NativeIdentityPfxSigned
 private let consume:()->Bool
 fileprivate init(request:NativeComposeSignRequest,entry:IdentityPublicEntry,nativeGeneration:String,registryRevision:String,signed:NativeIdentityPfxSigned,consume:@escaping()->Bool){self.request=request;identityID=entry.id;identityGeneration=entry.generation;fingerprint=entry.fingerprint;self.nativeGeneration=nativeGeneration;self.registryRevision=registryRevision;self.signed=signed;self.consume=consume}
 func claimForDispatch()->Bool{consume()}
}

// A concrete native identity broker. The native controller owns selection and
// secure password presentation. Neither HTTP nor generic send may call it.
// Mutable phase/retirement is locked; all store/worker operations serialize on
// operation. The underlying NIA client has its own IO/state locks.
final class NativeComposeSigningBroker:@unchecked Sendable {
 private enum Phase {case initial,listed,signing,signed,finished}
 private let operation=NSLock(),state=NSLock()
 private var retired=false,phase=Phase.initial,listed=[IdentityPublicEntry]()
 private let request:NativeComposeSignRequest,accounts:NativeIdentityAccounts,handle:NativeAccountHandle,principal:NativeAccountContext
 private let store:PrivateIdentityBlobStore,pfxRuntime:NativeCmsRuntime,verifyRuntime:NativeCmsRuntime
 private let requestCurrent:()->Bool,requestAlive:()->Bool,clock:()->Double
 private let issued:Double;private var last:Double
 init(request:NativeComposeSignRequest,accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfxRuntime:NativeCmsRuntime,verifyRuntime:NativeCmsRuntime,requestCurrent:@escaping()->Bool,requestAlive:@escaping()->Bool,clock:@escaping()->Double={ProcessInfo.processInfo.systemUptime})throws{
  guard !Thread.isMainThread else{throw NativeComposeSignError.mainThread}
  guard requestCurrent(),let selected=try accounts.list().first(where:{$0.accountId==request.accountID && $0.accountSource==request.accountSource && $0.mailbox==request.mailbox && !$0.needsReconnect}),let handle=try accounts.open(accountId:selected.accountId) else{throw NativeComposeSignError.unavailable}
  guard let actual=accounts.current(handle),actual.accountSource==request.accountSource,actual.mailbox==request.mailbox,requestCurrent() else{accounts.release(handle);throw NativeComposeSignError.unavailable}
  let now=clock();guard now.isFinite,now>=0 else{accounts.release(handle);throw NativeComposeSignError.unavailable}
  self.request=request;self.accounts=accounts;self.handle=handle;principal=actual;self.store=store;self.pfxRuntime=pfxRuntime;self.verifyRuntime=verifyRuntime;self.requestCurrent=requestCurrent;self.requestAlive=requestAlive;self.clock=clock;issued=now;last=now
 }
 deinit{accounts.release(handle)}
 private func localCurrent()->Bool{state.lock();defer{state.unlock()};let now=clock();guard !retired,now.isFinite,now>=last,now>=issued,now-issued<=300 else{retired=true;return false};last=now;return true}
 private func context()->IdentityImportContext?{
  guard !Thread.isMainThread,localCurrent(),requestAlive(),let actual=accounts.current(handle),actual==principal,requestAlive(),localCurrent() else{return nil}
  return IdentityImportContext(owner:actual.owner,accountSource:actual.accountSource,mailbox:actual.mailbox,generation:actual.generation)
 }
 func read()throws->IdentityPublicSnapshot{
  guard !Thread.isMainThread else{throw NativeComposeSignError.mainThread};guard operation.try() else{throw NativeComposeSignError.unavailable};defer{operation.unlock()}
  guard requestCurrent(),context() != nil else{throw NativeComposeSignError.unavailable};state.lock();let allowed = !retired && (phase == .initial || phase == .listed);state.unlock();guard allowed else{throw NativeComposeSignError.consumed}
  let value=try IdentityPublicStatus(store:store,context:{[weak self]in self?.context()}).read();guard context() != nil,requestCurrent() else{throw NativeComposeSignError.unavailable}
  state.lock();defer{state.unlock()};guard !retired else{throw NativeComposeSignError.unavailable};listed=value.entries.filter{$0.publicCertificateAvailable};phase = .listed
  return IdentityPublicSnapshot(registryPresent:value.registryPresent,entries:listed)
 }
 func sign(identityID:String,generation:String,password:Data,acknowledge:Bool)throws->NativeComposeSignedReceipt{
  guard !Thread.isMainThread else{throw NativeComposeSignError.mainThread};guard operation.try() else{throw NativeComposeSignError.unavailable};defer{operation.unlock()}
  guard acknowledge,requestCurrent(),context() != nil else{throw NativeComposeSignError.unavailable};state.lock()
  guard !retired,phase == .listed,let selected=listed.first(where:{$0.id==identityID && $0.generation==generation}) else{state.unlock();throw NativeComposeSignError.selection}
  phase = .signing;listed=[];state.unlock()
  var success=false;defer{state.lock();phase = success ? .signed:.finished;if !success{retired=true};state.unlock()}
  guard let registry=try store.readRegistry() else{throw NativeComposeSignError.unavailable};let revision=IdentityRegistryModel.sha(registry)
  let binding=try IdentityOperationBinding(store:store,identityID:selected.id,expectedGeneration:selected.generation,operation:.sign,context:{[weak self]in self?.context()},policy:{operation,entry in operation == .sign && entry.id==selected.id && entry.generation==selected.generation})
  let job=try NativeIdentityPfxSignJob(binding:binding,password:password,content:request.content,profile:.opaque,requestCurrent:{[weak self]in guard let self=self else{return false};return self.localCurrent() && self.requestAlive()},cancelled:{[weak self]in !(self?.localCurrent() ?? false)})
  let result=try job.perform(pfxRuntime:pfxRuntime,verificationParent:NativeCmsWorkerParent(runtime:verifyRuntime))
  guard context() != nil,binding.isCurrent(),requestCurrent(),result.certificateFingerprint==selected.fingerprint,!result.detached,let after=try store.readRegistry(),IdentityRegistryModel.sha(after)==revision else{throw NativeComposeSignError.unavailable}
  success=true
  return NativeComposeSignedReceipt(request:request,entry:selected,nativeGeneration:principal.generation,registryRevision:revision,signed:result,consume:{[weak self] in self?.claim(binding:binding,registryRevision:revision) ?? false})
 }
 private func claim(binding:IdentityOperationBinding,registryRevision:String)->Bool{
  guard !Thread.isMainThread,operation.try() else{return false};defer{operation.unlock()}
  state.lock();let allowed = !retired && phase == .signed;state.unlock();guard allowed else{return false}
  // Consumed even if freshness checks fail; no reuse after uncertain callback.
  defer{state.lock();phase = .finished;retired=true;state.unlock()}
  guard requestCurrent(),context() != nil,binding.isCurrent(),let data=try? store.readRegistry(),IdentityRegistryModel.sha(data)==registryRevision,context() != nil,requestCurrent() else{return false};return true
 }
 // Main-thread cancellation never waits on operation, NIA RPC or private worker.
 func cancel(){state.lock();retired=true;listed=[];state.unlock()}
}
