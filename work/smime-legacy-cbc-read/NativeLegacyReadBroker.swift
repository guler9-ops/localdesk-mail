import Foundation
import CryptoKit

private func legacyHash(_ data:Data)->String{SHA256.hash(data:data).map{String(format:"%02x",$0)}.joined()}
private func legacyHex(_ value:String)->Bool{value.utf8.count==64&&value.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}}
struct NativeLegacyReadRequest {
 let operationID:String,revision:String,pairedOwner:String,accountID:String,accountSource:String,mailbox:String
 let originalDigest:String,viewDigest:String,cmsDigest:String,cmsDER:Data,profile:NativeLegacyPfxProfile
 init(operationID:String,revision:String,pairedOwner:String,accountID:String,accountSource:String,mailbox:String,originalDigest:String,viewDigest:String,cmsDER:Data,profile:NativeLegacyPfxProfile)throws{
  guard [operationID,revision,pairedOwner,originalDigest,viewDigest].allSatisfy(legacyHex),UUID(uuidString:accountID) != nil,accountSource.count==32,accountSource.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),mailbox==mailbox.lowercased(),mailbox.utf8.count<=254,mailbox.range(of:#"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil,!cmsDER.isEmpty,cmsDER.count<=24*1024*1024 else{throw NativeLegacyDecryptError.unavailable}
  self.operationID=operationID;self.revision=revision;self.pairedOwner=pairedOwner;self.accountID=accountID;self.accountSource=accountSource;self.mailbox=mailbox;self.originalDigest=originalDigest;self.viewDigest=viewDigest;self.cmsDER=cmsDER;cmsDigest=legacyHash(cmsDER);self.profile=profile
 }
}
final class NativeLegacyReadReceipt:@unchecked Sendable {
 let request:NativeLegacyReadRequest,identityID:String,identityGeneration:String,fingerprint:String,nativeGeneration:String,registryRevision:String
 private let owner:NativeLegacyReadBroker
 fileprivate init(request:NativeLegacyReadRequest,entry:IdentityPublicEntry,principal:NativeAccountContext,registryRevision:String,owner:NativeLegacyReadBroker){self.request=request;identityID=entry.id;identityGeneration=entry.generation;fingerprint=entry.fingerprint;nativeGeneration=principal.generation;self.registryRevision=registryRevision;self.owner=owner}
 func consumeForDisplay()throws->Data{try owner.claimDisplay()}
 func displayIsCurrent()->Bool{owner.displayCurrent()}
 func cancel(){owner.cancel()}
}
// Separate native purpose. No signing/encryption method, no renderer/PFX input,
// no ability to turn unauthenticated plaintext into a GCM receipt.
final class NativeLegacyReadBroker {
 private enum Phase {case initial,listed,busy,decrypted,claimed}
 private let state=NSLock(),operation=NSLock(),accounts:NativeIdentityAccounts,handle:NativeAccountHandle,principal:NativeAccountContext,store:PrivateIdentityBlobStore,runtime:NativeCmsRuntime,request:NativeLegacyReadRequest
 private let requestCurrent:()->Bool,requestAlive:()->Bool,clock:()->Double,issued:Double
 private var last:Double,retired=false,phase=Phase.initial,listed=[IdentityPublicEntry](),binding:IdentityOperationBinding?,revision:String?,clear=Data()
 init(request:NativeLegacyReadRequest,accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,runtime:NativeCmsRuntime,requestCurrent:@escaping()->Bool,requestAlive:@escaping()->Bool,clock:@escaping()->Double={ProcessInfo.processInfo.systemUptime})throws{
  guard !Thread.isMainThread,requestCurrent(),requestAlive(),let handle=try accounts.open(accountId:request.accountID) else{throw NativeLegacyDecryptError.unavailable}
  guard let principal=accounts.current(handle),principal.accountSource==request.accountSource,principal.mailbox==request.mailbox,requestCurrent(),requestAlive() else{accounts.release(handle);throw NativeLegacyDecryptError.unavailable}
  let now=clock();guard now.isFinite,now>=0 else{accounts.release(handle);throw NativeLegacyDecryptError.unavailable}
  self.request=request;self.accounts=accounts;self.handle=handle;self.principal=principal;self.store=store;self.runtime=runtime;self.requestCurrent=requestCurrent;self.requestAlive=requestAlive;self.clock=clock;issued=now;last=now
 }
 deinit{clear.resetBytes(in:clear.startIndex..<clear.endIndex);accounts.release(handle)}
 private func localCurrent()->Bool{state.lock();defer{state.unlock()};let now=clock();guard !retired,now.isFinite,now>=last,now>=issued,now-issued<=300 else{retired=true;return false};last=now;return true}
 private func context()->IdentityImportContext?{guard !Thread.isMainThread,localCurrent(),requestAlive(),let current=accounts.current(handle),current==principal,localCurrent(),requestAlive() else{return nil};return IdentityImportContext(owner:current.owner,accountSource:current.accountSource,mailbox:current.mailbox,generation:current.generation)}
 private func current()->Bool{localCurrent()&&requestCurrent()&&context() != nil&&requestCurrent()}
 private func boundCurrent()->Bool{guard current(),let binding,binding.isCurrent(),let revision,let raw=try? store.readRegistry(),IdentityRegistryModel.sha(raw)==revision,current() else{return false};return binding.isCurrent()&&current()}
 func read()throws->IdentityPublicSnapshot{
  guard !Thread.isMainThread,operation.try() else{throw NativeLegacyDecryptError.unavailable};defer{operation.unlock()};guard current() else{throw NativeLegacyDecryptError.unavailable}
  state.lock();let allowed=phase == .initial || phase == .listed;state.unlock();guard allowed else{throw NativeLegacyDecryptError.consumed}
  try runtime.preflight(ownerCurrent:{self.current()},cancelled:{!self.localCurrent()})
  let snapshot=try IdentityPublicStatus(store:store,context:{[weak self] in self?.context()}).read(),entries=snapshot.entries.filter{$0.publicCertificateAvailable}
  guard current() else{throw NativeLegacyDecryptError.unavailable};state.lock();defer{state.unlock()};guard !retired else{throw NativeLegacyDecryptError.unavailable};listed=entries;phase = .listed;return IdentityPublicSnapshot(registryPresent:snapshot.registryPresent,entries:entries)
 }
 func decrypt(identityID:String,generation:String,password:Data,acknowledge:Bool,acknowledgeUnauthenticated:Bool)throws->NativeLegacyReadReceipt{
  guard !Thread.isMainThread,acknowledge,acknowledgeUnauthenticated,operation.try() else{throw NativeLegacyDecryptError.unavailable};defer{operation.unlock()}
  guard current() else{throw NativeLegacyDecryptError.unavailable};state.lock();guard !retired,phase == .listed,let entry=listed.first(where:{$0.id==identityID&&$0.generation==generation}) else{state.unlock();throw NativeLegacyDecryptError.unavailable};phase = .busy;listed=[];state.unlock()
  var success=false;defer{if !success{cancel()}}
  guard let raw=try store.readRegistry() else{throw NativeLegacyDecryptError.unavailable};revision=IdentityRegistryModel.sha(raw)
  binding=try IdentityOperationBinding(store:store,identityID:entry.id,expectedGeneration:entry.generation,operation:.decrypt,context:{[weak self]in self?.context()},policy:{_,row in row.publicCertificateDER != nil&&row.certificateFingerprint==entry.fingerprint})
  guard let binding,boundCurrent() else{throw NativeLegacyDecryptError.unavailable}
  let job=try NativeLegacyDecryptJob(binding:binding,password:password,cmsDER:request.cmsDER,profile:request.profile,requestCurrent:{self.localCurrent()&&self.requestAlive()},cancelled:{!self.localCurrent()})
  var result=try job.perform(runtime:runtime).content;defer{result.resetBytes(in:result.startIndex..<result.endIndex)}
  guard boundCurrent(),let revision else{throw NativeLegacyDecryptError.unavailable};state.lock();guard !retired else{state.unlock();throw NativeLegacyDecryptError.unavailable};clear=result;phase = .decrypted;state.unlock();success=true
  return NativeLegacyReadReceipt(request:request,entry:entry,principal:principal,registryRevision:revision,owner:self)
 }
 fileprivate func claimDisplay()throws->Data{
  guard !Thread.isMainThread,operation.try() else{throw NativeLegacyDecryptError.unavailable};defer{operation.unlock()};state.lock();let valid=phase == .decrypted;state.unlock();guard valid,boundCurrent() else{cancel();throw NativeLegacyDecryptError.unavailable}
  state.lock();defer{state.unlock()};guard !retired,phase == .decrypted else{throw NativeLegacyDecryptError.consumed};let result=clear;clear.resetBytes(in:clear.startIndex..<clear.endIndex);clear.removeAll(keepingCapacity:false);phase = .claimed;return result
 }
 fileprivate func displayCurrent()->Bool{guard !Thread.isMainThread,operation.try() else{return false};defer{operation.unlock()};state.lock();let valid=phase == .claimed;state.unlock();return valid&&boundCurrent()}
 func cancel(){state.lock();retired=true;listed=[];clear.resetBytes(in:clear.startIndex..<clear.endIndex);clear.removeAll(keepingCapacity:false);state.unlock()}
}
