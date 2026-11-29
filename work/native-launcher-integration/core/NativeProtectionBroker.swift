import Foundation
import CryptoKit

enum NativeProtectionError:Error {case input,unavailable,selection,consumed,cancelled}
private func protectionHash(_ bytes:Data)->String{SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined()}
private func protectionHex(_ s:String)->Bool{s.count==64 && s.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}}
private func protectionMailbox(_ s:String)->Bool{s.utf8.count<=254 && s.range(of:#"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"#,options:.regularExpression) != nil}

struct NativeProtectionCertificatePlan {
 let revision:String,digest:String
 let inputs:[NativeRecipientInput],anchors:[Data],intermediates:[Data]
 // Constructed only from the private purpose-channel request. The native
 // approval still independently checks actual DER/PKIX, envelope and identity.
 init(json:Data)throws{
  guard !json.isEmpty,json.count<=512*1024 else{throw NativeProtectionError.input}
  let row=try NativeRecipientJSON.object(json)
  guard Set(row.keys)==Set(["revision","recipients","anchors","intermediates"]),let revision=row["revision"] as? String,protectionHex(revision),let recipients=row["recipients"] as? [[String:Any]],!recipients.isEmpty,recipients.count<=32,let anchorStrings=row["anchors"] as? [String],!anchorStrings.isEmpty,anchorStrings.count<=16,let intermediateStrings=row["intermediates"] as? [String],intermediateStrings.count<=16 else{throw NativeProtectionError.input}
  func der(_ text:String)throws->Data{guard text.utf8.count<=87384,let data=Data(base64Encoded:text),!data.isEmpty,data.count<=65536,data.base64EncodedString()==text else{throw NativeProtectionError.input};_=try NativePublicCertificate(der:data);return data}
  var values=[NativeRecipientInput]()
  for recipient in recipients{guard Set(recipient.keys)==Set(["mailbox","certificateBase64"]),let mailbox=recipient["mailbox"] as? String,mailbox==mailbox.lowercased(),protectionMailbox(mailbox),let certificate=recipient["certificateBase64"] as? String else{throw NativeProtectionError.input};values.append(NativeRecipientInput(mailbox:mailbox,certificateDER:try der(certificate)))}
  guard Set(values.map{$0.mailbox}).count==values.count else{throw NativeProtectionError.input}
  self.revision=revision;digest=protectionHash(json);inputs=values;anchors=try anchorStrings.map(der);intermediates=try intermediateStrings.map(der)
 }
}

struct NativeEncryptionRequest {
 let message:NativeComposeSignRequest
 let envelopeJSON:String
 let certificates:NativeProtectionCertificatePlan
 let sign:Bool
 init(message:NativeComposeSignRequest,envelopeJSON:String,certificates:NativeProtectionCertificatePlan,sign:Bool)throws{
  guard let bytes=envelopeJSON.data(using:.utf8),bytes.count<=32768,protectionHash(bytes)==message.envelopeDigest,
   let sender=(try NativeRecipientJSON.object(bytes))["sender"] as? String,protectionMailbox(sender),sender.lowercased()==message.mailbox else{throw NativeProtectionError.input}
  let envelope=try NativeRecipientJSON.object(bytes)
  guard Set(envelope.keys)==Set(["sender","to","cc","bcc"]) else{throw NativeProtectionError.input}
  var targets=Set([message.mailbox]),count=0
  for key in ["to","cc","bcc"]{guard let addresses=envelope[key] as? [String],addresses.count<=50,addresses.allSatisfy(protectionMailbox) else{throw NativeProtectionError.input};count+=addresses.count;for address in addresses{targets.insert(address.lowercased())}}
  guard count>0,targets.count<=32,Set(certificates.inputs.map{$0.mailbox})==targets else{throw NativeProtectionError.input}
  self.message=message;self.envelopeJSON=envelopeJSON;self.certificates=certificates;self.sign=sign
 }
}

struct NativeDecryptionRequest {
 let operationID:String,revision:String,pairedOwner:String,accountID:String,accountSource:String,mailbox:String
 let originalDigest:String,viewDigest:String,cmsDigest:String,cmsDER:Data
 let profile:NativePfxProfile
 init(operationID:String,revision:String,pairedOwner:String,accountID:String,accountSource:String,mailbox:String,originalDigest:String,viewDigest:String,cmsDER:Data,profile:NativePfxProfile = .aes256)throws{
  guard [operationID,revision,pairedOwner,originalDigest,viewDigest].allSatisfy(protectionHex),UUID(uuidString:accountID) != nil,accountSource.count==32,accountSource.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),mailbox==mailbox.lowercased(),protectionMailbox(mailbox),!cmsDER.isEmpty,cmsDER.count<=24*1024*1024,(profile == .aes128 || profile == .aes256) else{throw NativeProtectionError.input}
  self.operationID=operationID;self.revision=revision;self.pairedOwner=pairedOwner;self.accountID=accountID;self.accountSource=accountSource;self.mailbox=mailbox;self.originalDigest=originalDigest;self.viewDigest=viewDigest;self.cmsDER=cmsDER;cmsDigest=protectionHash(cmsDER);self.profile=profile
 }
}

final class NativeEncryptedReceipt:@unchecked Sendable {
 let request:NativeEncryptionRequest,cmsDER:Data
 let identityID:String,identityGeneration:String,fingerprint:String,nativeGeneration:String,registryRevision:String,protectionDigest:String
 private let owner:NativeProtectionBroker
 fileprivate init(request:NativeEncryptionRequest,cms:Data,entry:IdentityPublicEntry,principal:NativeAccountContext,registryRevision:String,owner:NativeProtectionBroker){
  self.request=request;cmsDER=cms;identityID=entry.id;identityGeneration=entry.generation;fingerprint=entry.fingerprint;nativeGeneration=principal.generation;self.registryRevision=registryRevision;self.owner=owner
  protectionDigest=protectionHash(Data([request.sign ? "sign-encrypt":"encrypt",request.certificates.revision,request.certificates.digest,entry.id,entry.generation,entry.fingerprint,principal.generation,registryRevision,request.message.mimeDigest,request.message.envelopeDigest].joined(separator:"\0").utf8))
 }
 func claimForDispatch()->Bool{owner.claim()}
 func dispatchIsCurrent()->Bool{owner.dispatchIsCurrent()}
 func finish(){owner.cancel()}
}

final class NativeDecryptedReceipt:@unchecked Sendable {
 let request:NativeDecryptionRequest,identityID:String,identityGeneration:String,fingerprint:String,nativeGeneration:String,registryRevision:String
 private let owner:NativeProtectionBroker
 fileprivate init(request:NativeDecryptionRequest,entry:IdentityPublicEntry,principal:NativeAccountContext,registryRevision:String,owner:NativeProtectionBroker){self.request=request;identityID=entry.id;identityGeneration=entry.generation;fingerprint=entry.fingerprint;nativeGeneration=principal.generation;self.registryRevision=registryRevision;self.owner=owner}
 func consumeForDisplay()throws->Data{try owner.claimDisplay()}
 func displayIsCurrent()->Bool{owner.displayIsCurrent()}
 func cancel(){owner.cancel()}
}

// All private-key material remains inside the existing bound native PFX job.
// No Main-thread method below waits on NIA, a store mutex, or a crypto worker.
final class NativeProtectionBroker:@unchecked Sendable {
 private enum Phase{case initial,listed,busy,protected,decrypted,claimed,finished}
 private let operation=NSLock(),state=NSLock()
 private var retired=false,phase=Phase.initial,listed=[IdentityPublicEntry]()
 private let encryption:NativeEncryptionRequest?,decryption:NativeDecryptionRequest?
 private let accounts:NativeIdentityAccounts,handle:NativeAccountHandle,principal:NativeAccountContext,store:PrivateIdentityBlobStore
 private let pfxRuntime:NativeCmsRuntime,cmsRuntime:NativeCmsRuntime,policyRuntime:NativeCmsRuntime
 private let requestCurrent:()->Bool,requestAlive:()->Bool,clock:()->Double
 private let issued:Double;private var last:Double
 private var binding:IdentityOperationBinding?,signBroker:NativeComposeSigningBroker?,signed:NativeComposeSignedReceipt?,registryRevision:String?,cleartext=Data()
 init(encryption:NativeEncryptionRequest?=nil,decryption:NativeDecryptionRequest?=nil,accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfxRuntime:NativeCmsRuntime,cmsRuntime:NativeCmsRuntime,policyRuntime:NativeCmsRuntime,requestCurrent:@escaping()->Bool,requestAlive:@escaping()->Bool,clock:@escaping()->Double={ProcessInfo.processInfo.systemUptime})throws{
  guard !Thread.isMainThread,(encryption == nil) != (decryption == nil),requestCurrent() else{throw NativeProtectionError.unavailable}
  let id=encryption?.message.accountID ?? decryption!.accountID,source=encryption?.message.accountSource ?? decryption!.accountSource,mailbox=encryption?.message.mailbox ?? decryption!.mailbox
  guard let entry=try accounts.list().first(where:{$0.accountId==id && $0.accountSource==source && $0.mailbox==mailbox && !$0.needsReconnect}),let handle=try accounts.open(accountId:entry.accountId) else{throw NativeProtectionError.unavailable}
  guard let principal=accounts.current(handle),principal.accountSource==source,principal.mailbox==mailbox,requestCurrent() else{accounts.release(handle);throw NativeProtectionError.unavailable}
  let now=clock();guard now.isFinite,now>=0 else{accounts.release(handle);throw NativeProtectionError.unavailable}
  self.encryption=encryption;self.decryption=decryption;self.accounts=accounts;self.handle=handle;self.principal=principal;self.store=store;self.pfxRuntime=pfxRuntime;self.cmsRuntime=cmsRuntime;self.policyRuntime=policyRuntime;self.requestCurrent=requestCurrent;self.requestAlive=requestAlive;self.clock=clock;issued=now;last=now
 }
 deinit{cleartext.resetBytes(in:cleartext.startIndex..<cleartext.endIndex);accounts.release(handle)}
 private func localCurrent()->Bool{state.lock();defer{state.unlock()};let now=clock();guard !retired,now.isFinite,now>=last,now>=issued,now-issued<=300 else{retired=true;return false};last=now;return true}
 private func context()->IdentityImportContext?{guard !Thread.isMainThread,localCurrent(),requestAlive(),let actual=accounts.current(handle),actual==principal,localCurrent(),requestAlive() else{return nil};return IdentityImportContext(owner:actual.owner,accountSource:actual.accountSource,mailbox:actual.mailbox,generation:actual.generation)}
 private func current()->Bool{localCurrent() && requestCurrent() && context() != nil && requestCurrent()}
 private func policy()throws{
  guard let encryption,current() else{throw NativeProtectionError.unavailable}
  _=try NativeRecipientPolicy.check(inputs:encryption.certificates.inputs,anchors:encryption.certificates.anchors,intermediates:encryption.certificates.intermediates,runtime:policyRuntime,current:{self.localCurrent() && self.requestAlive()},cancelled:{!self.localCurrent()})
  guard current() else{throw NativeProtectionError.unavailable}
 }
 func read()throws->IdentityPublicSnapshot{
  guard !Thread.isMainThread,operation.try() else{throw NativeProtectionError.unavailable};defer{operation.unlock()}
  guard current() else{throw NativeProtectionError.unavailable}
  state.lock();let allowed=phase == .initial || phase == .listed;state.unlock();guard allowed else{throw NativeProtectionError.consumed}
  let snapshot=try IdentityPublicStatus(store:store,context:{self.context()}).read()
  var entries=snapshot.entries.filter{$0.publicCertificateAvailable}
  if let encryption {
   try policy();guard let selfCertificate=encryption.certificates.inputs.first(where:{$0.mailbox==principal.mailbox}) else{throw NativeProtectionError.selection}
   let fingerprint=protectionHash(selfCertificate.certificateDER);entries=entries.filter{$0.fingerprint==fingerprint}
  }
  guard current() else{throw NativeProtectionError.unavailable};state.lock();defer{state.unlock()};guard !retired else{throw NativeProtectionError.cancelled};listed=entries;phase = .listed
  return IdentityPublicSnapshot(registryPresent:snapshot.registryPresent,entries:entries)
 }
 private func select(_ id:String,_ generation:String)throws->IdentityPublicEntry{
  guard current() else{throw NativeProtectionError.unavailable};state.lock();defer{state.unlock()}
  guard !retired,phase == .listed,let entry=listed.first(where:{$0.id==id && $0.generation==generation}) else{throw NativeProtectionError.selection};phase = .busy;listed=[];return entry
 }
 private func prepareBinding(_ entry:IdentityPublicEntry)throws{
  guard let bytes=try store.readRegistry() else{throw NativeProtectionError.unavailable};registryRevision=IdentityRegistryModel.sha(bytes)
  binding=try IdentityOperationBinding(store:store,identityID:entry.id,expectedGeneration:entry.generation,operation:.decrypt,context:{[weak self]in self?.context()},policy:{_,value in value.publicCertificateDER != nil && value.certificateFingerprint==entry.fingerprint})
 }
 private func boundCurrent()->Bool{
  guard current(),let binding,binding.isCurrent(),let revision=registryRevision,let bytes=try? store.readRegistry(),IdentityRegistryModel.sha(bytes)==revision,current() else{return false}
  // Public metadata alone must not promise an own readable copy when the
  // previously imported, encrypted private material is missing or tampered.
  if encryption != nil{guard var blob=try? binding.readEncryptedBlob() else{return false};blob.resetBytes(in:blob.startIndex..<blob.endIndex)}
  return binding.isCurrent() && current()
 }
 func protect(identityID:String,generation:String,password:Data?,acknowledge:Bool)throws->NativeEncryptedReceipt{
  guard !Thread.isMainThread,acknowledge,let request=encryption,operation.try() else{throw NativeProtectionError.unavailable};defer{operation.unlock()}
  let selected=try select(identityID,generation);var success=false;defer{if !success{cancel()}}
  try prepareBinding(selected);try policy();guard boundCurrent() else{throw NativeProtectionError.unavailable}
  var entity=request.message.content
  if request.sign{
   guard let password else{throw NativeProtectionError.selection}
   let broker=try NativeComposeSigningBroker(request:request.message,accounts:accounts,store:store,pfxRuntime:pfxRuntime,verifyRuntime:cmsRuntime,requestCurrent:requestCurrent,requestAlive:requestAlive);signBroker=broker
   let available=try broker.read();guard available.entries.contains(where:{$0.id==selected.id && $0.generation==selected.generation && $0.fingerprint==selected.fingerprint}) else{throw NativeProtectionError.selection}
   let result=try broker.sign(identityID:selected.id,generation:selected.generation,password:password,acknowledge:true);signed=result
   let text=result.signed.cmsDER.base64EncodedString();var lines=[String](),index=text.startIndex
   while index<text.endIndex{let end=text.index(index,offsetBy:76,limitedBy:text.endIndex) ?? text.endIndex;lines.append(String(text[index..<end]));index=end}
   entity=Data(("Content-Type: application/pkcs7-mime; smime-type=signed-data\r\nContent-Transfer-Encoding: base64\r\n\r\n"+lines.joined(separator:"\r\n")+"\r\n").utf8)
  }else{guard password==nil else{throw NativeProtectionError.input}}
  // Deduplicate certificate bytes for aliases, never recipients or envelope.
  var seen=Set<String>(),segments=[NativeCmsSegment(role:.content,bytes:entity)]
  for input in request.certificates.inputs where seen.insert(protectionHash(input.certificateDER)).inserted{
   let pem="-----BEGIN CERTIFICATE-----\n"+input.certificateDER.base64EncodedString()+"\n-----END CERTIFICATE-----\n";segments.append(NativeCmsSegment(role:.recipient,bytes:Data(pem.utf8)))
  }
  guard boundCurrent() else{throw NativeProtectionError.unavailable}
  let frame=try NativeCmsFrame(jobID:UUID().uuidString.lowercased(),operation:.encrypt,profile:.aes256,segments:segments)
  let result=try NativeCmsWorkerParent(runtime:cmsRuntime).perform(frame:frame,ownerCurrent:{self.localCurrent() && self.requestAlive()},cancelled:{!self.localCurrent()})
  guard boundCurrent(),case .complete(let cms,let facts)=result,case .encrypted(let bits)=facts,bits==256,let revision=registryRevision else{throw NativeProtectionError.unavailable}
  state.lock();guard !retired else{state.unlock();throw NativeProtectionError.cancelled};phase = .protected;state.unlock();success=true
  return NativeEncryptedReceipt(request:request,cms:cms,entry:selected,principal:principal,registryRevision:revision,owner:self)
 }
 func decrypt(identityID:String,generation:String,password:Data,acknowledge:Bool)throws->NativeDecryptedReceipt{
  guard !Thread.isMainThread,acknowledge,let request=decryption,operation.try() else{throw NativeProtectionError.unavailable};defer{operation.unlock()}
  let selected=try select(identityID,generation);var success=false;defer{if !success{cancel()}}
  try prepareBinding(selected);guard let binding,boundCurrent() else{throw NativeProtectionError.unavailable}
  let job=try NativeIdentityPfxDecryptJob(binding:binding,password:password,cmsDER:request.cmsDER,profile:request.profile,requestCurrent:{self.localCurrent() && self.requestAlive()},cancelled:{!self.localCurrent()})
  var content=try job.perform(pfxRuntime:pfxRuntime);defer{content.resetBytes(in:content.startIndex..<content.endIndex)}
  guard boundCurrent(),let revision=registryRevision else{throw NativeProtectionError.unavailable}
  state.lock();guard !retired else{state.unlock();throw NativeProtectionError.cancelled};cleartext=content;phase = .decrypted;state.unlock();success=true
  return NativeDecryptedReceipt(request:request,entry:selected,principal:principal,registryRevision:revision,owner:self)
 }
 fileprivate func claim()->Bool{
  guard !Thread.isMainThread,operation.try() else{return false};defer{operation.unlock()};state.lock();let allowed=phase == .protected;state.unlock();guard allowed else{return false};guard boundCurrent() else{cancel();return false}
  do{try policy()}catch{cancel();return false}
  guard signed?.claimForDispatch() ?? true,boundCurrent() else{cancel();return false}
  state.lock();defer{state.unlock()};guard !retired,phase == .protected else{return false};phase = .claimed;return true
 }
 fileprivate func dispatchIsCurrent()->Bool{
  guard !Thread.isMainThread,operation.try() else{return false};defer{operation.unlock()};state.lock();let allowed=phase == .claimed;state.unlock();guard allowed,boundCurrent() else{return false};do{try policy();return boundCurrent()}catch{return false}
 }
 fileprivate func claimDisplay()throws->Data{
  guard !Thread.isMainThread,operation.try() else{throw NativeProtectionError.unavailable};defer{operation.unlock()}
  state.lock();let allowed=phase == .decrypted;state.unlock();guard allowed,boundCurrent() else{cancel();throw NativeProtectionError.unavailable}
  state.lock();defer{state.unlock()};guard !retired,phase == .decrypted else{throw NativeProtectionError.consumed};let content=cleartext;cleartext.resetBytes(in:cleartext.startIndex..<cleartext.endIndex);cleartext.removeAll(keepingCapacity:false);phase = .claimed;return content
 }
 fileprivate func displayIsCurrent()->Bool{guard !Thread.isMainThread,decryption != nil,operation.try() else{return false};defer{operation.unlock()};state.lock();let allowed=phase == .claimed;state.unlock();return allowed && boundCurrent()}
 func cancel(){state.lock();retired=true;listed=[];cleartext.resetBytes(in:cleartext.startIndex..<cleartext.endIndex);cleartext.removeAll(keepingCapacity:false);state.unlock()}
}
