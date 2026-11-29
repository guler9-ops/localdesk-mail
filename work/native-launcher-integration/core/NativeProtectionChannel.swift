import Foundation
import CoreFoundation
import CryptoKit

private func protectionExact(_ value:[String:Any],_ keys:[String])->Bool{value.count==keys.count && keys.allSatisfy{value[$0] != nil}}
private func protectionInteger(_ value:Any?)->Int?{guard let n=value as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID() else{return nil};return n.intValue}
private func protectionBoolean(_ value:Any?)->Bool?{guard let n=value as? NSNumber,CFGetTypeID(n)==CFBooleanGetTypeID() else{return nil};return n.boolValue}
private func protectionIsHex(_ value:Any?)->Bool{guard let s=value as? String else{return false};return s.count==64 && s.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}}
enum NativeProtectionApproval {case encrypted(NativeEncryptedReceipt),decrypted(NativeDecryptedReceipt),legacyDecrypted(NativeLegacyReadReceipt)}
private final class NativeProtectionOperation {
 var envelope:[String:Any]
 let encryption:NativeEncryptionRequest?,decryption:NativeDecryptionRequest?,legacyDecryption:NativeLegacyReadRequest?,preview:String
 let condition=NSCondition()
 var cancelled=false,busy=false,claimed=false,challenge:String?,answer:Bool?,approval:NativeProtectionApproval?
 var handlers=[()->Void]()
 let receiptToken=UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")+UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")
 var operationID:String{encryption?.message.operationID ?? decryption?.operationID ?? legacyDecryption!.operationID}
 var revision:String{encryption?.message.revision ?? decryption?.revision ?? legacyDecryption!.revision}
 init(envelope:[String:Any],encryption:NativeEncryptionRequest?=nil,decryption:NativeDecryptionRequest?=nil,legacyDecryption:NativeLegacyReadRequest?=nil,preview:String){self.legacyDecryption=legacyDecryption;self.envelope=envelope;self.encryption=encryption;self.decryption=decryption;self.preview=preview}
 func cancel(){condition.lock();cancelled=true;answer=false;let callbacks=handlers,approved=approval;handlers=[];approval=nil;condition.broadcast();condition.unlock();for callback in callbacks{callback()};switch approved{case .encrypted(let receipt):receipt.finish();case .decrypted(let receipt):receipt.cancel();case .legacyDecrypted(let receipt):receipt.cancel();case nil:break}}
 func attach(_ callback:@escaping()->Void){condition.lock();let immediate=cancelled||handlers.count>=8;if !immediate{handlers.append(callback)};condition.unlock();if immediate{callback()}}
 func locallyAlive()->Bool{condition.lock();defer{condition.unlock()};return !cancelled}
}
final class NativeProtectionOffer:@unchecked Sendable {
 let encryption:NativeEncryptionRequest?,decryption:NativeDecryptionRequest?,legacyDecryption:NativeLegacyReadRequest?,preview:String
 private let query:()->Bool,alive:()->Bool,stop:()->Void,attach:(@escaping()->Void)->Void
 fileprivate init(_ row:NativeProtectionOperation,current:@escaping()->Bool,alive:@escaping()->Bool,cancel:@escaping()->Void,attach:@escaping(@escaping()->Void)->Void){encryption=row.encryption;decryption=row.decryption;legacyDecryption=row.legacyDecryption;preview=row.preview;query=current;self.alive=alive;stop=cancel;self.attach=attach}
 func current()->Bool{query()}
 func locallyAlive()->Bool{alive()}
 func cancel(){stop()}
 func whenCancelled(_ callback:@escaping()->Void){attach(callback)}
}
final class NativeProtectionChannel:@unchecked Sendable {
 private let input:FileHandle,output:FileHandle,state=NSLock()
 private var alive=true,channel:String?,sequence=0,active:NativeProtectionOperation?
 private var completed=[String:String](),completionOrder=[String]()
 private let epoch=UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")+UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")
 private let writes=DispatchQueue(label:"outlook.native.protection.responses")
 private let operations=DispatchGroup()
 private let presenter:(NativeProtectionOffer,@escaping(NativeProtectionApproval?)->Void)->Void
 private var frames:NativeProtectionFrames!
 private let legacyReadRuntime:NativeCmsRuntime?;private var legacyEnabled=false
 init(input:FileHandle,output:FileHandle,legacyReadRuntime:NativeCmsRuntime?=nil,presenter:@escaping(NativeProtectionOffer,@escaping(NativeProtectionApproval?)->Void)->Void)throws{
  guard !Thread.isMainThread else{throw NativeProtectionError.unavailable}
  self.input=input;self.output=output;self.presenter=presenter;self.legacyReadRuntime=legacyReadRuntime
  frames=try NativeProtectionFrames(reader:input.fileDescriptor,writer:output.fileDescriptor,current:{[weak self]in self?.current==true})
 }
 var current:Bool{state.lock();defer{state.unlock()};return alive}
 func retire(){state.lock();alive=false;let row=active;active=nil;state.unlock();row?.cancel()}
 private func owns(_ row:NativeProtectionOperation)->Bool{state.lock();let yes=alive && active===row;state.unlock();return yes && row.locallyAlive()}
 private func remember(_ row:NativeProtectionOperation){state.lock();defer{state.unlock()};if completed[row.receiptToken]==nil{if completionOrder.count>=32{completed.removeValue(forKey:completionOrder.removeFirst())};completionOrder.append(row.receiptToken)};completed[row.receiptToken]=row.operationID+"\0"+row.revision}
 private func response(_ q:[String:Any],_ result:[String:Any],allowed:()->Bool={true})throws{
  try frames.write(["v":1,"domain":"NCE1","channel":q["channel"]!,"epoch":epoch,"kind":"response","id":q["id"]!,"nonce":q["nonce"]!,"seq":q["seq"]!,"result":result],allowed:allowed)
 }
 private func check(_ row:NativeProtectionOperation)->Bool{
  guard !Thread.isMainThread,owns(row) else{return false}
  let challenge=UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")+UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")
  row.condition.lock();guard !row.cancelled,row.challenge==nil else{row.condition.unlock();return false};row.challenge=challenge;row.answer=nil;let q=row.envelope;row.condition.unlock()
  do{try frames.write(["v":1,"domain":"NCE1","channel":q["channel"]!,"epoch":epoch,"kind":"current","id":q["id"]!,"nonce":q["nonce"]!,"challenge":challenge],milliseconds:500)}catch{retire();return false}
  row.condition.lock();let deadline=ProcessInfo.processInfo.systemUptime+0.5;while row.answer==nil && !row.cancelled && ProcessInfo.processInfo.systemUptime<deadline{_=row.condition.wait(until:Date(timeIntervalSinceNow:0.01))};let yes=row.answer==true && !row.cancelled && ProcessInfo.processInfo.systemUptime<deadline;row.challenge=nil;row.answer=nil;row.condition.unlock();return yes && owns(row)
 }
 private func decode(_ payload:[String:Any],_ q:[String:Any],decrypt:Bool,legacy:Bool=false)throws->NativeProtectionOperation{
  func text(_ key:String)throws->String{guard let s=payload[key] as? String else{throw NativeProtectionError.input};return s}
  if legacy {
   guard legacyEnabled,protectionExact(payload,["operationID","revision","pairedOwner","accountID","accountSource","mailbox","originalDigest","viewDigest","cmsDigest","cmsBase64","profile","subject"]),let encoded=payload["cmsBase64"] as? String,encoded.utf8.count<=33_554_432,let cms=Data(base64Encoded:encoded),cms.base64EncodedString()==encoded,let profile=payload["profile"] as? String,["aes-128-cbc","aes-256-cbc"].contains(profile) else{throw NativeProtectionError.input}
   let request=try NativeLegacyReadRequest(operationID:text("operationID"),revision:text("revision"),pairedOwner:text("pairedOwner"),accountID:text("accountID"),accountSource:text("accountSource"),mailbox:text("mailbox"),originalDigest:text("originalDigest"),viewDigest:text("viewDigest"),cmsDER:cms,profile:profile=="aes-128-cbc" ? .aes128:.aes256)
   guard payload["cmsDigest"] as? String==request.cmsDigest,let subject=payload["subject"] as? String,subject.utf8.count<=1996,!subject.contains("\r"),!subject.contains("\n") else{throw NativeProtectionError.input}
   return NativeProtectionOperation(envelope:q,legacyDecryption:request,preview:"Eigenes Konto: \(request.mailbox)\nÄußerer Betreff (unbestätigt): \(subject)\nOriginal SHA-256: \(request.originalDigest)\nHistorisches AES-CBC · KEIN eingebauter Manipulationsnachweis. Ausschließlich passive Textansicht, keine automatischen Aktionen oder Exporte.")
  }
  if decrypt {
   guard protectionExact(payload,["operationID","revision","pairedOwner","accountID","accountSource","mailbox","originalDigest","viewDigest","cmsDigest","cmsBase64","profile","subject"]),let encoded=payload["cmsBase64"] as? String,encoded.utf8.count<=33_554_432,let cms=Data(base64Encoded:encoded),cms.base64EncodedString()==encoded,let profile=payload["profile"] as? String,["aes-128-gcm","aes-256-gcm"].contains(profile) else{throw NativeProtectionError.input}
   let request=try NativeDecryptionRequest(operationID:text("operationID"),revision:text("revision"),pairedOwner:text("pairedOwner"),accountID:text("accountID"),accountSource:text("accountSource"),mailbox:text("mailbox"),originalDigest:text("originalDigest"),viewDigest:text("viewDigest"),cmsDER:cms,profile:profile=="aes-128-gcm" ? .aes128:.aes256)
   guard payload["cmsDigest"] as? String==request.cmsDigest,let subject=payload["subject"] as? String,subject.utf8.count<=1996,!subject.contains("\r"),!subject.contains("\n") else{throw NativeProtectionError.input}
   return NativeProtectionOperation(envelope:q,decryption:request,preview:"Original bewusst entschlüsseln\nEigenes Empfängerkonto: \(request.mailbox)\nÄußerer Betreff (nicht authentifiziert): \(subject)\nOriginal-SHA256: \(request.originalDigest)\nNur diese Anzeige. Das verschlüsselte Original bleibt unverändert. Der Absender wird durch Entschlüsseln allein nicht bestätigt.")
  }
  guard protectionExact(payload,["operationID","revision","pairedOwner","accountID","accountSource","mailbox","draftDigest","mimeDigest","entityDigest","envelopeDigest","contentBase64","envelopeJSON","subject","files","certificatePlanJSON","certificatePlanDigest","sign"]),let encoded=payload["contentBase64"] as? String,encoded.utf8.count<=10_666_668,let content=Data(base64Encoded:encoded),content.base64EncodedString()==encoded,let planString=payload["certificatePlanJSON"] as? String,let planBytes=planString.data(using:.utf8),let sign=protectionBoolean(payload["sign"]) else{throw NativeProtectionError.input}
  let message=try NativeComposeSignRequest(operationID:text("operationID"),revision:text("revision"),pairedOwner:text("pairedOwner"),accountID:text("accountID"),accountSource:text("accountSource"),mailbox:text("mailbox"),draftDigest:text("draftDigest"),mimeDigest:text("mimeDigest"),envelopeDigest:text("envelopeDigest"),entityDigest:text("entityDigest"),content:content)
  let plan=try NativeProtectionCertificatePlan(json:planBytes);guard payload["certificatePlanDigest"] as? String==plan.digest else{throw NativeProtectionError.input}
  let request=try NativeEncryptionRequest(message:message,envelopeJSON:text("envelopeJSON"),certificates:plan,sign:sign)
  let subject=try text("subject");guard subject.utf8.count<=1996,!subject.contains("\r"),!subject.contains("\n"),let files=payload["files"] as? [[String:Any]],files.count<=30 else{throw NativeProtectionError.input}
  let envelope=try NativeProtectionJSON.object(Data(request.envelopeJSON.utf8));var lines=[sign ? "Diese Nachricht signieren und danach verschlüsseln":"Diese Nachricht verschlüsseln (ohne Absendersignatur)","Absender: "+(envelope["sender"] as! String),"Betreff: "+subject]
  for (key,label) in [("to","An"),("cc","Cc"),("bcc","Bcc")]{let addresses=envelope[key] as! [String];if !addresses.isEmpty{lines.append(label+": "+addresses.joined(separator:", "))}}
  for file in files{guard protectionExact(file,["name","size"]),let name=file["name"] as? String,!name.isEmpty,name.utf8.count<=960,!name.contains("\r"),!name.contains("\n"),let size=protectionInteger(file["size"]),size>=0,size<=3_000_000 else{throw NativeProtectionError.input};lines.append("Anlage: \(name) (\(size) Bytes)")}
  lines.append("AES-256-GCM · konfigurierte Empfängerzertifikate und eigene Lesekopie werden geprüft. Onlinewiderruf wird nicht geprüft. Kein unverschlüsselter Ersatzversand.")
  return NativeProtectionOperation(envelope:q,encryption:request,preview:lines.joined(separator:"\n"))
 }
 private func complete(_ row:NativeProtectionOperation,_ approval:NativeProtectionApproval?){
  writes.async{[self]in
   state.lock();let valid=alive && active===row;state.unlock();guard valid else{return}
   if !row.locallyAlive() || approval==nil{row.cancel();remember(row);state.lock();if active===row{active=nil};state.unlock();do{try response(row.envelope,["state":"cancelled"])}catch{retire()};return}
   var result:[String:Any]
   switch approval{
   case .encrypted(let receipt):
    guard let request=row.encryption,receipt.request.message.operationID==request.message.operationID,receipt.request.message.revision==request.message.revision,receipt.request.message.pairedOwner==request.message.pairedOwner,receipt.request.message.accountSource==request.message.accountSource,receipt.request.message.entityDigest==request.message.entityDigest,receipt.request.message.mimeDigest==request.message.mimeDigest,receipt.request.message.envelopeDigest==request.message.envelopeDigest,receipt.request.certificates.digest==request.certificates.digest,receipt.request.sign==request.sign else{row.cancel();retire();return}
    result=["state":"encrypted","operationID":row.operationID,"revision":row.revision,"pairedOwner":request.message.pairedOwner,"mimeDigest":request.message.mimeDigest,"entityDigest":request.message.entityDigest,"envelopeDigest":request.message.envelopeDigest,"certificatePlanDigest":request.certificates.digest,"certificateRevision":request.certificates.revision,"sign":request.sign,"identityID":receipt.identityID,"identityGeneration":receipt.identityGeneration,"fingerprint":receipt.fingerprint,"nativeGeneration":receipt.nativeGeneration,"registryRevision":receipt.registryRevision,"protectionDigest":receipt.protectionDigest,"cms":receipt.cmsDER.base64EncodedString()]
   case .decrypted(let receipt):
    guard let request=row.decryption,receipt.request.operationID==request.operationID,receipt.request.revision==request.revision,receipt.request.pairedOwner==request.pairedOwner,receipt.request.accountSource==request.accountSource,receipt.request.originalDigest==request.originalDigest,receipt.request.viewDigest==request.viewDigest,receipt.request.cmsDigest==request.cmsDigest else{row.cancel();retire();return}
    result=["state":"decrypted","operationID":row.operationID,"revision":row.revision,"pairedOwner":request.pairedOwner,"originalDigest":request.originalDigest,"viewDigest":request.viewDigest,"cmsDigest":request.cmsDigest,"identityID":receipt.identityID,"identityGeneration":receipt.identityGeneration,"fingerprint":receipt.fingerprint,"nativeGeneration":receipt.nativeGeneration,"registryRevision":receipt.registryRevision]
   case .legacyDecrypted(let receipt):
    guard let request=row.legacyDecryption,receipt.request.operationID==request.operationID,receipt.request.revision==request.revision,receipt.request.pairedOwner==request.pairedOwner,receipt.request.accountID==request.accountID,receipt.request.accountSource==request.accountSource,receipt.request.originalDigest==request.originalDigest,receipt.request.viewDigest==request.viewDigest,receipt.request.cmsDigest==request.cmsDigest,receipt.request.profile==request.profile else{row.cancel();retire();return}
    result=["state":"legacy-decrypted","operationID":row.operationID,"revision":row.revision,"pairedOwner":request.pairedOwner,"originalDigest":request.originalDigest,"viewDigest":request.viewDigest,"cmsDigest":request.cmsDigest,"identityID":receipt.identityID,"identityGeneration":receipt.identityGeneration,"fingerprint":receipt.fingerprint,"nativeGeneration":receipt.nativeGeneration,"registryRevision":receipt.registryRevision,"integrity":"not-provided","legacyReadOnly":true,"profile":request.profile == .aes128 ? "aes-128-cbc":"aes-256-cbc"]
   case nil:
    row.cancel();remember(row);state.lock();if active===row{active=nil};state.unlock();do{try response(row.envelope,["state":"cancelled"])}catch{retire()};return
   }
   result["receiptToken"]=row.receiptToken
   row.condition.lock();row.approval=approval;row.condition.unlock()
   do{try response(row.envelope,result,allowed:{self.owns(row)})}catch{retire()}
  }
 }
 private func accept(_ q:[String:Any])throws{
  guard protectionInteger(q["v"])==1,q["domain"] as? String=="NCE1",let ch=q["channel"] as? String,UUID(uuidString:ch) != nil,let kind=q["kind"] as? String,let id=q["id"] as? String,UUID(uuidString:id) != nil,protectionIsHex(q["nonce"]) else{throw NativeProtectionError.input}
  if kind=="current-reply"||kind=="cancel"{
   let keys=kind=="cancel" ? ["v","domain","channel","epoch","kind","id","nonce"]:["v","domain","channel","epoch","kind","id","nonce","challenge","current"]
   state.lock();let row=active;state.unlock();guard protectionExact(q,keys),ch==channel,q["epoch"] as? String==epoch,let row,row.envelope["id"] as? String==id,row.envelope["nonce"] as? String==q["nonce"] as? String else{throw NativeProtectionError.input}
   if kind=="cancel"{row.cancel();remember(row);state.lock();active=nil;state.unlock();writes.async{[self]in do{try response(row.envelope,["state":"cancelled"])}catch{retire()}};return}
   row.condition.lock();defer{row.condition.unlock()};guard protectionIsHex(q["challenge"]),row.challenge==q["challenge"] as? String,row.answer==nil,let yes=protectionBoolean(q["current"]) else{throw NativeProtectionError.input};row.answer=yes;row.condition.broadcast();return
  }
  guard protectionExact(q,["v","domain","channel","epoch","kind","id","nonce","seq","method","payload"]),kind=="request",let seq=protectionInteger(q["seq"]),seq==sequence+1,let method=q["method"] as? String,let payload=q["payload"] as? [String:Any] else{throw NativeProtectionError.input}
  if channel==nil{
   let wantsLegacy=protectionExact(payload,["purpose","legacyReadOnly"])&&protectionBoolean(payload["legacyReadOnly"])==true
   guard method=="hello",q["epoch"] as? String=="",(protectionExact(payload,["purpose"])||wantsLegacy),payload["purpose"] as? String=="manual-smime-protection" else{throw NativeProtectionError.input}
   channel=ch;sequence=seq;var result:[String:Any]=["purpose":"manual-smime-protection","epoch":epoch]
   if wantsLegacy{if let runtime=legacyReadRuntime,(try? runtime.preflight(ownerCurrent:{self.current},cancelled:{!self.current})) != nil{legacyEnabled=true};result["legacyReadOnly"]=legacyEnabled}
   try response(q,result);return
  }
  guard ch==channel,q["epoch"] as? String==epoch,["protect","unlock","unlock-legacy","claim","current-grant","claim-display","current-display","finish","cancel-receipt"].contains(method) else{throw NativeProtectionError.input}
  if method=="protect"||method=="unlock"||method=="unlock-legacy"{
   state.lock();let busy=active != nil;state.unlock();guard !busy else{throw NativeProtectionError.consumed}
   let row=try decode(payload,q,decrypt:method=="unlock",legacy:method=="unlock-legacy");sequence=seq;state.lock();active=row;state.unlock()
   DispatchQueue.global().asyncAfter(deadline:.now()+300){[weak self,weak row]in guard let self,let row,self.owns(row) else{return};self.retire()}
   let offer=NativeProtectionOffer(row,current:{[weak self]in self?.check(row) ?? false},alive:{[weak self]in self?.owns(row) ?? false},cancel:{row.cancel()},attach:{row.attach($0)})
   presenter(offer,{[weak self]in self?.complete(row,$0)});return
  }
  if method=="finish"||method=="cancel-receipt"{
   guard protectionExact(payload,["operationID","revision","receiptToken"]),let operationID=payload["operationID"] as? String,let revision=payload["revision"] as? String,let token=payload["receiptToken"] as? String else{throw NativeProtectionError.input}
   state.lock();let row=active,done=completed[token]==operationID+"\0"+revision;state.unlock()
   if let row,row.operationID==operationID,row.revision==revision,row.receiptToken==token{row.cancel();remember(row);state.lock();if active===row{active=nil};state.unlock()}
   else if !done{throw NativeProtectionError.input}
   sequence=seq;try response(q,["state":method=="finish" ? "finished":"cancelled"]);return
  }
  state.lock();let row=active;state.unlock()
  guard let row,protectionExact(payload,["operationID","revision","receiptToken"]),payload["operationID"] as? String==row.operationID,payload["revision"] as? String==row.revision,payload["receiptToken"] as? String==row.receiptToken else{throw NativeProtectionError.input}
  sequence=seq
  row.condition.lock();guard !row.busy,!row.cancelled,let approval=row.approval else{row.condition.unlock();throw NativeProtectionError.consumed};row.busy=true;row.envelope=q;row.condition.unlock()
  operations.enter();DispatchQueue.global(qos:.userInitiated).async{[self]in
   defer{operations.leave()}
   var result:[String:Any]=["state":"unavailable","operationID":row.operationID,"revision":row.revision]
   switch (method,approval){
   case ("claim",.encrypted(let receipt)):
    row.condition.lock();let notClaimed = !row.claimed;row.condition.unlock();if notClaimed && receipt.claimForDispatch(){row.condition.lock();row.claimed=true;row.condition.unlock();result["state"]="authorized"}
   case ("current-grant",.encrypted(let receipt)):
    row.condition.lock();let claimed=row.claimed;row.condition.unlock();if claimed && receipt.dispatchIsCurrent(){result["state"]="current"}
   case ("claim-display",.decrypted(let receipt)):
    do{var content=try receipt.consumeForDisplay();defer{content.resetBytes(in:content.startIndex..<content.endIndex)};guard check(row),receipt.displayIsCurrent() else{throw NativeProtectionError.cancelled};result["state"]="display";result["contentBase64"]=content.base64EncodedString();result["contentDigest"]=SHA256.hash(data:content).map{String(format:"%02x",$0)}.joined();row.condition.lock();row.claimed=true;row.condition.unlock()}catch{}
   case ("current-display",.decrypted(let receipt)):
    row.condition.lock();let claimed=row.claimed;row.condition.unlock();if claimed && receipt.displayIsCurrent(){result["state"]="current"}
   case ("claim-display",.legacyDecrypted(let receipt)):
    do{var content=try receipt.consumeForDisplay();defer{content.resetBytes(in:content.startIndex..<content.endIndex)};guard check(row),receipt.displayIsCurrent() else{throw NativeProtectionError.cancelled};result["state"]="legacy-display";result["contentBase64"]=content.base64EncodedString();result["contentDigest"]=SHA256.hash(data:content).map{String(format:"%02x",$0)}.joined();result["integrity"]="not-provided";result["legacyReadOnly"]=true;row.condition.lock();row.claimed=true;row.condition.unlock()}catch{}
   case ("current-display",.legacyDecrypted(let receipt)):
    row.condition.lock();let claimed=row.claimed;row.condition.unlock();if claimed&&receipt.displayIsCurrent(){result["state"]="current"}
   default:break
   }
   let final=result
   writes.async{[self]in
    guard owns(row) else{return}
    do{try response(q,final,allowed:{self.owns(row)})}catch{retire();return}
    row.condition.lock();row.busy=false;row.condition.unlock()
    if final["state"] as? String=="unavailable"{row.cancel();remember(row);state.lock();if active===row{active=nil};state.unlock()}
   }
  }
 }
 func run()throws{guard !Thread.isMainThread else{throw NativeProtectionError.unavailable};defer{retire();frames.closing{try? input.close();try? output.close()}};while current{guard let q=try frames.next() else{return};try accept(q)}}
 // Claim/current checks may spawn a bounded public PKIX worker. Retiring the
 // lane first cancels it; do not report the response lane drained before its
 // actual worker return/reap. Presenter/controller work has its separate drain.
 func drainResponses(_ complete:@escaping @Sendable ()->Void){operations.notify(queue:writes){[self]in writes.async(execute:complete)}}
}
