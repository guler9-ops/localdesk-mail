import Foundation
import CoreFoundation
private func signExact(_ value:[String:Any],_ keys:[String])->Bool{value.count==keys.count && keys.allSatisfy{value[$0] != nil}}
private func signHex(_ value:Any?)->Bool{guard let s=value as? String else{return false};return s.count==64 && s.allSatisfy{"0123456789abcdef".contains($0)}}
private func signInteger(_ value:Any?)->Int?{guard let number=value as? NSNumber,CFGetTypeID(number) != CFBooleanGetTypeID() else{return nil};return number.intValue}
private func signBoolean(_ value:Any?)->Bool?{guard let number=value as? NSNumber,CFGetTypeID(number)==CFBooleanGetTypeID() else{return nil};return number.boolValue}
private func signMailbox(_ value:String)->Bool{value.utf8.count<=254 && value.range(of:#"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"#,options:.regularExpression) != nil}
private final class NativeSignOperation {
 var envelope:[String:Any];let request:NativeComposeSignRequest,preview:String
 let condition=NSCondition();var cancelled=false,finished=false,challenge:String?,answer:Bool?
 var onCancel=[()->Void]()
 var receipt:NativeComposeSignedReceipt?
 init(envelope:[String:Any],request:NativeComposeSignRequest,preview:String){self.envelope=envelope;self.request=request;self.preview=preview}
 func cancel(){condition.lock();cancelled=true;answer=false;let handlers=onCancel;onCancel=[];condition.broadcast();condition.unlock();for handler in handlers{handler()}}
 func attach(_ handler:@escaping()->Void){condition.lock();let run=cancelled||onCancel.count>=8;if !run{onCancel.append(handler)};condition.unlock();if run{handler()}}
}
// Immutable request/preview; callbacks enter only NSLock/NSCondition-protected
// channel state. No AppKit objects are carried to the worker.
final class NativeSigningOffer:@unchecked Sendable {
 let request:NativeComposeSignRequest,preview:String
 private let currentQuery:()->Bool,aliveQuery:()->Bool,cancelQuery:()->Void,attachQuery:(@escaping()->Void)->Void
 fileprivate init(request:NativeComposeSignRequest,preview:String,current:@escaping()->Bool,alive:@escaping()->Bool,cancel:@escaping()->Void,attach:@escaping(@escaping()->Void)->Void){self.request=request;self.preview=preview;currentQuery=current;aliveQuery=alive;cancelQuery=cancel;attachQuery=attach}
 func current()->Bool{currentQuery()}
 // Local cancellation only; never a replacement for NIA/registry or the full
 // private source proof at sign/return/dispatch boundaries.
 func locallyAlive()->Bool{aliveQuery()}
 func cancel(){cancelQuery()}
 func whenCancelled(_ handler:@escaping()->Void){attachQuery(handler)}
}
// Native owner supplies the offer presenter. A JSON message may request a
// preview; it cannot construct the explicit native identity/password approval.
final class NativeSigningChannel:@unchecked Sendable {
 private let input:FileHandle,output:FileHandle,state=NSLock()
 private var alive=true,channel:String?,sequence=0,active:NativeSignOperation?
 private let epoch=UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()+UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()
 private let presenter:(NativeSigningOffer,@escaping(NativeComposeSignedReceipt?)->Void)->Void
 private let writes=DispatchQueue(label:"outlook.signing.responses")
 private var frames:NativeSigningFrames!
 init(input:FileHandle,output:FileHandle,presenter:@escaping(NativeSigningOffer,@escaping(NativeComposeSignedReceipt?)->Void)->Void)throws{
  guard !Thread.isMainThread else{throw SigningChannelFailure("main","Signing channel must start off main")};self.input=input;self.output=output;self.presenter=presenter
  frames=try NativeSigningFrames(reader:input.fileDescriptor,writer:output.fileDescriptor,current:{[weak self]in self?.current ?? false})
 }
 var current:Bool{state.lock();defer{state.unlock()};return alive}
 func retire(){state.lock();alive=false;let row=active;active=nil;state.unlock();row?.cancel()}
 private func response(_ q:[String:Any],_ result:[String:Any])throws{
  try frames.write(["v":1,"domain":"NSC1","channel":q["channel"]!,"epoch":epoch,"kind":"response","id":q["id"]!,"nonce":q["nonce"]!,"seq":q["seq"]!,"result":result])
 }
 private func check(_ row:NativeSignOperation)->Bool{
  guard !Thread.isMainThread,current else{return false};let challenge=UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()+UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()
  row.condition.lock();guard !row.cancelled,!row.finished,row.challenge==nil else{row.condition.unlock();return false};row.challenge=challenge;row.answer=nil;row.condition.unlock()
  do{try frames.write(["v":1,"domain":"NSC1","channel":row.envelope["channel"]!,"epoch":epoch,"kind":"current","id":row.envelope["id"]!,"nonce":row.envelope["nonce"]!,"challenge":challenge],milliseconds:500)}catch{row.cancel();return false}
  let end=ProcessInfo.processInfo.systemUptime+0.5;row.condition.lock();defer{row.challenge=nil;row.answer=nil;row.condition.unlock()}
  while row.answer==nil && !row.cancelled && ProcessInfo.processInfo.systemUptime<end{_ = row.condition.wait(until:Date(timeIntervalSinceNow:0.01))}
  return !row.cancelled && row.answer==true && ProcessInfo.processInfo.systemUptime<end
 }
 private func decode(_ payload:[String:Any],_ q:[String:Any])throws->NativeSignOperation{
  let fields=["operationID","revision","pairedOwner","accountID","accountSource","mailbox","draftDigest","mimeDigest","envelopeDigest","entityDigest","contentBase64","subject","envelopeJSON","files"]
  guard signExact(payload,fields),let contentText=payload["contentBase64"] as? String,let content=Data(base64Encoded:contentText),content.base64EncodedString()==contentText,let envelopeText=payload["envelopeJSON"] as? String,let envelopeBytes=envelopeText.data(using:.utf8),composeSignHash(envelopeBytes)==payload["envelopeDigest"] as? String,let subject=payload["subject"] as? String,subject.count<=998,!subject.contains("\r"),!subject.contains("\n"),let files=payload["files"] as? [[String:Any]],files.count<=30 else{throw SigningChannelFailure("input","Invalid native sign request")}
  func text(_ key:String)throws->String{guard let value=payload[key] as? String else{throw SigningChannelFailure("input","Missing binding field")};return value}
  let request=try NativeComposeSignRequest(operationID:text("operationID"),revision:text("revision"),pairedOwner:text("pairedOwner"),accountID:text("accountID"),accountSource:text("accountSource"),mailbox:text("mailbox"),draftDigest:text("draftDigest"),mimeDigest:text("mimeDigest"),envelopeDigest:text("envelopeDigest"),entityDigest:text("entityDigest"),content:content)
  let envelope=try NativeSigningJSON.object(envelopeBytes);guard signExact(envelope,["sender","to","cc","bcc"]),let sender=envelope["sender"] as? String,signMailbox(sender),sender.lowercased()==request.mailbox else{throw SigningChannelFailure("envelope","Prepared sender mismatch")}
  var count=0,lines=["Absender: "+sender]
  for (key,label) in [("to","An"),("cc","Cc"),("bcc","Bcc")]{guard let addresses=envelope[key] as? [String],addresses.count<=50,addresses.allSatisfy(signMailbox) else{throw SigningChannelFailure("envelope","Invalid recipients")};count+=addresses.count;if !addresses.isEmpty{lines.append(label+": "+addresses.joined(separator:", "))}}
  guard count>0 else{throw SigningChannelFailure("envelope","No recipients")};lines.append("Betreff: "+subject)
  for file in files{guard signExact(file,["name","size"]),let name=file["name"] as? String,!name.isEmpty,name.count<=240,!name.contains("\n"),!name.contains("\r"),let size=signInteger(file["size"]),size>=0,size<=3_000_000 else{throw SigningChannelFailure("attachment","Invalid attachment preview")};lines.append("Anlage: \(name) (\(size) Bytes)")}
  lines.append("Diese genaue Nachricht wird signiert. Die sichtbaren Kopfzeilen werden nicht von der Inhalts-Signatur geschützt.")
  return NativeSignOperation(envelope:q,request:request,preview:lines.joined(separator:"\n"))
 }
 private func complete(_ row:NativeSignOperation,_ receipt:NativeComposeSignedReceipt?){
  writes.async{[self]in
   state.lock();let valid=alive && active===row;state.unlock();guard valid else{return}
   row.condition.lock();let cancelled=row.cancelled;row.receipt=receipt;row.condition.broadcast();row.condition.unlock()
   do{
    guard !cancelled,let receipt=receipt,receipt.request.operationID==row.request.operationID,receipt.request.revision==row.request.revision,receipt.request.entityDigest==row.request.entityDigest else{state.lock();active=nil;state.unlock();row.cancel();try response(row.envelope,["state":"cancelled"]);return}
    try response(row.envelope,["state":"signed","operationID":receipt.request.operationID,"revision":receipt.request.revision,"pairedOwner":receipt.request.pairedOwner,"mimeDigest":receipt.request.mimeDigest,"entityDigest":receipt.request.entityDigest,"envelopeDigest":receipt.request.envelopeDigest,"identityID":receipt.identityID,"identityGeneration":receipt.identityGeneration,"fingerprint":receipt.fingerprint,"nativeGeneration":receipt.nativeGeneration,"registryRevision":receipt.registryRevision,"cms":receipt.signed.cmsDER.base64EncodedString()])
   }catch{retire()}
  }
 }
 private func accept(_ q:[String:Any])throws{
  guard signInteger(q["v"])==1,q["domain"] as? String=="NSC1",let ch=q["channel"] as? String,UUID(uuidString:ch) != nil,let kind=q["kind"] as? String,let id=q["id"] as? String,UUID(uuidString:id) != nil,signHex(q["nonce"]) else{throw SigningChannelFailure("protocol","Exact signing envelope required")}
  if kind=="current-reply" || kind=="cancel"{
   let keys=kind=="cancel" ? ["v","domain","channel","epoch","kind","id","nonce"]:["v","domain","channel","epoch","kind","id","nonce","challenge","current"]
   state.lock();let row=active;state.unlock();guard signExact(q,keys),ch==channel,q["epoch"] as? String==epoch,let row=row,row.envelope["id"] as? String==id,row.envelope["nonce"] as? String==q["nonce"] as? String else{throw SigningChannelFailure("protocol","Stale signing callback")}
   if kind=="cancel"{row.cancel();state.lock();active=nil;state.unlock();writes.async{[self]in do{try response(row.envelope,["state":"cancelled"])}catch{retire()}};return};row.condition.lock();defer{row.condition.unlock()};guard signHex(q["challenge"]),row.challenge==q["challenge"] as? String,row.answer==nil,let current=signBoolean(q["current"]) else{throw SigningChannelFailure("protocol","Stale current challenge")};row.answer=current;row.condition.broadcast();return
  }
  guard signExact(q,["v","domain","channel","epoch","kind","id","nonce","seq","method","payload"]),kind=="request",let seq=signInteger(q["seq"]),seq==sequence+1,let method=q["method"] as? String,let payload=q["payload"] as? [String:Any] else{throw SigningChannelFailure("protocol","Invalid signing request")}
  if channel==nil{guard method=="hello",q["epoch"] as? String=="",signExact(payload,["purpose"]),payload["purpose"] as? String=="manual-smime-signing" else{throw SigningChannelFailure("purpose","Signing-purpose handshake required")};channel=ch;sequence=seq;try response(q,["purpose":"manual-smime-signing","epoch":epoch]);return}
  guard ch==channel,q["epoch"] as? String==epoch,["sign","claim","cancel-receipt"].contains(method) else{throw SigningChannelFailure("protocol","Wrong signing incarnation")}
  if method=="cancel-receipt"{
   state.lock();let row=active;state.unlock();guard let row=row,signExact(payload,["operationID","revision"]),payload["operationID"] as? String==row.request.operationID,payload["revision"] as? String==row.request.revision else{throw SigningChannelFailure("claim","Wrong signing receipt")};sequence=seq;row.cancel();state.lock();active=nil;state.unlock();try response(q,["state":"cancelled"]);return
  }
  if method=="claim"{
   state.lock();let row=active;state.unlock();guard let row=row,signExact(payload,["operationID","revision"]),payload["operationID"] as? String==row.request.operationID,payload["revision"] as? String==row.request.revision else{throw SigningChannelFailure("claim","Wrong signing receipt")}
   row.condition.lock();let receipt=row.receipt;row.envelope=q;row.condition.unlock();guard let receipt=receipt else{throw SigningChannelFailure("claim","Receipt not complete")};sequence=seq
   DispatchQueue.global(qos:.userInitiated).async{[self]in let approved=receipt.claimForDispatch();writes.async{[self]in state.lock();if active===row{active=nil};state.unlock();row.cancel();do{try response(q,["state":approved ? "authorized":"unavailable","operationID":row.request.operationID,"revision":row.request.revision])}catch{retire()}}};return
  }
  state.lock();let busy=active != nil;state.unlock();guard !busy else{throw SigningChannelFailure("busy","Only one native signing approval at a time")}
  let row=try decode(payload,q);sequence=seq;state.lock();active=row;state.unlock()
  DispatchQueue.global().asyncAfter(deadline:.now()+300){[weak self,weak row]in guard let self=self,let row=row else{return};self.state.lock();let expired=self.alive && self.active===row;if expired{self.active=nil};self.state.unlock();guard expired else{return};row.condition.lock();let hasReceipt=row.receipt != nil;row.condition.unlock();row.cancel();self.writes.async{do{if hasReceipt{try self.frames.write(["v":1,"domain":"NSC1","channel":q["channel"]!,"epoch":self.epoch,"kind":"expired","operationID":row.request.operationID,"revision":row.request.revision])}else{try self.response(q,["state":"cancelled"])}}catch{self.retire()}}}
  let offer=NativeSigningOffer(request:row.request,preview:row.preview,current:{[weak self]in self?.check(row) ?? false},alive:{[weak self]in guard self?.current==true else{return false};row.condition.lock();defer{row.condition.unlock()};return !row.cancelled && !row.finished},cancel:{row.cancel()},attach:{row.attach($0)})
  presenter(offer,{[weak self]in self?.complete(row,$0)})
 }
 func run()throws{
  guard !Thread.isMainThread else{throw SigningChannelFailure("main","Off-main signing read loop required")}
  defer{retire();frames.closing{try? input.close();try? output.close()}}
  while current{guard let q=try frames.next() else{return};try accept(q)}
 }
 func drainResponses(_ complete:@escaping @Sendable ()->Void){writes.async(execute:complete)}
}
