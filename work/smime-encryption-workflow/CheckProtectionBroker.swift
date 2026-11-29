import Foundation
import CryptoKit
import Darwin
private func ownHash(_ d:Data)->String{SHA256.hash(data:d).map{String(format:"%02x",$0)}.joined()}
@main struct CheckProtectionBroker {
 static func line(_ handle:FileHandle)throws->String{
  let fd=handle.fileDescriptor;_=fcntl(fd,F_SETFL,fcntl(fd,F_GETFL)|O_NONBLOCK);let end=ProcessInfo.processInfo.systemUptime+60;var bytes=[UInt8]()
  while ProcessInfo.processInfo.systemUptime<end{var descriptor=pollfd(fd:fd,events:Int16(POLLIN),revents:0);if poll(&descriptor,1,20)<=0{continue};var byte:UInt8=0;let count=read(fd,&byte,1);if count==0{throw NativeProtectionError.unavailable};if count<0{if errno==EAGAIN||errno==EINTR{continue};throw NativeProtectionError.unavailable};if byte==10{return String(decoding:bytes,as:UTF8.self)};bytes.append(byte);guard bytes.count<4096 else{throw NativeProtectionError.input}}
  throw NativeProtectionError.unavailable
 }
 static func run()throws{
  let args=CommandLine.arguments,directory=URL(fileURLWithPath:args[3]),fm=FileManager.default,storeDirectory=directory.appendingPathComponent("identities")
  try fm.createDirectory(at:storeDirectory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700]);let store=try PrivateIdentityBlobStore(existingPrivateDirectory:storeDirectory)
  let process=try NativeIdentityServerProcess.launch(executable:args[1],arguments:[args[2]],directory:URL(fileURLWithPath:args[2]).deletingLastPathComponent().path,environment:["PATH":"/usr/bin:/bin","LC_ALL":"C"],admitted:{true},lanes:.niaOnly,exited:{_ in})
  defer{process.terminate();precondition(process.waitForExit(timeout:.now()+10));let errors=process.standardError.readDataToEndOfFile();if !errors.isEmpty{fputs(String(decoding:errors,as:UTF8.self),stderr)}}
  let ready=try line(process.standardOutput);precondition(ready=="OWN_NIA_READY")
  let accounts=try NativeIdentityAccounts(responseFD:process.identityOutput.fileDescriptor,requestFD:process.identityInput.fileDescriptor,owner:String(repeating:"a",count:64),cancelled:{false});defer{accounts.invalidate()};try accounts.establish()
  let account=try accounts.list().first!,handle=try accounts.open(accountId:account.accountId)!;defer{accounts.release(handle)}
  let context:()->IdentityImportContext?={guard let value=accounts.current(handle) else{return nil};return IdentityImportContext(owner:value.owner,accountSource:value.accountSource,mailbox:value.mailbox,generation:value.generation)}
  let password=try Data(contentsOf:directory.appendingPathComponent("password.bin")),senderDER=try Data(contentsOf:directory.appendingPathComponent("sender.der")),rootDER=try Data(contentsOf:directory.appendingPathComponent("root.der")),peerDER=try Data(contentsOf:directory.appendingPathComponent("recipient.der"))
  for name in ["sender","wrong"]{
   let pfx=try Data(contentsOf:directory.appendingPathComponent(name+".pfx")),session=try NativePfxIdentityImportSession(parent:NativePfxWorkerParent(runtime:NativePfxProbePins.actual),store:store,encryptedBlob:pfx,context:context)
   let entries=try session.inspect(password:password);guard let identity=entries.first(where:{$0.fingerprint==ownHash(try! Data(contentsOf:directory.appendingPathComponent(name+".der")))}) else{throw NativeProtectionError.selection}
   let selection=try session.prepareSelection(fingerprint:identity.fingerprint,password:password);_=try session.confirm(id:selection.commit.id,planDigest:selection.commit.planDigest,acknowledge:true)
  }
  let publicEntries=try IdentityPublicStatus(store:store,context:context).read().entries,sender=publicEntries.first(where:{$0.fingerprint==ownHash(senderDER)})!,wrong=publicEntries.first(where:{$0.fingerprint != ownHash(senderDER)})!
  let planJSON=try JSONSerialization.data(withJSONObject:["revision":String(repeating:"c",count:64),"anchors":[rootDER.base64EncodedString()],"intermediates":[],"recipients":[["mailbox":"sender@example.invalid","certificateBase64":senderDER.base64EncodedString()],["mailbox":"recipient@example.invalid","certificateBase64":peerDER.base64EncodedString()]]],options:[.sortedKeys])
  let plan=try NativeProtectionCertificatePlan(json:planJSON),content=Data("Content-Type: text/plain; charset=utf-8\r\n\r\nOwn exact plaintext äöü\r\n".utf8)
  let envelopeJSON=String(data:try JSONSerialization.data(withJSONObject:["sender":"Sender@example.invalid","to":[],"cc":[],"bcc":["recipient@example.invalid"]],options:[.sortedKeys]),encoding:.utf8)!
  func encryption(_ sign:Bool)throws->NativeEncryptionRequest{
   let request=try NativeComposeSignRequest(operationID:UUID().uuidString.lowercased().replacingOccurrences(of:"-",with:"")+String(repeating:"d",count:32),revision:String(repeating:"e",count:64),pairedOwner:String(repeating:"b",count:64),accountID:account.accountId,accountSource:account.accountSource,mailbox:account.mailbox,draftDigest:String(repeating:"f",count:64),mimeDigest:ownHash(content),envelopeDigest:ownHash(Data(envelopeJSON.utf8)),entityDigest:ownHash(content),content:content)
   return try NativeEncryptionRequest(message:request,envelopeJSON:envelopeJSON,certificates:plan,sign:sign)
  }
  func broker(_ encryption:NativeEncryptionRequest?=nil,_ decryption:NativeDecryptionRequest?=nil)throws->NativeProtectionBroker{try NativeProtectionBroker(encryption:encryption,decryption:decryption,accounts:accounts,store:store,pfxRuntime:NativePfxProbePins.actual,cmsRuntime:NativeCmsPinnedRuntimes.actual,policyRuntime:NativeRecipientFixturePins.actual,requestCurrent:{true},requestAlive:{true})}
  func decryptRequest(_ cms:Data)throws->NativeDecryptionRequest{try NativeDecryptionRequest(operationID:String(repeating:"1",count:64),revision:String(repeating:"2",count:64),pairedOwner:String(repeating:"b",count:64),accountID:account.accountId,accountSource:account.accountSource,mailbox:account.mailbox,originalDigest:ownHash(cms),viewDigest:String(repeating:"3",count:64),cmsDER:cms)}
  var originalCipher=Data()
  for sign in [false,true]{
   let protector=try broker(encryption(sign)),eligible=try protector.read();precondition(eligible.entries.count==1 && eligible.entries[0].id==sender.id)
   let receipt=try protector.protect(identityID:sender.id,generation:sender.generation,password:sign ? password:nil,acknowledge:true);precondition(receipt.claimForDispatch());precondition(!receipt.claimForDispatch());precondition(receipt.dispatchIsCurrent());receipt.finish();precondition(!receipt.dispatchIsCurrent());originalCipher=receipt.cmsDER
   let reader=try broker(nil,decryptRequest(receipt.cmsDER));_=try reader.read();let opened=try reader.decrypt(identityID:sender.id,generation:sender.generation,password:password,acknowledge:true);let clear=try opened.consumeForDisplay()
   do{_=try opened.consumeForDisplay();preconditionFailure("Plaintext replay")}catch{}
   if !sign{precondition(clear==content)}else{
    guard let text=String(data:clear,encoding:.utf8),let separator=text.range(of:"\r\n\r\n"),let cms=Data(base64Encoded:String(text[separator.upperBound...]).replacingOccurrences(of:"\r\n",with:"")) else{throw NativeProtectionError.input}
    let frame=try NativeCmsFrame(jobID:UUID().uuidString.lowercased(),operation:.verify,profile:.opaque,segments:[NativeCmsSegment(role:.der,bytes:cms)])
    let checked=try NativeCmsWorkerParent(runtime:NativeCmsPinnedRuntimes.actual).perform(frame:frame,ownerCurrent:{true},cancelled:{false});guard case .complete(let exact,let facts)=checked,case .verified(_,let fingerprint)=facts,exact==content,fingerprint==sender.fingerprint else{throw NativeProtectionError.unavailable}
   }
  }
  // Wrong but independently imported own key, real GCM tamper, local cancellation
  // and actual NIA reconnect must each withhold plaintext/dispatch rights.
  let wrongReader=try broker(nil,decryptRequest(originalCipher));_=try wrongReader.read()
  do{_=try wrongReader.decrypt(identityID:wrong.id,generation:wrong.generation,password:password,acknowledge:true);preconditionFailure("Wrong recipient decrypted")}catch{}
  // A private display lease must remain revocable after its one plaintext claim,
  // including while a later nested-signature verification is still running.
  let leasedReader=try broker(nil,decryptRequest(originalCipher));_=try leasedReader.read()
  let leasedReceipt=try leasedReader.decrypt(identityID:sender.id,generation:sender.generation,password:password,acknowledge:true)
  _=try leasedReceipt.consumeForDisplay();precondition(leasedReceipt.displayIsCurrent())
  let revoker=IdentityImportCoordinator(store:store,context:context)
  let removal=try revoker.prepareRevocation(identityID:wrong.id,expectedGeneration:wrong.generation)
  _=try revoker.confirm(id:removal.id,planDigest:removal.planDigest,acknowledge:true)
  precondition(!leasedReceipt.displayIsCurrent());leasedReader.cancel()
  var tampered=originalCipher;tampered[tampered.count-1]^=1;let badReader=try broker(nil,decryptRequest(tampered));_=try badReader.read()
  do{_=try badReader.decrypt(identityID:sender.id,generation:sender.generation,password:password,acknowledge:true);preconditionFailure("Tampered GCM decrypted")}catch{}
  let cancelled=try broker(nil,decryptRequest(originalCipher));_=try cancelled.read();let cancelledReceipt=try cancelled.decrypt(identityID:sender.id,generation:sender.generation,password:password,acknowledge:true);cancelled.cancel()
  do{_=try cancelledReceipt.consumeForDisplay();preconditionFailure("Cancelled plaintext publication")}catch{}
  let stale=try broker(encryption(false));_=try stale.read();let staleReceipt=try stale.protect(identityID:sender.id,generation:sender.generation,password:nil,acknowledge:true)
  try process.standardInput.write(contentsOf:Data("reconnect\n".utf8));let reconnected=try line(process.standardOutput);precondition(reconnected=="OWN_RECONNECTED");precondition(!staleReceipt.claimForDispatch())
  try process.standardInput.write(contentsOf:Data("finish\n".utf8));let finished=try line(process.standardOutput);precondition(finished=="OWN_FINISHED");precondition(process.waitForExit(timeout:.now()+10))
  print("PASS actual NIA/imported own PFX → native PKIX/selfrecipient → encrypt + sign-then-encrypt → bound native decrypt; wrongkey/tamper/cancel/reconnect/one-shot; own Node reaped")
 }
 static func main(){let done=DispatchSemaphore(value:0);DispatchQueue.global().async{do{try run()}catch{fputs("Own protection broker fixture failed: \(error)\n",stderr);exit(1)};done.signal()};precondition(done.wait(timeout:.now()+240) == .success)}
}
