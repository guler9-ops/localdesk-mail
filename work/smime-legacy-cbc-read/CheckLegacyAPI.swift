import Foundation
import Darwin
@main struct CheckLegacyAPI {
 enum OwnReadFailure:Error {case eof(String,Double),timeout(String,Double),io(String,Int32)}
 static func line(_ handle:FileHandle,phase:String="ready",seconds:Double=90)throws->String{
  let fd=handle.fileDescriptor;_=fcntl(fd,F_SETFL,fcntl(fd,F_GETFL)|O_NONBLOCK);let started=ProcessInfo.processInfo.systemUptime,end=started+seconds;var bytes=[UInt8]()
  while ProcessInfo.processInfo.systemUptime<end{var descriptor=pollfd(fd:fd,events:Int16(POLLIN),revents:0);if poll(&descriptor,1,20)<=0{continue};var b:UInt8=0;let n=read(fd,&b,1);if n==0{throw OwnReadFailure.eof(phase,ProcessInfo.processInfo.systemUptime-started)};if n<0{if errno==EAGAIN||errno==EINTR{continue};throw OwnReadFailure.io(phase,errno)};if b==10{fputs("Own observation \(phase) elapsed \(ProcessInfo.processInfo.systemUptime-started)s\n",stderr);return String(decoding:bytes,as:UTF8.self)};bytes.append(b);guard bytes.count<4096 else{throw NativeProtectionError.input}};throw OwnReadFailure.timeout(phase,ProcessInfo.processInfo.systemUptime-started)
 }
 static func run()throws{
  let args=CommandLine.arguments,directory=URL(fileURLWithPath:args[3]),storeDirectory=directory.appendingPathComponent("identities")
  try FileManager.default.createDirectory(at:storeDirectory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700]);let store=try PrivateIdentityBlobStore(existingPrivateDirectory:storeDirectory),password=try Data(contentsOf:directory.appendingPathComponent("password.bin"))
  let process=try NativeIdentityServerProcess.launch(executable:args[1],arguments:[args[2],directory.path],directory:URL(fileURLWithPath:args[2]).deletingLastPathComponent().path,environment:["PATH":"/usr/bin:/bin","LC_ALL":"C"],admitted:{true},lanes:.niaStorageSigningAndProtection,exited:{_ in})
  defer{process.terminate();precondition(process.waitForExit(timeout:.now()+10));let error=process.standardError.readDataToEndOfFile();if !error.isEmpty{fputs(String(decoding:error,as:UTF8.self),stderr)}}
  var fixtureAccounts:NativeIdentityAccounts?
  let channelDone=DispatchGroup(),jobs=DispatchGroup()
  let protection=try NativeProtectionChannel(input:process.protectionOutput!,output:process.protectionInput!,legacyReadRuntime:NativeLegacyFixturePins.actual,presenter:{offer,complete in
   jobs.enter();DispatchQueue.global(qos:.userInitiated).async{defer{jobs.leave()};do{
    if let request=offer.legacyDecryption{
     let choiceURL=directory.appendingPathComponent("native-choice.txt"),choice=(try? String(contentsOf:choiceURL,encoding:.utf8)) ?? "normal"
     if choice=="wait"{try Data("waiting".utf8).write(to:directory.appendingPathComponent("native-waiting"));let end=ProcessInfo.processInfo.systemUptime+8;while offer.locallyAlive() && ProcessInfo.processInfo.systemUptime<end && !FileManager.default.fileExists(atPath:directory.appendingPathComponent("native-release").path){Thread.sleep(forTimeInterval:0.01)};guard offer.locallyAlive() else{complete(nil);return}}
     var ownLeaseClock:Double=0
     let legacy=try NativeLegacyReadBroker(request:request,accounts:fixtureAccounts!,store:store,runtime:NativeLegacyFixturePins.actual,requestCurrent:{offer.current()},requestAlive:{offer.locallyAlive()},clock:{choice=="expired-lease" ? ownLeaseClock:ProcessInfo.processInfo.systemUptime});offer.whenCancelled{legacy.cancel()};let entries=try legacy.read().entries;guard entries.count==1,let selected=entries.first else{throw NativeLegacyDecryptError.unavailable};if choice=="expired-lease"{ownLeaseClock=301}
     let receipt=try legacy.decrypt(identityID:selected.id,generation:selected.generation,password:choice=="wrong-password" ? Data("wrong".utf8):password,acknowledge:true,acknowledgeUnauthenticated:true)
     if choice=="revoke-before-claim"{guard let h=try fixtureAccounts!.open(accountId:request.accountID) else{throw NativeLegacyDecryptError.unavailable};defer{fixtureAccounts!.release(h)};let context:()->IdentityImportContext?={guard let current=fixtureAccounts!.current(h) else{return nil};return IdentityImportContext(owner:current.owner,accountSource:current.accountSource,mailbox:current.mailbox,generation:current.generation)};let revoker=IdentityImportCoordinator(store:store,context:context),plan=try revoker.prepareRevocation(identityID:selected.id,expectedGeneration:selected.generation);_=try revoker.confirm(id:plan.id,planDigest:plan.planDigest,acknowledge:true);try Data("revoked-before-claim".utf8).write(to:directory.appendingPathComponent("native-revoked"))}
     complete(.legacyDecrypted(receipt));return
    }
    let broker=try NativeProtectionBroker(encryption:offer.encryption,decryption:offer.decryption,accounts:fixtureAccounts!,store:store,pfxRuntime:NativePfxProbePins.actual,cmsRuntime:NativeCmsPinnedRuntimes.actual,policyRuntime:NativeRecipientFixturePins.actual,requestCurrent:{offer.current()},requestAlive:{offer.locallyAlive()});offer.whenCancelled{broker.cancel()}
    let rows=try broker.read().entries;guard rows.count==1,let selected=rows.first else{throw NativeProtectionError.selection}
    if offer.encryption != nil{complete(.encrypted(try broker.protect(identityID:selected.id,generation:selected.generation,password:offer.encryption!.sign ? password:nil,acknowledge:true)))}else{complete(.decrypted(try broker.decrypt(identityID:selected.id,generation:selected.generation,password:password,acknowledge:true)))}
   }catch{fputs("Own full API native protection failed: \(error)\n",stderr);complete(nil)}}
  })
  let signing=try NativeSigningChannel(input:process.signingOutput!,output:process.signingInput!,presenter:{offer,complete in
   jobs.enter();DispatchQueue.global(qos:.userInitiated).async{defer{jobs.leave()};do{
    let broker=try NativeComposeSigningBroker(request:offer.request,accounts:fixtureAccounts!,store:store,pfxRuntime:NativePfxProbePins.actual,verifyRuntime:NativeCmsPinnedRuntimes.actual,requestCurrent:{offer.current()},requestAlive:{offer.locallyAlive()});offer.whenCancelled{broker.cancel()};let rows=try broker.read().entries;guard rows.count==1,let selected=rows.first else{throw NativeProtectionError.selection};complete(try broker.sign(identityID:selected.id,generation:selected.generation,password:password,acknowledge:true))
   }catch{fputs("Own full API native signature failed: \(error)\n",stderr);complete(nil)}}
  })
  for work in [{try protection.run()},{try signing.run()}]{channelDone.enter();DispatchQueue.global().async{defer{channelDone.leave()};do{try work()}catch{fputs("Own full API private channel retired\n",stderr)}}}
  defer{protection.retire();signing.retire();precondition(channelDone.wait(timeout:.now()+10) == .success);precondition(jobs.wait(timeout:.now()+10) == .success)}
  let ready=try line(process.standardOutput);precondition(ready=="OWN_NIA_READY")
  let accounts=try NativeIdentityAccounts(responseFD:process.identityOutput.fileDescriptor,requestFD:process.identityInput.fileDescriptor,owner:String(repeating:"a",count:64),cancelled:{false});defer{accounts.invalidate()};try accounts.establish();fixtureAccounts=accounts
  let account=try accounts.list().first!,handle=try accounts.open(accountId:account.accountId)!;defer{accounts.release(handle)}
  let context:()->IdentityImportContext?={guard let current=accounts.current(handle) else{return nil};return IdentityImportContext(owner:current.owner,accountSource:current.accountSource,mailbox:current.mailbox,generation:current.generation)}
  let session=try NativePfxIdentityImportSession(parent:NativePfxWorkerParent(runtime:NativePfxProbePins.actual),store:store,encryptedBlob:Data(contentsOf:directory.appendingPathComponent("sender.pfx")),context:context),rows=try session.inspect(password:password);precondition(rows.count==1 && rows[0].timeStatus=="expired" && rows[0].decryptAllowed && !rows[0].signAllowed);fputs("Own real SCM2 facts expired/decryptAllowed/signDenied\n",stderr);let preview=try session.prepareSelection(fingerprint:rows[0].fingerprint,password:password);_=try session.confirm(id:preview.commit.id,planDigest:preview.commit.planDigest,acknowledge:true)
  let protected=try line(process.standardOutput);precondition(protected=="OWN_PROTECTION_READY");try process.standardInput.write(contentsOf:Data("go\n".utf8))
  // Observation of multiple complete manual flows, not a private RPC deadline.
  // The overall test remains bounded by main's existing 300-second deadline.
  let command=try line(process.standardOutput,phase:"revoke-request",seconds:240);precondition(command=="OWN_REVOKE_EXPIRED")
  let status=try IdentityPublicStatus(store:store,context:context).read();if status.entries.isEmpty{precondition(FileManager.default.fileExists(atPath:directory.appendingPathComponent("native-revoked").path))}else{precondition(status.entries.count==1);let revoker=IdentityImportCoordinator(store:store,context:context),revoke=try revoker.prepareRevocation(identityID:status.entries[0].id,expectedGeneration:status.entries[0].generation);_=try revoker.confirm(id:revoke.id,planDigest:revoke.planDigest,acknowledge:true)}
  let afterRevoke=try IdentityPublicStatus(store:store,context:context).read();precondition(afterRevoke.entries.isEmpty)
  try process.standardInput.write(contentsOf:Data("revoked\n".utf8))
  let report=try line(process.standardOutput,phase:"full-report",seconds:240);precondition(report.hasPrefix("PASS actual original Composer + exact-IDB Originalreader"));fputs(report+"\n",stderr);precondition(process.waitForExit(timeout:.now()+10));print("PASS actual Original Composer/Reader + full API + native NCE1/NSC1/NIA and own Node0/reap")
 }
 static func main(){let done=DispatchSemaphore(value:0);DispatchQueue.global().async{do{try run()}catch{fputs("Own full protection API fixture failed: \(error)\n",stderr);exit(1)};done.signal()};precondition(done.wait(timeout:.now()+300) == .success)}
}
