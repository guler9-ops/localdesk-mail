import Foundation
import CryptoKit
import Darwin
@main struct CheckProtectionChannel {
 static func line(_ handle:FileHandle)throws->String{
  let fd=handle.fileDescriptor;_=fcntl(fd,F_SETFL,fcntl(fd,F_GETFL)|O_NONBLOCK);let end=ProcessInfo.processInfo.systemUptime+60;var bytes=[UInt8]()
  while ProcessInfo.processInfo.systemUptime<end{var descriptor=pollfd(fd:fd,events:Int16(POLLIN),revents:0);if poll(&descriptor,1,20)<=0{continue};var b:UInt8=0;let n=read(fd,&b,1);if n==0{throw NativeProtectionError.unavailable};if n<0{if errno==EAGAIN||errno==EINTR{continue};throw NativeProtectionError.unavailable};if b==10{return String(decoding:bytes,as:UTF8.self)};bytes.append(b);guard bytes.count<4096 else{throw NativeProtectionError.input}};throw NativeProtectionError.unavailable
 }
 static func run()throws{
  let args=CommandLine.arguments,directory=URL(fileURLWithPath:args[3]),storeDirectory=directory.appendingPathComponent("identities")
  try FileManager.default.createDirectory(at:storeDirectory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700]);let store=try PrivateIdentityBlobStore(existingPrivateDirectory:storeDirectory),password=try Data(contentsOf:directory.appendingPathComponent("password.bin"))
  let process=try NativeIdentityServerProcess.launch(executable:args[1],arguments:[args[2],directory.path],directory:URL(fileURLWithPath:args[2]).deletingLastPathComponent().path,environment:["PATH":"/usr/bin:/bin","LC_ALL":"C"],admitted:{true},lanes:.niaStorageSigningAndProtection,exited:{_ in})
  defer{process.terminate();precondition(process.waitForExit(timeout:.now()+10));let error=process.standardError.readDataToEndOfFile();if !error.isEmpty{fputs(String(decoding:error,as:UTF8.self),stderr)}}
  var fixtureAccounts:NativeIdentityAccounts?
  let channelDone=DispatchSemaphore(value:0),jobs=DispatchGroup()
  let channel=try NativeProtectionChannel(input:process.protectionOutput!,output:process.protectionInput!,presenter:{offer,complete in
   jobs.enter();DispatchQueue.global(qos:.userInitiated).async{defer{jobs.leave()};do{
    let broker=try NativeProtectionBroker(encryption:offer.encryption,decryption:offer.decryption,accounts:fixtureAccounts!,store:store,pfxRuntime:NativePfxProbePins.actual,cmsRuntime:NativeCmsPinnedRuntimes.actual,policyRuntime:NativeRecipientFixturePins.actual,requestCurrent:{offer.current()},requestAlive:{offer.locallyAlive()});offer.whenCancelled{broker.cancel()}
    let rows=try broker.read().entries;guard rows.count==1,let selected=rows.first else{throw NativeProtectionError.selection}
    if offer.encryption != nil{complete(.encrypted(try broker.protect(identityID:selected.id,generation:selected.generation,password:offer.encryption!.sign ? password:nil,acknowledge:true)))}
    else{complete(.decrypted(try broker.decrypt(identityID:selected.id,generation:selected.generation,password:password,acknowledge:true)))}
   }catch{fputs("Own NCE1 native presenter failed: \(error)\n",stderr);complete(nil)}}
  })
  DispatchQueue.global().async{defer{channelDone.signal()};do{try channel.run()}catch{fputs("Own NCE1 channel failed: \(error)\n",stderr)}}
  defer{channel.retire();precondition(channelDone.wait(timeout:.now()+10) == .success);precondition(jobs.wait(timeout:.now()+10) == .success)}
  let ready=try line(process.standardOutput);precondition(ready=="OWN_NIA_READY")
  let accounts=try NativeIdentityAccounts(responseFD:process.identityOutput.fileDescriptor,requestFD:process.identityInput.fileDescriptor,owner:String(repeating:"a",count:64),cancelled:{false});defer{accounts.invalidate()};try accounts.establish();fixtureAccounts=accounts
  let account=try accounts.list().first!,handle=try accounts.open(accountId:account.accountId)!;defer{accounts.release(handle)}
  let context:()->IdentityImportContext?={guard let current=accounts.current(handle) else{return nil};return IdentityImportContext(owner:current.owner,accountSource:current.accountSource,mailbox:current.mailbox,generation:current.generation)}
  let session=try NativePfxIdentityImportSession(parent:NativePfxWorkerParent(runtime:NativePfxProbePins.actual),store:store,encryptedBlob:Data(contentsOf:directory.appendingPathComponent("sender.pfx")),context:context)
  let rows=try session.inspect(password:password);precondition(rows.count==1);let preview=try session.prepareSelection(fingerprint:rows[0].fingerprint,password:password);_=try session.confirm(id:preview.commit.id,planDigest:preview.commit.planDigest,acknowledge:true)
  let protected=try line(process.standardOutput);precondition(protected=="OWN_PROTECTION_READY");try process.standardInput.write(contentsOf:Data("go\n".utf8))
  let report=try line(process.standardOutput);precondition(report.hasPrefix("PASS actual eightFD/NCE1"));fputs(report+"\n",stderr);precondition(process.waitForExit(timeout:.now()+10));print("PASS actual NCE1/normal Manager/native import+workers and own Node0/reap")
 }
 static func main(){let done=DispatchSemaphore(value:0);DispatchQueue.global().async{do{try run()}catch{fputs("Own protection channel fixture failed: \(error)\n",stderr);exit(1)};done.signal()};precondition(done.wait(timeout:.now()+240) == .success)}
}
