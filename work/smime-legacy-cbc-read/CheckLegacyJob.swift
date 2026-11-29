import Foundation
import CryptoKit
import Darwin
@main struct CheckLegacyJob {
 static func line(_ file:FileHandle)throws->String{let fd=file.fileDescriptor;_=fcntl(fd,F_SETFL,fcntl(fd,F_GETFL)|O_NONBLOCK);let end=ProcessInfo.processInfo.systemUptime+60;var b=[UInt8]();while ProcessInfo.processInfo.systemUptime<end{var p=pollfd(fd:fd,events:Int16(POLLIN),revents:0);if poll(&p,1,10)<=0{continue};var x:UInt8=0;let n=read(fd,&x,1);if n==0{throw NativeLegacyDecryptError.unavailable};if n<0{if errno==EAGAIN||errno==EINTR{continue};throw NativeLegacyDecryptError.unavailable};if x==10{return String(decoding:b,as:UTF8.self)};b.append(x);guard b.count<4096 else{throw NativeLegacyDecryptError.unavailable}};throw NativeLegacyDecryptError.unavailable}
 static func run()throws{
  let a=CommandLine.arguments,d=URL(fileURLWithPath:a[3]),storeDir=d.appendingPathComponent("store");try FileManager.default.createDirectory(at:storeDir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700]);let store=try PrivateIdentityBlobStore(existingPrivateDirectory:storeDir)
  let child=try NativeIdentityServerProcess.launch(executable:a[1],arguments:[a[2]],directory:URL(fileURLWithPath:a[2]).deletingLastPathComponent().path,environment:["PATH":"/usr/bin:/bin","LC_ALL":"C"],admitted:{true},exited:{_ in})
  defer{child.terminate();precondition(child.waitForExit(timeout:.now()+10))};let ready=try line(child.standardOutput);precondition(ready=="OWN_NIA_READY")
  let accounts=try NativeIdentityAccounts(responseFD:child.identityOutput.fileDescriptor,requestFD:child.identityInput.fileDescriptor,owner:String(repeating:"a",count:64),cancelled:{false});defer{accounts.invalidate()};try accounts.establish();let account=try accounts.list().first!,handle=try accounts.open(accountId:account.accountId)!;defer{accounts.release(handle)}
  let context:()->IdentityImportContext?={guard let c=accounts.current(handle) else{return nil};return IdentityImportContext(owner:c.owner,accountSource:c.accountSource,mailbox:c.mailbox,generation:c.generation)}
  let password=try Data(contentsOf:d.appendingPathComponent("password.bin")),pfx=try Data(contentsOf:d.appendingPathComponent("sender.pfx")),session=try NativePfxIdentityImportSession(parent:NativePfxWorkerParent(runtime:NativePfxProbePins.actual),store:store,encryptedBlob:pfx,context:context)
  fputs("Own phase inspect-import\n",stderr);let inspected=try session.inspect(password:password);precondition(inspected.count==1 && inspected[0].timeStatus=="expired" && inspected[0].decryptAllowed && !inspected[0].signAllowed);let plan=try session.prepareSelection(fingerprint:inspected[0].fingerprint,password:password);_=try session.confirm(id:plan.commit.id,planDigest:plan.commit.planDigest,acknowledge:true)
  let entry=try IdentityPublicStatus(store:store,context:context).read().entries[0]
  func job(_ file:String,_ profile:NativeLegacyPfxProfile,_ secret:Data?=nil)throws->NativeLegacyDecryptJob{let binding=try IdentityOperationBinding(store:store,identityID:entry.id,expectedGeneration:entry.generation,operation:.decrypt,context:context,policy:{_,row in row.publicCertificateDER != nil});return try NativeLegacyDecryptJob(binding:binding,password:secret ?? password,cmsDER:Data(contentsOf:d.appendingPathComponent(file)),profile:profile,requestCurrent:{true},cancelled:{false})}
  let clear=try Data(contentsOf:d.appendingPathComponent("content.mime")),changed=try Data(contentsOf:d.appendingPathComponent("content-mutated.mime"))
  for (bits,profile) in [(128,NativeLegacyPfxProfile.aes128),(256,.aes256)]{
   fputs("Own phase CBC\(bits) valid\n",stderr);let single=try job("cbc\(bits).cms",profile),opened=try single.perform(runtime:NativeLegacyFixturePins.actual);precondition(opened.content==clear && opened.integrity=="not-provided" && opened.cipherBits==bits)
   do{_=try single.perform(runtime:NativeLegacyFixturePins.actual);preconditionFailure("Legacy job replay")}catch{}
   fputs("Own phase CBC\(bits) valid-padding mutation\n",stderr);let forged=try job("cbc\(bits)-valid-padding.cms",profile).perform(runtime:NativeLegacyFixturePins.actual);precondition(forged.content==changed && forged.content != clear && forged.integrity=="not-provided")
   for file in ["cbc\(bits)-bad-padding.cms","cbc\(bits)-wrong-recipient.cms","gcm.cms"]{do{_=try job(file,profile).perform(runtime:NativeLegacyFixturePins.actual);preconditionFailure("Invalid/foreign/GCM returned plaintext")}catch{}}
   do{_=try job("cbc\(bits).cms",profile,Data("wrong-password".utf8)).perform(runtime:NativeLegacyFixturePins.actual);preconditionFailure("Wrong password")}catch{}
  }
  let beforeRevocation=try job("cbc128.cms",.aes128),coordinator=IdentityImportCoordinator(store:store,context:context),removal=try coordinator.prepareRevocation(identityID:entry.id,expectedGeneration:entry.generation);_=try coordinator.confirm(id:removal.id,planDigest:removal.planDigest,acknowledge:true)
  do{_=try beforeRevocation.perform(runtime:NativeLegacyFixturePins.actual);preconditionFailure("Revoked binding released plaintext")}catch{}
  try child.standardInput.write(contentsOf:Data("finish\n".utf8));let finished=try line(child.standardOutput);precondition(finished=="OWN_FINISHED");precondition(child.waitForExit(timeout:.now()+10));print("PASS actual bound LDC1 CBC128/256: expired own PFX, valid-padding manipulation explicitly unauthenticated, bad-padding/wrongrecipient/password/GCM/registryrevoke/replay denied; owned NIA Node reaped")
 }
 static func main(){let done=DispatchSemaphore(value:0);DispatchQueue.global().async{do{try run()}catch{fputs("Own legacy primitive failed: \(error)\n",stderr);exit(1)};done.signal()};precondition(done.wait(timeout:.now()+300) == .success)}
}
