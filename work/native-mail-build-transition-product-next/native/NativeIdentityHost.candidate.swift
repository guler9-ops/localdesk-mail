import Foundation
import Darwin
import Security
import CryptoKit

enum NativeIdentityHostError:Error {case unavailable,mainThread,package}

// Pins are supplied by compiled native host code, never a browser/ENV/sidecar
// trust declaration. This verifies selected package bytes, not a global HostSeal
// or protection against every same-user ancestor replacement/spawn race.
struct NativeIdentityLaunchSpecification {
 let resources:URL
 let architecture:String
 let nodeSHA256:String
 let files:[String:String]
 let signing:Bool
 let storage:Bool
 let protection:Bool
 let legacyRead:Bool
 let mailProfileBuildId:String?
 // Optional compiled policy only; nil preserves the previous host contract.
 let mailProfileReviewedBuildIds:[String]?
 var mailProfile:Bool{mailProfileBuildId != nil}
 init(resources:URL,architecture:String,nodeSHA256:String,files:[String:String],signing:Bool=false,storage:Bool=false,protection:Bool=false,legacyRead:Bool=false,mailProfileBuildId:String?=nil,mailProfileReviewedBuildIds:[String]?=nil){self.resources=resources;self.architecture=architecture;self.nodeSHA256=nodeSHA256;self.files=files;self.signing=signing;self.storage=storage;self.protection=protection;self.legacyRead=legacyRead;self.mailProfileBuildId=mailProfileBuildId;self.mailProfileReviewedBuildIds=mailProfileReviewedBuildIds}
 var node:String{resources.appendingPathComponent("runtime/\(architecture)/node").path}
 var entry:String{resources.appendingPathComponent(mailProfile ? "Outlook-Native-MailProfile.mjs":protection ? "Outlook-Native-Protection.mjs":signing ? "Outlook-Native-Signing.mjs":"Outlook-Native.mjs").path}
 func admitted(current:()->Bool)->Bool{
  guard !Thread.isMainThread,current(),["arm64","x86_64"].contains(architecture),
        resources.isFileURL,resources.path.hasPrefix("/"),files.count>0,files.count<=512,
        ["Outlook-Native.mjs","Outlook-API.mjs","Outlook-Mail.mjs","NativeIdentityBootstrap.mjs",
         "NativeIdentityAccountAuthority.mjs","NativeIdentityAccountChannel.mjs","NativeIdentityFDs.mjs",
         "native/\(architecture)/nia-fd-seal.node"].allSatisfy({files[$0] != nil}) else{return false}
  if mailProfileReviewedBuildIds != nil && !mailProfile{return false}
  if signing && !["Outlook-Native-Signing.mjs","NativeSigningFDs.mjs","NativeSigningBootstrap.mjs","NativeSigningClient.mjs","SigningJSON.mjs","private-native/\(architecture)/private-signing-lanes.node","SMIMEVerify/worker-entry.mjs","SMIMEVerify/build/\(architecture)/cms-worker.node"].allSatisfy({files[$0] != nil}){return false}
  if storage && !["NativeStorageBootstrap.mjs","NativeStorageChannel.mjs","NativeStorageOwner.mjs","MailStorageApp.mjs","Outlook-Storage-Inspector"].allSatisfy({files[$0] != nil}){return false}
  guard !legacyRead || protection else{return false}
  if protection && !NativeProtectionHostResources.complete(self){return false}
  if mailProfile && !NativeMailProfileHostResources.complete(self){return false}
  var expected=files;expected["runtime/\(architecture)/node"]=nodeSHA256
  for (relative,hash) in expected.sorted(by:{$0.key<$1.key}){
   let parts=relative.split(separator:"/",omittingEmptySubsequences:false)
   guard !parts.isEmpty,parts.allSatisfy({!$0.isEmpty && $0 != "." && $0 != ".." && $0.utf8.allSatisfy{(48...57).contains($0)||(65...90).contains($0)||(97...122).contains($0)||[45,46,95].contains($0)}}),
         Self.check(resources.appendingPathComponent(relative).path,sha:hash,
          executable:relative.hasSuffix("/node")||["Outlook-Schluesselbund","Outlook-Storage-Inspector"].contains(relative),current:current) else{return false}
  }
  return current()
 }
 private static func check(_ path:String,sha:String,executable:Bool,current:()->Bool)->Bool{
  guard sha.count==64,sha.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),!path.utf8.contains(0) else{return false}
  let fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK)
  guard fd>=0 else{return false};defer{close(fd)}
  var before=stat(),after=stat(),named=stat()
  guard fstat(fd,&before)==0,before.st_mode&S_IFMT==S_IFREG,before.st_nlink==1,
        before.st_uid==getuid()||before.st_uid==0,before.st_mode&0o022==0,
        before.st_size>0,before.st_size<=200*1024*1024,
        !executable||before.st_mode&0o111 != 0,let resolved=realpath(path,nil) else{return false}
  let canonical=String(cString:resolved);free(resolved);guard canonical==path else{return false}
  var digest=SHA256(),bytes=[UInt8](repeating:0,count:131072),total=0
  while current(){
   let n=read(fd,&bytes,bytes.count)
   if n<0{if errno==EINTR{continue};return false};if n==0{break}
   total+=n;guard total<=200*1024*1024 else{return false};digest.update(data:Data(bytes.prefix(n)))
  }
  func same(_ a:stat,_ b:stat)->Bool{
   a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_gid==b.st_gid && a.st_nlink==b.st_nlink && a.st_size==b.st_size && a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec && a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec
  }
  return current() && fstat(fd,&after)==0 && lstat(path,&named)==0 && same(before,after) && same(before,named) && total==Int(before.st_size) && digest.finalize().map{String(format:"%02x",$0)}.joined()==sha
 }
}

// Purpose-only private responder starts before the API import can wait for hello.
// No offer is approved here; its presenter still needs the actual native UI.
private final class NativeHostSigningLane {
 private let channel:NativeSigningChannel
 private let finished=DispatchGroup()
 init(input:FileHandle,output:FileHandle,presenter:@escaping(NativeSigningOffer,@escaping(NativeComposeSignedReceipt?)->Void)->Void,ended:@escaping()->Void)throws{
  channel=try NativeSigningChannel(input:input,output:output,presenter:presenter)
  finished.enter()
  DispatchQueue.global(qos:.userInitiated).async{[self] in defer{finished.leave()};do{try channel.run()}catch{};ended()}
 }
 func retire(){channel.retire()}
 func whenDrained(_ completion:@escaping @Sendable ()->Void){finished.notify(queue:.global(qos:.utility)){[self] in channel.drainResponses(completion)}}
}

// Separate NCE1 responder; protocol availability never approves an offer.
private final class NativeHostProtectionLane {
 private let channel:NativeProtectionChannel
 private let finished=DispatchGroup()
 init(input:FileHandle,output:FileHandle,legacyRuntime:NativeCmsRuntime?,presenter:@escaping(NativeProtectionOffer,@escaping(NativeProtectionApproval?)->Void)->Void,ended:@escaping()->Void)throws{
  channel=try NativeProtectionChannel(input:input,output:output,legacyReadRuntime:legacyRuntime,presenter:presenter)
  finished.enter()
  DispatchQueue.global(qos:.userInitiated).async{[self]in defer{finished.leave()};do{try channel.run()}catch{};ended()}
 }
 func retire(){channel.retire()}
 func whenDrained(_ completion:@escaping @Sendable ()->Void){finished.notify(queue:.global(qos:.utility)){[self]in channel.drainResponses(completion)}}
}

private final class NativeIdentityHostLifetime {
 private let lock=NSLock()
 private var retired=false,started=false,ready=false
 private weak var client:NativeIdentityAccounts?
 private var signingLane:NativeHostSigningLane?
 private var protectionLane:NativeHostProtectionLane?
 private var storageService:NativeStorageHostService?
 private var mailProfileControl:NativeMailApiOwnerControl?
 private let cancelled:()->Bool
 init(cancelled:@escaping()->Bool){self.cancelled=cancelled}
 // This predicate is native local generation/cancellation state, never IPC.
 var current:Bool{lock.lock();let active = !retired;lock.unlock();return active && !cancelled()}
 func bind(_ value:NativeIdentityAccounts)->Bool{
  lock.lock();let accepted = !retired;if accepted{client=value};lock.unlock()
  if !accepted{value.invalidate()};return accepted
 }
 func bindSigning(_ lane:NativeHostSigningLane)->Bool{
  lock.lock();let accepted = !retired && signingLane==nil;if accepted{signingLane=lane};lock.unlock();if !accepted{lane.retire()};return accepted
 }
 func bindProtection(_ lane:NativeHostProtectionLane)->Bool{
  lock.lock();let accepted = !retired && protectionLane==nil;if accepted{protectionLane=lane};lock.unlock();if !accepted{lane.retire()};return accepted
 }
 func whenProtectionDrained(_ completion:@escaping @Sendable ()->Void){lock.lock();let lane=protectionLane;lock.unlock();if let lane{lane.whenDrained(completion)}else{DispatchQueue.global(qos:.utility).async(execute:completion)}}
 func bindStorage(_ value:NativeStorageHostService)->Bool{lock.lock();let accepted = !retired && storageService==nil;if accepted{storageService=value};lock.unlock();if !accepted{value.retire()};return accepted}
 func retireStorage(){lock.lock();let value=storageService;lock.unlock();value?.retire()}
 func whenStorageDrained(_ completion:@escaping @Sendable ()->Void){lock.lock();let value=storageService;lock.unlock();if let value=value{value.whenDrained(completion)}else{DispatchQueue.global(qos:.utility).async(execute:completion)}}
 func whenSigningDrained(_ completion:@escaping @Sendable ()->Void){lock.lock();let lane=signingLane;lock.unlock();if let lane=lane{lane.whenDrained(completion)}else{DispatchQueue.global(qos:.utility).async(execute:completion)}}
 func bindMailProfile(_ value:NativeMailApiOwnerControl)->Bool{lock.lock();let accepted = !retired && mailProfileControl==nil;if accepted{mailProfileControl=value};lock.unlock();if !accepted{value.retire()};return accepted}
 var mailProfileIfCurrent:NativeMailApiOwnerControl?{lock.lock();let value = !retired && ready ? mailProfileControl:nil;lock.unlock();return !cancelled() ? value:nil}
 func beginEstablish()->Bool{guard current else{return false};lock.lock();defer{lock.unlock()};guard !retired,!started else{return false};started=true;return true}
 func completeEstablish()->Bool{guard current else{return false};lock.lock();defer{lock.unlock()};guard !retired else{return false};ready=true;return true}
 var established:Bool{lock.lock();let yes = !retired && ready;lock.unlock();return yes && !cancelled()}
 // Report the first retirement atomically. A normal owner shutdown already
 // retired the lane; its reader finishing must not cut short the API EOF drain.
 @discardableResult func retire()->Bool{lock.lock();let first = !retired;retired=true;ready=false;let value=client,lane=signingLane,protection=protectionLane,mail=mailProfileControl;lock.unlock();lane?.retire();protection?.retire();mail?.retire();value?.invalidate();return first}
}

// Owns native parent lifetime and the actual account client. All package hashing
// and establishment run off-main. A stdout readiness hint may schedule hello;
// it never grants account authority. Only the actual NIA reply completes it.
// Immutable handle ownership; public state is guarded by the process, NIA
// IO/state locks and native lifetime lock. Establishment remains off-main.
final class NativeIdentityHost: @unchecked Sendable {
 let process:NativeIdentityServerProcess
 private let client:NativeIdentityAccounts
 private let lifetime:NativeIdentityHostLifetime
 private init(process:NativeIdentityServerProcess,client:NativeIdentityAccounts,lifetime:NativeIdentityHostLifetime){
  self.process=process;self.client=client;self.lifetime=lifetime
 }
 static func launch(specification:NativeIdentityLaunchSpecification,environment:[String:String],cancelled:@escaping()->Bool,signingPresenter:((NativeSigningOffer,@escaping(NativeComposeSignedReceipt?)->Void)->Void)?=nil,observedSigningDrain:((@escaping(@escaping @Sendable ()->Void)->Void)->Void)?=nil,storageService:NativeStorageHostService?=nil,observedStorageDrain:((@escaping(@escaping @Sendable ()->Void)->Void)->Void)?=nil,protectionPresenter:((NativeProtectionOffer,@escaping(NativeProtectionApproval?)->Void)->Void)?=nil,observedProtectionDrain:((@escaping(@escaping @Sendable ()->Void)->Void)->Void)?=nil,observed:@escaping(NativeIdentityServerProcess)->Void={_ in},exited:@escaping(Int32)->Void)throws->NativeIdentityHost{
  guard !Thread.isMainThread else{throw NativeIdentityHostError.mainThread}
  if let service=storageService{observedStorageDrain?({completion in service.whenDrained(completion)})}
  guard (!specification.mailProfile || (specification.storage && specification.signing && specification.protection && NativeMailProfileHostResources.complete(specification))) && (!specification.signing || signingPresenter != nil) && (storageService==nil || specification.storage) && (!specification.protection || (specification.signing && protectionPresenter != nil && NativeProtectionHostResources.complete(specification))) && (!specification.legacyRead || specification.protection) else{storageService?.retire();throw NativeIdentityHostError.package}
  let lifetime=NativeIdentityHostLifetime(cancelled:cancelled)
  if let service=storageService{guard lifetime.bindStorage(service) else{throw NativeIdentityHostError.unavailable}}
  let server:NativeIdentityServerProcess
  do{server=try NativeIdentityServerProcess.launch(executable:specification.node,arguments:[specification.entry],
   directory:specification.resources.path,environment:environment,
   admitted:{specification.admitted(current:{lifetime.current})},lanes:specification.mailProfile ? .niaStorageSigningProtectionAndMailProfile:specification.protection ? .niaStorageSigningAndProtection:specification.signing ? .niaStorageAndSigning:(specification.storage ? .niaAndStorage:.niaOnly),observed:observed,exited:{raw in lifetime.retire();lifetime.retireStorage();exited(raw)})
  }catch{lifetime.retire();lifetime.retireStorage();throw error}
  do{
   if let service=storageService{
    guard let input=server.storageOutput,let output=server.storageInput else{throw NativeIdentityHostError.package}
    try service.attach(input:input,output:output)
   }else if specification.storage{try? server.storageInput?.close();try? server.storageOutput?.close()}
   if specification.protection{
    guard let input=server.protectionOutput,let output=server.protectionInput,let presenter=protectionPresenter else{throw NativeIdentityHostError.package}
    let legacy=specification.legacyRead ? NativeProtectionHostResources.runtime(specification,.legacy):nil
    let lane=try NativeHostProtectionLane(input:input,output:output,legacyRuntime:legacy,presenter:presenter,ended:{if lifetime.retire(){server.terminate()}})
    observedProtectionDrain?({completion in lane.whenDrained(completion)})
    guard lifetime.bindProtection(lane),lifetime.current,server.isRunning else{throw NativeIdentityHostError.unavailable}
   }
   if specification.signing{
    guard let input=server.signingOutput,let output=server.signingInput,let presenter=signingPresenter else{throw NativeIdentityHostError.package}
    let lane=try NativeHostSigningLane(input:input,output:output,presenter:presenter,ended:{if lifetime.retire(){server.terminate()}})
    observedSigningDrain?({completion in lane.whenDrained(completion)})
    guard lifetime.bindSigning(lane),lifetime.current,server.isRunning else{throw NativeIdentityHostError.unavailable}
   }
   if specification.mailProfile{let control=try NativeMailApiOwnerControl(process:server);guard lifetime.bindMailProfile(control) else{throw NativeIdentityHostError.unavailable}}
   var bytes=[UInt8](repeating:0,count:32)
   guard SecRandomCopyBytes(kSecRandomDefault,bytes.count,&bytes)==errSecSuccess else{throw NativeIdentityHostError.unavailable}
   let owner=bytes.map{String(format:"%02x",$0)}.joined()
   let client=try NativeIdentityAccounts(responseFD:server.identityOutput.fileDescriptor,requestFD:server.identityInput.fileDescriptor,
    owner:owner,cancelled:{!lifetime.current})
   guard lifetime.bind(client),server.isRunning else{throw NativeIdentityHostError.unavailable}
   return NativeIdentityHost(process:server,client:client,lifetime:lifetime)
  }catch{
   lifetime.retire();lifetime.retireStorage();server.terminate();_ = server.waitForExit(timeout:.now()+4);throw error
  }
 }
 func establishAccounts()throws{
  guard !Thread.isMainThread else{throw NativeIdentityHostError.mainThread}
  guard lifetime.beginEstablish() else{throw NativeIdentityHostError.unavailable}
  do{try client.establish();guard lifetime.completeEstablish(),process.isRunning else{throw NativeIdentityHostError.unavailable}}
  catch{lifetime.retire();process.terminate();throw error}
 }
 func whenSigningDrained(_ completion:@escaping @Sendable ()->Void){lifetime.whenSigningDrained(completion)}
 func whenStorageDrained(_ completion:@escaping @Sendable ()->Void){lifetime.whenStorageDrained(completion)}
 func whenProtectionDrained(_ completion:@escaping @Sendable ()->Void){lifetime.whenProtectionDrained(completion)}
 var accountsIfEstablished:NativeIdentityAccounts?{lifetime.established ? client:nil}
 var mailProfileControlIfEstablished:NativeMailApiOwnerControl?{lifetime.mailProfileIfCurrent}
 var isRunning:Bool{lifetime.current && process.isRunning}
 // Retire authority immediately and request the shared backend EOF shutdown.
 // The UI owner waits off-main for the supervisor's actual exit/reap, then uses
 // terminate only as a bounded fallback. FileHandle.close closes our own pipe.
 func beginShutdown(){lifetime.retire();try? process.standardInput.close()}
 // Local nonblocking retirement for UI/window/application teardown.
 func terminate(){lifetime.retire();process.terminate()}
 deinit{terminate()}
}
