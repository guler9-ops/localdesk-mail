import Foundation
import Darwin

enum NativePrivateLaneSet { case niaOnly, niaAndStorage, niaStorageAndSigning, niaStorageSigningAndProtection, niaStorageSigningProtectionAndMailProfile }

enum NativeIdentityLaunchError:Error {case admission,io,spawn(Int32)}
// A launcher primitive, not a HostSeal or permission grant. The native owner
// supplies its admitted runtime/entry and must retire the IPC client on exit.
final class NativeIdentityServerProcess {
 let standardInput:FileHandle
 let standardOutput:FileHandle
 let standardError:FileHandle
 let identityInput:FileHandle
 let identityOutput:FileHandle
 let storageInput:FileHandle?
 let storageOutput:FileHandle?
 let signingInput:FileHandle?
 let signingOutput:FileHandle?
 let protectionInput:FileHandle?
 let protectionOutput:FileHandle?
 let mailApiOwnerInput:FileHandle?
 let mailApiOwnerOutput:FileHandle?
 private let mutex=NSLock()
 private let queue=DispatchQueue(label:"outlook.native.identity.server-lifetime")
 private var child:pid_t
 private var stopping=false
 private var killed=false
 private var source:DispatchSourceProcess?
 private let exited:(Int32)->Void
 private let finished=DispatchGroup()
 var isRunning:Bool {mutex.lock();defer{mutex.unlock()};return child>0 && !stopping}
 private init(pid:pid_t,handles:[FileHandle],exited:@escaping(Int32)->Void) {
  child=pid;standardInput=handles[0];standardOutput=handles[1];standardError=handles[2]
  identityInput=handles[3];identityOutput=handles[4];storageInput=handles.count>=7 ? handles[5]:nil;storageOutput=handles.count>=7 ? handles[6]:nil;signingInput=handles.count>=9 ? handles[7]:nil;signingOutput=handles.count>=9 ? handles[8]:nil;protectionInput=handles.count>=11 ? handles[9]:nil;protectionOutput=handles.count>=11 ? handles[10]:nil;mailApiOwnerInput=handles.count>=13 ? handles[11]:nil;mailApiOwnerOutput=handles.count>=13 ? handles[12]:nil;self.exited=exited;finished.enter()
 }
 static func launch(executable:String,arguments:[String],directory:String,environment:[String:String],
                    admitted:()->Bool,lanes:NativePrivateLaneSet = .niaOnly,observed:(NativeIdentityServerProcess)->Void={_ in},exited:@escaping(Int32)->Void)throws->NativeIdentityServerProcess {
  let preloadKeys=Set(["NODE_OPTIONS","NODE_PATH","LD_PRELOAD"])
  guard admitted(),executable.hasPrefix("/"),directory.hasPrefix("/"),arguments.first?.hasPrefix("/")==true,
        !([executable,directory]+arguments).contains(where:{$0.utf8.contains(0)}),
        !environment.keys.contains(where:{preloadKeys.contains($0)||$0.hasPrefix("DYLD_")}),
        environment.allSatisfy({!$0.key.isEmpty && !$0.key.contains("=") && !$0.key.utf8.contains(0) && !$0.value.utf8.contains(0)}) else{throw NativeIdentityLaunchError.admission}
  var owned=Set<Int32>()
  func adopt(_ fd:Int32)throws->Int32 {guard fd>=0 else{throw NativeIdentityLaunchError.io};owned.insert(fd);return fd}
  func drop(_ fd:Int32){if owned.remove(fd) != nil {_=close(fd)}}
  defer{for fd in owned {close(fd)}}
  func pipeEnds()throws->(Int32,Int32) {
   try OwnSpawnCoordinator.shared.withDescriptorPreparation {
    var pair=[Int32](repeating:-1,count:2)
    guard pipe(&pair)==0 else{throw NativeIdentityLaunchError.io}
    var local=Set(pair)
    defer {for fd in local {close(fd)}}
    let read=fcntl(pair[0],F_DUPFD_CLOEXEC,16)
    guard read>=0 else{throw NativeIdentityLaunchError.io};local.insert(read)
    let write=fcntl(pair[1],F_DUPFD_CLOEXEC,16)
    guard write>=0 else{throw NativeIdentityLaunchError.io};local.insert(write)
    _=try adopt(read);_=try adopt(write)
    local.remove(read);local.remove(write)
    return(read,write)
   }
  }
  let stdin=try pipeEnds(),stdout=try pipeEnds(),stderr=try pipeEnds(),request=try pipeEnds(),response=try pipeEnds()
  let storageRequest:(Int32,Int32)? = lanes != .niaOnly ? try pipeEnds():nil
  let storageResponse:(Int32,Int32)? = lanes != .niaOnly ? try pipeEnds():nil
  let signingRequest:(Int32,Int32)? = (lanes == .niaStorageAndSigning || (lanes == .niaStorageSigningAndProtection || lanes == .niaStorageSigningProtectionAndMailProfile)) ? try pipeEnds():nil
  let signingResponse:(Int32,Int32)? = (lanes == .niaStorageAndSigning || (lanes == .niaStorageSigningAndProtection || lanes == .niaStorageSigningProtectionAndMailProfile)) ? try pipeEnds():nil
  let protectionRequest:(Int32,Int32)? = (lanes == .niaStorageSigningAndProtection || lanes == .niaStorageSigningProtectionAndMailProfile) ? try pipeEnds():nil
  let protectionResponse:(Int32,Int32)? = (lanes == .niaStorageSigningAndProtection || lanes == .niaStorageSigningProtectionAndMailProfile) ? try pipeEnds():nil
  let mailApiOwnerRequest:(Int32,Int32)? = lanes == .niaStorageSigningProtectionAndMailProfile ? try pipeEnds():nil
  let mailApiOwnerResponse:(Int32,Int32)? = lanes == .niaStorageSigningProtectionAndMailProfile ? try pipeEnds():nil
  for fd in [stdin.1,request.1]+(storageRequest.map{[$0.1]} ?? [])+(signingRequest.map{[$0.1]} ?? [])+(protectionRequest.map{[$0.1]} ?? [])+(mailApiOwnerRequest.map{[$0.1]} ?? []) {guard fcntl(fd,F_SETNOSIGPIPE,1)==0 else{throw NativeIdentityLaunchError.io}}
  var actions:posix_spawn_file_actions_t?=nil,attributes:posix_spawnattr_t?=nil
  guard posix_spawn_file_actions_init(&actions)==0 else{throw NativeIdentityLaunchError.io}
  defer{posix_spawn_file_actions_destroy(&actions)}
  guard posix_spawnattr_init(&attributes)==0 else{throw NativeIdentityLaunchError.io}
  defer{posix_spawnattr_destroy(&attributes)}
  let laneMap:[(Int32,Int32)] = [(stdin.0,Int32(0)),(stdout.1,1),(stderr.1,2),(request.0,5),(response.1,6)] + (storageRequest.map{[($0.0,Int32(7))]} ?? []) + (storageResponse.map{[($0.1,Int32(8))]} ?? []) + (signingRequest.map{[($0.0,Int32(9))]} ?? []) + (signingResponse.map{[($0.1,Int32(10))]} ?? []) + (protectionRequest.map{[($0.0,Int32(11))]} ?? []) + (protectionResponse.map{[($0.1,Int32(12))]} ?? []) + (mailApiOwnerRequest.map{[($0.0,Int32(13))]} ?? []) + (mailApiOwnerResponse.map{[($0.1,Int32(14))]} ?? [])
  for (fd,target) in laneMap {
   guard fd>=16,posix_spawn_file_actions_adddup2(&actions,fd,target)==0 else{throw NativeIdentityLaunchError.io}
  }
  for fd in owned {guard posix_spawn_file_actions_addclose(&actions,fd)==0 else{throw NativeIdentityLaunchError.io}}
  guard posix_spawn_file_actions_addchdir_np(&actions,directory)==0 else{throw NativeIdentityLaunchError.io}
  var mask=sigset_t(),defaults=sigset_t();sigemptyset(&mask);sigemptyset(&defaults)
  for signal in [SIGTERM,SIGINT,SIGPIPE]{sigaddset(&defaults,signal)}
  let flags=Int16(POSIX_SPAWN_CLOEXEC_DEFAULT|POSIX_SPAWN_SETPGROUP|POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF)
  guard posix_spawnattr_setflags(&attributes,flags)==0,posix_spawnattr_setpgroup(&attributes,0)==0,
        posix_spawnattr_setsigmask(&attributes,&mask)==0,posix_spawnattr_setsigdefault(&attributes,&defaults)==0 else{throw NativeIdentityLaunchError.io}
  var argv:[UnsafeMutablePointer<CChar>?]=([executable]+arguments).map{strdup($0)};argv.append(nil)
  var env:[UnsafeMutablePointer<CChar>?]=environment.keys.sorted().map{strdup($0+"="+environment[$0]!)};env.append(nil)
  defer{for p in argv{free(p)};for p in env{free(p)}}
  guard argv.dropLast().allSatisfy({$0 != nil}),env.dropLast().allSatisfy({$0 != nil}) else{throw NativeIdentityLaunchError.admission}
  var pid:pid_t=0
  do {
  try OwnSpawnCoordinator.shared.withValidatedSpawn(waitDeadline:.now()+5,cancelled:{false},validate:admitted) {
   let result=argv.withUnsafeMutableBufferPointer{args in env.withUnsafeMutableBufferPointer{values in
   posix_spawn(&pid,executable,&actions,&attributes,args.baseAddress!,values.baseAddress!)
  }}
  guard result==0 else{throw NativeIdentityLaunchError.spawn(result)}
  for fd in [stdin.0,stdout.1,stderr.1,request.0,response.1]+(storageRequest.map{[$0.0]} ?? [])+(storageResponse.map{[$0.1]} ?? [])+(signingRequest.map{[$0.0]} ?? [])+(signingResponse.map{[$0.1]} ?? [])+(protectionRequest.map{[$0.0]} ?? [])+(protectionResponse.map{[$0.1]} ?? [])+(mailApiOwnerRequest.map{[$0.0]} ?? [])+(mailApiOwnerResponse.map{[$0.1]} ?? []){drop(fd)}
  }
  } catch OwnSpawnError.admission {throw NativeIdentityLaunchError.admission}
    catch OwnSpawnError.cancelled {throw NativeIdentityLaunchError.admission}
    catch OwnSpawnError.contentionTimeout {throw NativeIdentityLaunchError.admission}
    catch OwnSpawnError.mainThread {throw NativeIdentityLaunchError.admission}

  let parent=[stdin.1,stdout.0,stderr.0,request.1,response.0]+(storageRequest.map{[$0.1]} ?? [])+(storageResponse.map{[$0.0]} ?? [])+(signingRequest.map{[$0.1]} ?? [])+(signingResponse.map{[$0.0]} ?? [])+(protectionRequest.map{[$0.1]} ?? [])+(protectionResponse.map{[$0.0]} ?? [])+(mailApiOwnerRequest.map{[$0.1]} ?? [])+(mailApiOwnerResponse.map{[$0.0]} ?? [])
  let handles=parent.map{fd->FileHandle in owned.remove(fd);return FileHandle(fileDescriptor:fd,closeOnDealloc:true)}
  let process=NativeIdentityServerProcess(pid:pid,handles:handles,exited:exited)
  observed(process)
  let events=DispatchSource.makeProcessSource(identifier:pid,eventMask:.exit,queue:process.queue)
  process.source=events;events.setEventHandler{[weak process] in process?.terminate()};events.resume()
  if !admitted(){process.terminate();throw NativeIdentityLaunchError.admission}
  return process
 }
 // Reserve the leader PID until group cleanup is finished. Never reap first
 // and later signal a process group whose identifier might have been reused.
 func terminate() {
  mutex.lock()
  guard child>0,!stopping else{mutex.unlock();return}
  stopping=true;_ = kill(-child,SIGTERM);mutex.unlock()
  queue.asyncAfter(deadline:.now()+0.25){[self] in finishTermination()}
 }
 // Blocking helper for worker/fixture teardown, never the application UI thread.
 func waitForExit(timeout:DispatchTime)->Bool {finished.wait(timeout:timeout) == .success}
 private func finishTermination() {
  mutex.lock()
  guard child>0 else{mutex.unlock();return}
  if !killed {_ = kill(-child,SIGKILL);killed=true}
  var status:Int32=0
  let result=waitpid(child,&status,WNOHANG)
  if result==child {
   child=0;let events=source;source=nil;mutex.unlock()
   events?.cancel();finished.leave();exited(status);return
  }
  if result<0 && errno != EINTR {
   // Another host reaper is not an admissible owner. Retire rather than
   // signaling this numeric PID again; the channel owner must close its refs.
   child=0;let events=source;source=nil;mutex.unlock();events?.cancel();finished.leave();exited(-1);return
  }
  mutex.unlock();queue.asyncAfter(deadline:.now()+0.025){[self] in finishTermination()}
 }
 deinit {
  // Owner lifecycle must call terminate while the process object is retained.
  // This last-resort branch does not spawn an unowned async reaper.
  if child>0 {_ = kill(-child,SIGKILL);var status:Int32=0;while waitpid(child,&status,0)<0 && errno==EINTR{};finished.leave()}
 }
}
