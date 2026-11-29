import Foundation

// Native-owned preparation/transfer only. The actual launcher still supplies
// admitted resources and presents the opaque offer through its real native UI.
// Neither an IPC boolean nor an arbitrary path can create a product service.
final class NativeStorageHostSetupOffer {
 private enum State {case offered,committing,transferred,cancelled}
 private let lock=NSLock(),scope:NativeStorageWorkscope,controller:NativeMailStorageSetup,ticket:NativeMailStorageSetupTicket
 private var state=State.offered
 fileprivate init(scope:NativeStorageWorkscope,controller:NativeMailStorageSetup,ticket:NativeMailStorageSetupTicket){
  self.scope=scope;self.controller=controller;self.ticket=ticket
  DispatchQueue.global(qos:.utility).asyncAfter(deadline:.now()+120){[weak self]in self?.expire()}
 }
 private func expire(){lock.lock();let idle=state == .offered;lock.unlock();if idle{cancel()}}
 func cancel(){
  lock.lock();let discard=state == .offered || state == .committing
  if discard{state = .cancelled};lock.unlock()
  if discard{scope.retire();controller.retire();controller.cancel(ticket)}
 }
 // Called off main only from the real native confirmation handler.
 func commit()throws->NativeStorageHostService{
  guard !Thread.isMainThread else{throw StorageFailure("admission","Native setup must run off main")}
  lock.lock();guard state == .offered else{lock.unlock();throw StorageFailure("setup-offer","Setup offer is no longer current")};state = .committing;lock.unlock()
  guard scope.begin() else{cancel();throw StorageFailure("admission","Native setup is unavailable")}
  defer{scope.end()}
  do{
   let kernel=try controller.commit(ticket)
   lock.lock();guard state == .committing else{lock.unlock();throw StorageFailure("setup-completed-no-session","Setup completed without publishing a new session")};state = .transferred;lock.unlock()
   return NativeStorageHostService(kernel:kernel,scope:scope,controller:controller)
  }catch{cancel();throw error}
 }
 deinit{if state != .transferred{scope.retire();controller.retire();controller.cancel(ticket)}}
}

// Separate origin and stop-before-commit flow: never manufacture a completed
// first-container receipt for data already created by the legacy backend.
final class NativeStorageHostLegacyOffer {
 private enum State{case offered,committing,transferred,cancelled}
 private let lock=NSLock(),scope:NativeStorageWorkscope,controller:NativeMailStorageSetup,ticket:NativeMailStorageLegacyTicket
 private let backend:NativeStorageLegacyBackend,host:NativeIdentityHost
 private var state=State.offered
 var message:String{ticket.message}
 var files:[NativeStorageLegacyFilePreview]{ticket.files}
 fileprivate init(scope:NativeStorageWorkscope,controller:NativeMailStorageSetup,ticket:NativeMailStorageLegacyTicket,backend:NativeStorageLegacyBackend,host:NativeIdentityHost){
  self.scope=scope;self.controller=controller;self.ticket=ticket;self.backend=backend;self.host=host
  DispatchQueue.global(qos:.utility).asyncAfter(deadline:.now()+120){[weak self]in self?.expire()}
 }
 private func expire(){lock.lock();let idle=state == .offered;lock.unlock();if idle{cancel()}}
 func cancel(){lock.lock();let discard=state == .offered || state == .committing;if discard{state = .cancelled};lock.unlock();if discard{scope.retire();controller.retire();controller.cancelLegacyAdoption(ticket)}}
 // Root's synchronous Main willCommit(.legacy) must already have checked the
 // captured generation, disabled restart and retired/registered old private
 // work. Recheck controller generation after that reentrant hook before queueing.
 func stopBackendAndCommit(deadline:DispatchTime,grace:TimeInterval)throws->NativeStorageHostService{
  guard !Thread.isMainThread else{throw StorageFailure("admission","Native adoption must run off main")}
  lock.lock();guard state == .offered else{lock.unlock();throw StorageFailure("legacy-adoption-offer","Diese Vorschau ist nicht mehr aktuell.")};state = .committing;lock.unlock()
  guard scope.begin() else{cancel();throw StorageFailure("admission","Native storage is unavailable")};defer{scope.end()}
  do{
   host.beginShutdown()
   let proof=try backend.stopAndWait(offer:ticket.retirementBinding,deadline:deadline,grace:grace)
   let kernel=try controller.commitLegacyAdoption(ticket,drained:proof)
   lock.lock();guard state == .committing else{lock.unlock();throw StorageFailure("setup-completed-no-session","Die Übernahme ist abgeschlossen, aber noch keine neue Sitzung gestartet.")};state = .transferred;lock.unlock()
   return NativeStorageHostService(kernel:kernel,scope:scope,controller:controller)
  }catch{cancel();throw error}
 }
 deinit{if state != .transferred{scope.retire();controller.retire();controller.cancelLegacyAdoption(ticket)}}
}

// Public cross-queue methods use lifecycle/scope/controller locks; kernel,
// lane and completion state stay on the sole serial queue. Deinit cannot race
// its strongly retained run/cleanup blocks. No kernel accessor crosses queues.
final class NativeStorageHostService: @unchecked Sendable {
 private let queue=DispatchQueue(label:"outlook.native.storage.host"),finished=DispatchGroup()
 private let lifecycle=NSLock()
 private var attachmentReserved=false
 private let scope:NativeStorageWorkscope,controller:NativeMailStorageSetup
 private var kernel:NativeMailStorageCoordinator?,lane:NativeStoragePipeLane?
 private var attached=false,completed=false
 fileprivate init(kernel:NativeMailStorageCoordinator,scope:NativeStorageWorkscope,controller:NativeMailStorageSetup){self.kernel=kernel;self.scope=scope;self.controller=controller;finished.enter()}
 private static func prepare(port:Int,admitted:@escaping()->Bool)throws->(NativeStorageWorkscope,NativeMailStorageSetup){
  guard !Thread.isMainThread else{throw StorageFailure("admission","Native storage must run off main")}
  let scope=NativeStorageWorkscope(admitted:admitted)
  guard scope.begin() else{throw StorageFailure("admission","Native resources are unavailable")};defer{scope.end()}
  do{return(scope,try NativeMailStorageSetup(port:port,admitted:{scope.current}))}catch{scope.retire();throw error}
 }
 static func openExisting(port:Int,admitted:@escaping()->Bool)throws->NativeStorageHostService{
  let(scope,controller)=try prepare(port:port,admitted:admitted)
  return try existing(scope,controller)
 }
 static func offerSetup(port:Int,admitted:@escaping()->Bool)throws->NativeStorageHostSetupOffer{
  let(scope,controller)=try prepare(port:port,admitted:admitted)
  return try offer(scope,controller)
 }
 static func offerLegacyAdoption(port:Int,backend:NativeStorageLegacyBackend,host:NativeIdentityHost,admitted:@escaping()->Bool)throws->NativeStorageHostLegacyOffer{
  guard backend.matches(host.process) else{throw StorageFailure("legacy-backend-drain","Der bisherige Mailbetrieb passt nicht zu dieser Übernahme.")}
  let(scope,controller)=try prepare(port:port,admitted:admitted)
  guard scope.begin() else{controller.retire();throw StorageFailure("admission","Native storage is unavailable")};defer{scope.end()}
  do{return NativeStorageHostLegacyOffer(scope:scope,controller:controller,ticket:try controller.prepareLegacyAdoption(),backend:backend,host:host)}catch{scope.retire();controller.retire();throw error}
 }
 private static func existing(_ scope:NativeStorageWorkscope,_ controller:NativeMailStorageSetup)throws->NativeStorageHostService{
  guard scope.begin() else{controller.retire();throw StorageFailure("admission","Native storage is unavailable")};defer{scope.end()}
  do{return NativeStorageHostService(kernel:try controller.openExisting(),scope:scope,controller:controller)}catch{scope.retire();controller.retire();throw error}
 }
 private static func offer(_ scope:NativeStorageWorkscope,_ controller:NativeMailStorageSetup)throws->NativeStorageHostSetupOffer{
  guard scope.begin() else{controller.retire();throw StorageFailure("admission","Native storage is unavailable")};defer{scope.end()}
  do{return NativeStorageHostSetupOffer(scope:scope,controller:controller,ticket:try controller.prepare())}catch{scope.retire();controller.retire();throw error}
 }
 #if STORAGE_FIRSTCONTAINER_TEST
 private static func testPreparation(_ support:String,_ port:Int,_ admitted:@escaping()->Bool)throws->(NativeStorageWorkscope,NativeMailStorageSetup){
  guard !Thread.isMainThread else{throw StorageFailure("test-only","Off-main private setup required")}
  let scope=NativeStorageWorkscope(admitted:admitted);guard scope.begin() else{throw StorageFailure("admission","Private test admission failed")};defer{scope.end()}
  return(scope,try NativeMailStorageSetup(testSupportRoot:support,port:port,admitted:{scope.current}))
 }
 static func testOpenExisting(support:String,port:Int,admitted:@escaping()->Bool)throws->NativeStorageHostService{let(s,c)=try testPreparation(support,port,admitted);return try existing(s,c)}
 static func testOffer(support:String,port:Int,admitted:@escaping()->Bool)throws->NativeStorageHostSetupOffer{let(s,c)=try testPreparation(support,port,admitted);return try offer(s,c)}
 static func testLegacyOffer(support:String,port:Int,backend:NativeStorageLegacyBackend,host:NativeIdentityHost,admitted:@escaping()->Bool)throws->NativeStorageHostLegacyOffer{
  guard backend.matches(host.process) else{throw StorageFailure("legacy-backend-drain","Wrong private old process")}
  let(s,c)=try testPreparation(support,port,admitted);guard s.begin() else{throw StorageFailure("admission","Private resources unavailable")};defer{s.end()}
  do{return NativeStorageHostLegacyOffer(scope:s,controller:c,ticket:try c.prepareLegacyAdoption(),backend:backend,host:host)}catch{s.retire();c.retire();throw error}
 }
 #endif
 func attach(input:FileHandle,output:FileHandle)throws{
  guard !Thread.isMainThread else{throw StorageFailure("admission","Native storage attachment must run off main")}
  // Reject a second attachment before synchronously entering the serial queue:
  // the first attachment's read loop may already own that queue indefinitely.
  lifecycle.lock()
  guard !attachmentReserved,!scope.isRetired else{lifecycle.unlock();throw StorageFailure("storage-owner-lost","Native storage cannot attach again")}
  attachmentReserved=true;lifecycle.unlock()
  do{
  try queue.sync{
   guard !scope.isRetired,!attached,let value=kernel else{throw StorageFailure("storage-owner-lost","Native storage cannot attach again")}
   let connected=try NativeStoragePipeLane(input:input,output:output,kernel:value,scope:scope)
   attached=true;lane=connected;kernel=nil
   queue.async{[self]in defer{finish()};do{try connected.run()}catch{scope.retire()}}
  }
  }catch{retire();throw error}
 }
 private func finish(){guard !completed else{return};completed=true;scope.retire();controller.retire();lane=nil;kernel=nil;finished.leave()}
 func retire(){scope.retire();controller.retire();queue.async{[self]in if !attached{finish()}}}
 func whenDrained(_ completion:@escaping @Sendable ()->Void){finished.notify(queue:.global(qos:.utility),execute:completion)}
 deinit{scope.retire();controller.retire();lane=nil;kernel=nil;if !completed{finished.leave()}}
}
