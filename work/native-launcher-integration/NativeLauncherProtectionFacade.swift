import AppKit

private final class NativeProtectionFacadeReply<T>:@unchecked Sendable {
 private let lock=NSLock();private var sent=false;private let callback:(T?)->Void
 init(_ callback:@escaping(T?)->Void){self.callback=callback}
 @discardableResult func finish(_ value:T?)->Bool{lock.lock();let deliver = !sent;sent=true;lock.unlock();if deliver{callback(value)};return deliver}
}
@MainActor private final class NativeProtectionFacadeOperation {
 let lifetime=NativeProtectionFacadeLifetime(),ticket:NativeProtectionFacadeWorkTicket
 var legacy:NativeLauncherCertificates?,protection:NativeProtectionController?,legacyRead:NativeLegacyReadController?
 var controllerTicket:NativeProtectionFacadeWorkTicket?,stores=0,ending=false,draining=false,delivered=false,legacyBegan=false,cancellationReporting=false
 var signed:NativeProtectionFacadeReply<NativeComposeSignedReceipt>?,protected:NativeProtectionFacadeReply<NativeProtectionApproval>?,offer:NativeProtectionOffer?,signOffer:NativeSigningOffer?,approval:NativeProtectionApproval?
 var boundary:NativeProtectionFacadeCallBoundary!
 init(ticket:NativeProtectionFacadeWorkTicket){self.ticket=ticket}
}

// Only Root's actual native host/window/store builder and compiled runtimes are
// accepted. No renderer path, password, pin JSON or caller readiness declaration.
@MainActor final class NativeLauncherProtectionFacade {
 private weak var window:NSWindow?
 private let host:NativeIdentityHost,pfx:NativeCmsRuntime,verify:NativeCmsRuntime,policy:NativeCmsRuntime,legacyRuntime:NativeCmsRuntime?
 private let makeStore:(@escaping()->Bool)throws->PrivateIdentityBlobStore,status:(String)->Void,busyChanged:(Bool)->Void
 private let work=NativeProtectionFacadeWork(),windowLife=NativeProtectionFacadeLifetime(),queue=DispatchQueue(label:"outlook.native.protection-facade.store",qos:.userInitiated)
 private var active:NativeProtectionFacadeOperation?,retired=false,observer:NSObjectProtocol?,grants=[ObjectIdentifier:NativeProtectionFacadeOperation]()
 init(window:NSWindow,host:NativeIdentityHost,pfxRuntime:NativeCmsRuntime,verificationRuntime:NativeCmsRuntime,recipientPolicyRuntime:NativeCmsRuntime,legacyReadRuntime:NativeCmsRuntime? = nil,
      makeStore:@escaping(@escaping()->Bool)throws->PrivateIdentityBlobStore,status:@escaping(String)->Void,busyChanged:@escaping(Bool)->Void){
  self.window=window;self.host=host;pfx=pfxRuntime;verify=verificationRuntime;policy=recipientPolicyRuntime;legacyRuntime=legacyReadRuntime;self.makeStore=makeStore;self.status=status;self.busyChanged=busyChanged
  let life=windowLife;observer=NotificationCenter.default.addObserver(forName:NSWindow.willCloseNotification,object:window,queue:.main){[weak self] _ in life.retire();MainActor.assumeIsolated{self?.cancel()}}
 }
 private func ownedWindow()->Bool{windowLife.current && window.map{$0.isVisible || $0.isMiniaturized}==true}
 private func windowAvailable()->Bool{ownedWindow() && window?.attachedSheet==nil}
 private func current(_ op:NativeProtectionFacadeOperation)->Bool{!retired && active===op && op.lifetime.current && ownedWindow() && host.isRunning && host.accountsIfEstablished != nil}
 private func reserve(configure:(NativeProtectionFacadeOperation)->Void={_ in})->NativeProtectionFacadeOperation?{
  guard !retired,active==nil,windowAvailable(),host.isRunning,host.accountsIfEstablished != nil,let ticket=work.begin() else{return nil}
  let op=NativeProtectionFacadeOperation(ticket:ticket);active=op;op.boundary=NativeProtectionFacadeCallBoundary{[weak self,weak op]in guard let self,let op else{return};self.tryDrain(op)}
  precondition(op.boundary.enter());configure(op);busyChanged(true);return op
 }
 private func report(_ message:String,_ op:NativeProtectionFacadeOperation){guard current(op) || (active===op && op.cancellationReporting && ownedWindow()) else{return};status(message)}
 private func call(_ op:NativeProtectionFacadeOperation,_ body:()->Void){guard op.boundary.enter() else{return};defer{op.boundary.leave()};body()}
 private func storeBuilder(_ op:NativeProtectionFacadeOperation)->(@escaping()->Bool)throws->PrivateIdentityBlobStore{
  let lifetime=op.lifetime,make=makeStore,work=work
  return {legacyCurrent in guard !Thread.isMainThread,lifetime.current,legacyCurrent(),let ticket=work.begin() else{throw NativeIdentityHostError.unavailable};defer{ticket.finish()};return try make({lifetime.current && legacyCurrent()})}
 }
 // A fresh composition of the unchanged legacy facade permits its documented
 // retire→whenWorkDrained contract for EACH operation, including retries.
 private func legacy(_ op:NativeProtectionFacadeOperation)->NativeLauncherCertificates?{
  guard current(op),windowAvailable(),let window else{return nil}
  let value=NativeLauncherCertificates(window:window,host:host,runtime:pfx,verificationRuntime:verify,makeStore:storeBuilder(op),status:{[weak self,weak op] text in guard let self,let op else{return};self.report(text,op)},busyChanged:{[weak self,weak op] busy in guard let self,let op else{return};if busy{op.legacyBegan=true}else{self.end(op)}})
  op.legacy=value;return value
 }
 func importCertificate(){guard let op=reserve() else{return};defer{op.boundary.leave()};call(op){guard current(op),let legacy=legacy(op) else{end(op);return};legacy.importCertificate()};if !current(op) || !op.legacyBegan{end(op)}}
 func manageCertificates(){guard let op=reserve() else{return};defer{op.boundary.leave()};call(op){guard current(op),let legacy=legacy(op) else{end(op);return};legacy.manageCertificates()};if !current(op) || !op.legacyBegan{end(op)}}
 func presentComposeSignature(_ offer:NativeSigningOffer,complete:@escaping(NativeComposeSignedReceipt?)->Void){
  let reply=NativeProtectionFacadeReply(complete);guard offer.locallyAlive(),let op=reserve(configure:{$0.signed=reply;$0.signOffer=offer}) else{reply.finish(nil);return};defer{op.boundary.leave()}
  offer.whenCancelled{[weak self,weak op]in op?.lifetime.retire();DispatchQueue.main.async{guard let self,let op else{reply.finish(nil);return};self.grants.removeValue(forKey:ObjectIdentifier(op));self.end(op)}}
  call(op){guard current(op),let legacy=legacy(op) else{end(op);return};legacy.presentComposeSignature(offer){[weak self,weak op] receipt in guard let self,let op else{offer.cancel();reply.finish(nil);return};guard !op.delivered else{return};let valid=self.current(op);op.delivered=valid && receipt != nil;if op.delivered{self.grants[ObjectIdentifier(op)]=op}else if !valid{offer.cancel()};reply.finish(valid ? receipt:nil);self.end(op)}}
  if !current(op) || !op.legacyBegan{end(op)}
 }
 func presentProtection(_ offer:NativeProtectionOffer,complete:@escaping(NativeProtectionApproval?)->Void){
  let purposes=[offer.encryption != nil,offer.decryption != nil,offer.legacyDecryption != nil].filter{$0}.count
  let reply=NativeProtectionFacadeReply(complete)
  guard offer.legacyDecryption == nil || legacyRuntime != nil else{reply.finish(nil);return}
  guard purposes==1,offer.locallyAlive(),let op=reserve(configure:{$0.offer=offer;$0.protected=reply}) else{reply.finish(nil);return};defer{op.boundary.leave()}
  offer.whenCancelled{[weak self,weak op]in op?.lifetime.retire();DispatchQueue.main.async{guard let self,let op else{reply.finish(nil);return};self.grants.removeValue(forKey:ObjectIdentifier(op));self.end(op)}}
  guard current(op),let storeTicket=work.begin() else{end(op);return};op.stores+=1
  let make=storeBuilder(op),lifetime=op.lifetime
  queue.async{let result=Result{guard lifetime.current else{throw NativeIdentityHostError.unavailable};return try make({lifetime.current && offer.locallyAlive()})}
   DispatchQueue.main.async{defer{op.stores-=1;storeTicket.finish();self.tryDrain(op)};guard self.current(op),self.windowAvailable(),offer.locallyAlive(),let accounts=self.host.accountsIfEstablished,let window=self.window else{self.end(op);return}
    switch result{case .failure:self.report("Die private Zertifikatablage ist nicht verfügbar. Die Nachricht und ihr Original bleiben erhalten.",op);self.end(op)
    case .success(let store):
     guard self.current(op),let ticket=self.work.begin() else{self.end(op);return};op.controllerTicket=ticket
     let done:(NativeProtectionApproval?)->Void={ [weak self,weak op] approval in guard let self,let op else{Self.discard(approval);reply.finish(nil);return};guard !op.delivered else{return};let valid=self.current(op);op.delivered=valid && approval != nil;if op.delivered{op.approval=approval;self.grants[ObjectIdentifier(op)]=op}else if !valid{Self.discard(approval)};reply.finish(valid ? approval:nil);self.end(op)}
     if offer.legacyDecryption != nil{guard let legacyRuntime=self.legacyRuntime else{self.end(op);return};let controller=NativeLegacyReadController(window:window,accounts:accounts,store:store,runtime:legacyRuntime,status:{[weak self,weak op] text in guard let self,let op else{return};self.report(text,op)});op.legacyRead=controller;self.call(op){guard self.current(op) else{self.end(op);return};controller.begin(offer,complete:done)}}
     else{let controller=NativeProtectionController(window:window,accounts:accounts,store:store,pfxRuntime:self.pfx,cmsRuntime:self.verify,policyRuntime:self.policy,status:{[weak self,weak op] text in guard let self,let op else{return};self.report(text,op)});op.protection=controller;self.call(op){guard self.current(op) else{self.end(op);return};controller.begin(offer,complete:done)}}
    }
   }
  }
 }
 private static func discard(_ approval:NativeProtectionApproval?){switch approval{case .encrypted(let receipt):receipt.finish();case .decrypted(let receipt):receipt.cancel();case .legacyDecrypted(let receipt):receipt.cancel();case nil:break}}
 private func end(_ op:NativeProtectionFacadeOperation){
  guard active===op,!op.ending else{return};op.ending=true;op.lifetime.retire()
  if !op.delivered{op.cancellationReporting=true;op.legacy?.cancel();op.cancellationReporting=false;op.protection?.cancel();op.legacyRead?.cancel();op.offer?.cancel();op.signOffer?.cancel();op.signed?.finish(nil);op.protected?.finish(nil)}
  op.boundary.end()
 }
 private func tryDrain(_ op:NativeProtectionFacadeOperation){
  guard active===op,op.ending,op.boundary.ready,!op.draining,op.stores==0 else{return};op.draining=true
  // Legacy may currently be inside its own synchronous status/completion stack.
  // Snapshot its drains only after that main-queue frame has returned.
  DispatchQueue.main.async{self.drain(op)}
 }
 private func drain(_ op:NativeProtectionFacadeOperation){
  guard active===op else{return}
  let group=DispatchGroup()
  if let legacy=op.legacy{group.enter();legacy.retire();legacy.whenWorkDrained{group.leave()}}
  if let controller=op.protection{group.enter();controller.drain{group.leave()}}
  if let controller=op.legacyRead{group.enter();controller.drain{group.leave()}}
  group.notify(queue:.main){guard self.active===op else{return};op.controllerTicket?.finish();op.controllerTicket=nil;op.ticket.finish();self.active=nil;self.busyChanged(false)}
 }
 func cancel(){for op in Array(grants.values){op.signOffer?.cancel();op.offer?.cancel();Self.discard(op.approval)};grants.removeAll();if let op=active{end(op)}}
 func retire(){guard !retired else{return};retired=true;windowLife.retire();if let observer{NotificationCenter.default.removeObserver(observer);self.observer=nil};work.retire();cancel()}
 func whenWorkDrained(_ completion:@escaping @Sendable ()->Void){guard retired else{return};work.whenDrained(completion)}
}
