import AppKit

private final class NativeCertificatePresentationLifetime:@unchecked Sendable {
 private let lock=NSLock();private var retired=false
 var current:Bool{lock.lock();defer{lock.unlock()};return !retired}
 func retire(){lock.lock();retired=true;lock.unlock()}
}

// A private reply gate owns exactly one native offer. No serialized browser
// value can construct NativeSigningOffer; cancellation is never permission.
private final class NativeSignPresentationReply:@unchecked Sendable {
 private let lock=NSLock();private var finished=false
 private let callback:(NativeComposeSignedReceipt?)->Void
 init(_ callback:@escaping(NativeComposeSignedReceipt?)->Void){self.callback=callback}
 func finish(_ receipt:NativeComposeSignedReceipt?){lock.lock();let deliver = !finished;finished=true;lock.unlock();if deliver{callback(receipt)}}
}

// A native Launcher composition. The host exposes its client only after actual
// private establishment; the controllers then query fresh account context on
// their worker queues. Button state is presentation state, never authority.
@MainActor final class NativeLauncherCertificates {
 private weak var window:NSWindow?
 private let host:NativeIdentityHost,runtime:NativeCmsRuntime
 private let verificationRuntime:NativeCmsRuntime?
 private let makeStore:(@escaping()->Bool)throws->PrivateIdentityBlobStore
 private let status:(String)->Void,busyChanged:(Bool)->Void
 private let workerQueue=DispatchQueue(label:"outlook.native.certificates.prepare",qos:.userInitiated)
 private var setup:NativePfxSetupController?,management:NativeIdentityManagementController?
 private var signing:NativeComposeSigningController?,signReply:NativeSignPresentationReply?
 private var signingWorkers=[NativeComposeSigningController]()
 private var token:NativeCertificatePresentationLifetime?
 private var busy=false,retired=false
 init(window:NSWindow,host:NativeIdentityHost,runtime:NativeCmsRuntime,verificationRuntime:NativeCmsRuntime?=nil,
      makeStore:@escaping(@escaping()->Bool)throws->PrivateIdentityBlobStore,
      status:@escaping(String)->Void,busyChanged:@escaping(Bool)->Void){
  self.window=window;self.host=host;self.runtime=runtime;self.verificationRuntime=verificationRuntime;self.makeStore=makeStore
  self.status=status;self.busyChanged=busyChanged
 }
 // Called only by the private NSC1 native presenter, on the main actor.
 // Import/manage and signing share this exact busy/presentation boundary.
 func presentComposeSignature(_ offer:NativeSigningOffer,complete:@escaping(NativeComposeSignedReceipt?)->Void){
  guard !retired,!busy,host.isRunning,host.accountsIfEstablished != nil,window != nil,let verify=verificationRuntime,offer.locallyAlive() else{complete(nil);return}
  let token=NativeCertificatePresentationLifetime(),reply=NativeSignPresentationReply(complete);self.token=token;signReply=reply;busy=true;busyChanged(true)
  status("Die lokale Signaturfreigabe wird vorbereitet …")
  offer.whenCancelled{[weak self] in token.retire();DispatchQueue.main.async{guard let self=self,self.token===token else{reply.finish(nil);return};self.signing?.cancel();reply.finish(nil);self.signReply=nil;self.finish(token)}}
  let make=makeStore
  workerQueue.async{
   let result=Result{try make({token.current && offer.locallyAlive()})}
   DispatchQueue.main.async{
    guard self.token===token,token.current,!self.retired,self.host.isRunning,let accounts=self.host.accountsIfEstablished,let window=self.window,offer.locallyAlive() else{reply.finish(nil);if self.token===token{self.signReply=nil;self.finish(token)};return}
    switch result{
    case .failure:self.status("Die private Zertifikatablage ist nicht verfügbar. Die Nachricht wurde nicht gesendet und bleibt geöffnet.");reply.finish(nil);self.signReply=nil;self.finish(token)
    case .success(let store):
     let controller=NativeComposeSigningController(window:window,accounts:accounts,store:store,pfxRuntime:self.runtime,verificationRuntime:verify,status:{[weak self] text in guard let self=self,self.token===token,token.current else{return};self.status(text)})
     self.signing=controller;self.signingWorkers.append(controller);controller.begin(offer){[weak self,weak controller] receipt in reply.finish(receipt);if let controller=controller{controller.drain{DispatchQueue.main.async{self?.signingWorkers.removeAll{$0===controller}}}};guard let self=self,self.token===token else{return};self.signReply=nil;self.finish(token)}
    }
   }
  }
 }
 func importCertificate(){prepare(importing:true)}
 func manageCertificates(){prepare(importing:false)}
 private func prepare(importing:Bool){
  guard !retired,!busy,host.isRunning,host.accountsIfEstablished != nil,window != nil else{return}
  let token=NativeCertificatePresentationLifetime();self.token=token;busy=true;busyChanged(true)
  status("Lokale Zertifikatverwaltung wird vorbereitet …")
  let make=makeStore
  workerQueue.async{
   let result=Result{try make({token.current})}
   DispatchQueue.main.async{
    guard self.token===token,token.current,!self.retired else{return}
    guard self.host.isRunning,let accounts=self.host.accountsIfEstablished,let window=self.window else{
     self.status("Die lokale Kontenverbindung ist nicht mehr verfügbar. Starte Outlook Lokal erneut.")
     self.finish(token);return
    }
    switch result{
    case .failure:
     self.status("Die private Zertifikatablage ist nicht verfügbar. Prüfe den lokalen Programmordner und starte den Vorgang erneut.")
     self.finish(token)
    case .success(let store):
     let report:(String)->Void={ [weak self] message in
      guard let self=self,self.token===token,token.current else{return};self.status(message)
     }
     let ended:()->Void={ [weak self] in self?.finish(token) }
     if importing{
      let controller=NativePfxSetupController(parent:window,accounts:accounts,
       worker:NativePfxWorkerParent(runtime:self.runtime),store:store,status:report,ended:ended)
      self.setup=controller;controller.begin()
     }else{
      let controller=NativeIdentityManagementController(parent:window,accounts:accounts,store:store,status:report,ended:ended)
      self.management=controller;controller.begin()
     }
    }
   }
  }
 }
 private func finish(_ token:NativeCertificatePresentationLifetime){
  guard self.token===token else{return};token.retire();self.token=nil;busy=false;busyChanged(false)
 }
 func cancel(){
  // Keep the token current while synchronous cancellation reports a possibly
  // dispatched commit; never replace that with a blanket rollback promise.
  let old=token;setup?.cancel();management?.cancel();signing?.cancel();signReply?.finish(nil);signReply=nil;old?.retire()
  token=nil;busy=false;busyChanged(false)
 }
 func retire(){guard !retired else{return};retired=true;cancel()}
 // After retire, no fresh presentation or worker job can be admitted. Markers
 // include previous workers' kill/reap defers; completion itself is off-main.
 func whenWorkDrained(_ completion:@escaping @Sendable ()->Void){
  guard retired else{return}
  let pending=DispatchGroup();pending.enter()
  workerQueue.async{pending.leave()}
  if let setup=setup{pending.enter();setup.drainWork{pending.leave()}}
  if let management=management{pending.enter();management.drainWork{pending.leave()}}
  for controller in signingWorkers{pending.enter();controller.drain{pending.leave()}}
  pending.notify(queue:.global(qos:.utility),execute:completion)
 }
}
