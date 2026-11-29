import Foundation
import AppKit
import WebKit

// Outer native lifecycle. This class is not a browser fallback or a test host.
// It can only open once the actual private Native host has established NIA and
// supplied its own mail-control lane after compiled resource admission.
@available(macOS 14.0, *)
final class NativeMailWindowController:NSObject,NSWindowDelegate {
 let window:NSWindow
 private let document:NativeMailIsolatedWebView
 private let host:NativeIdentityHost
 private var closing=false,allowClose=false,cleaned=false
 private var completions:[(Bool)->Void]=[]
 private let didClose:()->Void

 init(host:NativeIdentityHost,specification:NativeIdentityLaunchSpecification,pairingURL:URL,didClose:@escaping()->Void)throws{
  precondition(Thread.isMainThread)
  guard host.isRunning,let control=host.mailProfileControlIfEstablished,control.isLive,
        specification.mailProfile,NativeMailProfileHostResources.complete(specification),let buildId=specification.mailProfileBuildId,
        var parts=URLComponents(url:pairingURL,resolvingAgainstBaseURL:false),parts.scheme=="http",parts.host=="127.0.0.1",let port=parts.port,(1024...65535).contains(port),parts.path=="/",parts.query==nil,parts.user==nil,parts.password==nil,let fragment=parts.percentEncodedFragment,
        let pairs=URLComponents(string:"?"+fragment)?.queryItems,pairs.filter({$0.name=="bridge"}).count==1,let key=pairs.first(where:{$0.name=="bridge"})?.value,key.utf8.count==64,key.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}) else{throw NativeMailProfileFailure.unavailable}
  parts.fragment=nil;guard let entry=parts.url else{throw NativeMailProfileFailure.unavailable}
  let support=FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask).first
  guard let support else{throw NativeMailProfileFailure.unavailable}
  let directory=support.appendingPathComponent("Outlook Lokal",isDirectory:true).appendingPathComponent("Isolated Mail Profiles",isDirectory:true).appendingPathComponent(String(port),isDirectory:true)
  try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
  let lease=try NativeMailProfileLease(directory:directory)
  let transitionFactory:((NativeMailIsolatedWebView)throws->NativeMailBuildTransitionService)?
  if let reviewed=specification.mailProfileReviewedBuildIds{
   // This list is supplied only by compiled NativeResourcePins. A malformed
   // policy fails startup; it never falls back to a service-less bootstrap.
   guard Set(reviewed).count==reviewed.count else{throw NativeMailBuildMarkerFailure.corrupt}
   let policy=try NativeMailBuildTransitionPolicy(currentBuildId:buildId,reviewedBuildIds:Set(reviewed))
   transitionFactory={ d in
    guard lease.isLive,d.profileId==lease.identifier.uuidString.lowercased() else{throw NativeMailBuildMarkerFailure.unavailable}
    let store=try NativeMailBuildTransitionMarkerStore(directory:directory,profileId:d.profileId,assertLifetime:{lease.isLive})
    return try NativeMailBuildTransitionService(document:d,policy:policy,markerStore:store)
   }
  }else{transitionFactory=nil}
  let broker=NativeMailSourceBroker(control:control,origin:"http://127.0.0.1:\(port)",buildId:buildId,buildTransitionFactory:transitionFactory)
  document=try NativeMailIsolatedWebView(lease:lease,control:control,entryURL:entry,buildId:buildId,pairingKey:key,broker:broker,admitted:{host.isRunning && host.mailProfileControlIfEstablished===control && control.isLive && lease.isLive})
  self.host=host;self.didClose=didClose
  window=NSWindow(contentRect:NSRect(x:0,y:0,width:1320,height:860),styleMask:[.titled,.closable,.miniaturizable,.resizable,.fullSizeContentView],backing:.buffered,defer:false)
  super.init()
  window.title="Outlook Lokal";window.minSize=NSSize(width:900,height:620);window.titlebarAppearsTransparent=true;window.isReleasedWhenClosed=false;window.delegate=self
  let content=NSView(frame:.zero);window.contentView=content
  guard let layout=window.contentLayoutGuide as? NSLayoutGuide else{document.destroyAfterRevocation();throw NativeMailProfileFailure.unavailable}
  document.view.translatesAutoresizingMaskIntoConstraints=false;content.addSubview(document.view)
  NSLayoutConstraint.activate([document.view.topAnchor.constraint(equalTo:layout.topAnchor),document.view.leadingAnchor.constraint(equalTo:content.leadingAnchor),document.view.trailingAnchor.constraint(equalTo:content.trailingAnchor),document.view.bottomAnchor.constraint(equalTo:content.bottomAnchor)])
  window.center()
  do{try document.load()}catch{document.destroyAfterRevocation();window.contentView=nil;throw error}
 }
 func show(){precondition(Thread.isMainThread);guard !allowClose else{return};window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)}
 func showReminder(_ destination:[URLQueryItem],completion:@escaping(Bool)->Void){
  precondition(Thread.isMainThread)
  let allowed:Set<String>=["reminderDavToken","reminderItem","reminderDay","reminderKind"]
  guard !closing,!allowClose,document.isLive,!destination.isEmpty,destination.count<=4,Set(destination.map{$0.name}).count==destination.count,destination.allSatisfy({allowed.contains($0.name) && $0.value != nil && ($0.value?.utf8.count ?? 0)<=1024}) else{completion(false);return}
  let values=Dictionary(uniqueKeysWithValues:destination.map{($0.name,$0.value!)})
  // First wait for the actual original bootstrap without opening a new form.
  // Recheck Native close/context state before dispatching the original action.
  let ready=#"""
const deadline=Date.now()+15000;
while(!globalThis.outlookMailStorageEarlyReady){if(Date.now()>deadline)throw Error('Original Outlook startup unavailable');await new Promise(resolve=>setTimeout(resolve,50));}
await globalThis.outlookMailStorageEarlyReady;return true;
"""#
  document.view.callAsyncJavaScript(ready,arguments:[:],in:nil,in:.page){[weak self] result in
   guard let self,!self.closing,!self.allowClose,self.document.isLive,case .success=result else{completion(false);return}
   let action=#"""
if(values.reminderDavToken){
 if(values.reminderItem||values.reminderDay||values.reminderKind||typeof globalThis.openNativeDavReminderTarget!=='function')throw Error('Invalid native reminder destination');
 await globalThis.openNativeDavReminderTarget(values.reminderDavToken);
}else if(values.reminderItem&&typeof globalThis.openNativeReminderTarget==='function'){
 await globalThis.openNativeReminderTarget(values.reminderItem,values.reminderDay??null,values.reminderKind??null);
}else throw Error('Native reminder destination unavailable');
return true;
"""#
   self.document.view.callAsyncJavaScript(action,arguments:["values":values],in:nil,in:.page){[weak self] result in
    guard let self,!self.closing,!self.allowClose,self.document.isLive,case .success(let value)=result,let accepted=value as? Bool,accepted else{completion(false);return};completion(true)
   }
  }
 }
 func windowShouldClose(_ sender:NSWindow)->Bool{
  precondition(Thread.isMainThread);if allowClose{return true};requestClose{_ in};return false
 }
 // Used both by the close button and the outer application's quit sequencing.
 // Only the latter decides to shut down the common host AFTER this completes.
 func requestClose(_ completion:@escaping(Bool)->Void){
  precondition(Thread.isMainThread)
  if allowClose{completion(true);return}
  guard window.attachedSheet==nil else{completion(false);return}
  completions.append(completion);guard !closing else{return};closing=true
  guard document.isLive else{closeFailed();return}
  // Prelude awaits real controller/SourceLease cleanup and then Native.close
  // RPC. That RPC retires only the document; it never calls back into this method.
  document.view.callAsyncJavaScript("if(!globalThis.outlookMailStoragePrelude || typeof globalThis.outlookMailStoragePrelude.close !== 'function') throw Error('Source cleanup unavailable'); await globalThis.outlookMailStoragePrelude.close(); return true;",arguments:[:],in:nil,in:.page){[weak self] result in
   guard let self else{return}
   if case .success(let value)=result,let ok=value as? Bool,ok{self.finishClose(clean:true)}else{self.closeFailed()}
  }
 }
 private func closeFailed(){
  precondition(Thread.isMainThread)
  let alert=NSAlert();alert.alertStyle = .warning;alert.messageText="Das Mail-Fenster konnte nicht vollständig geschlossen werden."
  alert.informativeText="Lass das Fenster geöffnet, um Eingaben und die Wiederherstellung zu prüfen. Beim erzwungenen Schließen bleiben ungeklärte Aufträge gesperrt; nicht gespeicherte Eingaben können verloren gehen."
  alert.addButton(withTitle:"Geöffnet lassen");alert.addButton(withTitle:"Trotzdem schließen")
  alert.beginSheetModal(for:window){[weak self] response in
   guard let self else{return}
   if response == .alertSecondButtonReturn{self.finishClose(clean:false)}else{self.closing=false;let pending=self.completions;self.completions=[];pending.forEach{$0(false)}}
  }
 }
 private func finishClose(clean:Bool){
  precondition(Thread.isMainThread);guard !allowClose else{return}
  // Forced loss is not reported as successful source cleanup or a rollback.
  // The original persistent source journal remains for explicit recovery.
  cleaned=clean;allowClose=true;document.revoke();window.performClose(nil)
 }
 func windowWillClose(_ notification:Notification){
  precondition(Thread.isMainThread)
  // Release the profile lifetime only after the document has actually been
  // detached and its Source writer/API capability revoked.
  document.revoke();window.contentView=nil;document.destroyAfterRevocation()
  let pending=completions;completions=[];pending.forEach{$0(true)};didClose()
 }
 var completedSourceCleanup:Bool{cleaned}
}
