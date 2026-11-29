import AppKit

private final class NativeProtectionLifetime:@unchecked Sendable {
 private let lock=NSLock();private var alive=true
 var current:Bool{lock.lock();defer{lock.unlock()};return alive}
 func cancel(){lock.lock();alive=false;lock.unlock()}
}
private final class NativeProtectionPresentation:@unchecked Sendable {
 let accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfx:NativeCmsRuntime,cms:NativeCmsRuntime,policy:NativeCmsRuntime,lifetime=NativeProtectionLifetime()
 private let lock=NSLock();private var broker:NativeProtectionBroker?
 init(accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfx:NativeCmsRuntime,cms:NativeCmsRuntime,policy:NativeCmsRuntime){self.accounts=accounts;self.store=store;self.pfx=pfx;self.cms=cms;self.policy=policy}
 func attach(_ value:NativeProtectionBroker)->Bool{lock.lock();let yes=lifetime.current;if yes{broker=value};lock.unlock();if !yes{value.cancel()};return yes}
 func cancel(){lifetime.cancel();lock.lock();let value=broker;broker=nil;lock.unlock();value?.cancel()}
}
// Root supplies the actual admitted accounts/store/runtimes and its own window.
// No certificate/password object is accepted from the renderer or HTTP route.
@MainActor final class NativeProtectionController {
 private weak var window:NSWindow?
 private let accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfx:NativeCmsRuntime,cms:NativeCmsRuntime,policy:NativeCmsRuntime
 private let status:(String)->Void,queue=DispatchQueue(label:"outlook.native.manual-protection",qos:.userInitiated)
 private var run:NativeProtectionPresentation?,offer:NativeProtectionOffer?,complete:((NativeProtectionApproval?)->Void)?,alert:NSAlert?
 private weak var password:NSSecureTextField?
 init(window:NSWindow,accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfxRuntime:NativeCmsRuntime,cmsRuntime:NativeCmsRuntime,policyRuntime:NativeCmsRuntime,status:@escaping(String)->Void){self.window=window;self.accounts=accounts;self.store=store;pfx=pfxRuntime;cms=cmsRuntime;policy=policyRuntime;self.status=status}
 func begin(_ offer:NativeProtectionOffer,complete:@escaping(NativeProtectionApproval?)->Void){
  guard run==nil,let window,window.isVisible,window.attachedSheet==nil,offer.locallyAlive(),offer.legacyDecryption==nil,(offer.encryption != nil) != (offer.decryption != nil) else{complete(nil);return}
  let token=NativeProtectionPresentation(accounts:accounts,store:store,pfx:pfx,cms:cms,policy:policy),lifetime=token.lifetime;run=token;self.offer=offer;self.complete=complete
  window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true);status("Die genaue Nachricht, Kontoquelle und Zertifikate werden geprüft …")
  offer.whenCancelled{[weak self,weak token]in lifetime.cancel();token?.cancel();DispatchQueue.main.async{guard let self,let token,self.run===token else{return};self.finish(token,nil)}}
  guard run===token,lifetime.current,window.isVisible,window.attachedSheet==nil,offer.locallyAlive() else{finish(token,nil);return}
  queue.async{let result=Result{
   let broker=try NativeProtectionBroker(encryption:offer.encryption,decryption:offer.decryption,accounts:token.accounts,store:token.store,pfxRuntime:token.pfx,cmsRuntime:token.cms,policyRuntime:token.policy,requestCurrent:{lifetime.current && offer.current()},requestAlive:{lifetime.current && offer.locallyAlive()})
   guard token.attach(broker) else{throw NativeProtectionError.cancelled};return (broker,try broker.read())
  };DispatchQueue.main.async{guard self.run===token,lifetime.current else{return};switch result{case .failure:self.status("Nicht freigegeben. Prüfe Kontoverbindung, Empfängerzertifikate und vertrauenswürdige Aussteller. Die E-Mail und ihr Original bleiben erhalten.");self.finish(token,nil);case .success(let (broker,snapshot)):self.choose(token,offer,broker,snapshot.entries)}}}
 }
 private func choose(_ token:NativeProtectionPresentation,_ offer:NativeProtectionOffer,_ broker:NativeProtectionBroker,_ entries:[IdentityPublicEntry]){
  guard run===token,token.lifetime.current,let window,window.isVisible,window.attachedSheet==nil else{finish(token,nil);return}
  guard !entries.isEmpty else{status("Für das eigene Konto fehlt die passende lokale Zertifikatidentität. Öffne die native Zertifikatverwaltung und importiere sie bewusst; die E-Mail bleibt geöffnet.");finish(token,nil);return}
  let decrypt=offer.decryption != nil,needsPassword=decrypt || offer.encryption?.sign==true,prompt=NSAlert()
  prompt.messageText=decrypt ? "Gespeichertes Original bewusst entschlüsseln":offer.encryption?.sign==true ? "Signieren und anschließend verschlüsselt senden":"Verschlüsselten Versand freigeben"
  prompt.informativeText=offer.preview+"\n\n"+(needsPassword ? "Wähle deine lokale Identität und gib ihr Passwort neu ein. Das Passwort wird nicht gespeichert oder an den Browser gesendet.":"Wähle deine lokale Identität für die eigene Lesekopie. Zum öffentlichen Verschlüsseln ist kein Passwort erforderlich. Gespeicherte Entwürfe und lokale Sicherungen werden dadurch nicht verschlüsselt.")
  prompt.addButton(withTitle:decrypt ? "Nur diese Ansicht entschlüsseln":"Diesen verschlüsselten Versand freigeben");prompt.addButton(withTitle:"Abbrechen")
  let content=NSView(frame:NSRect(x:0,y:0,width:540,height:needsPassword ? 85:45)),popup=NSPopUpButton(frame:NSRect(x:0,y:needsPassword ? 50:10,width:540,height:28)),menu=NSMenu(),placeholder=NSMenuItem(title:"Eigene Zertifikatidentität bewusst auswählen",action:nil,keyEquivalent:"")
  placeholder.tag = -1;placeholder.isEnabled=false;menu.addItem(placeholder)
  for (index,entry) in entries.enumerated(){let item=NSMenuItem(title:entry.mailbox+" · SHA-256 "+entry.fingerprint+" · Identität "+String(index+1),action:nil,keyEquivalent:"");item.tag=index;menu.addItem(item)}
  popup.menu=menu;popup.selectItem(at:0);popup.setAccessibilityLabel(decrypt ? "Eigene Identität zum Entschlüsseln":"Eigene Zertifikatidentität für die Lesekopie");content.addSubview(popup)
  var field:NSSecureTextField?
  if needsPassword{let secure=NSSecureTextField(frame:NSRect(x:0,y:10,width:540,height:26));secure.placeholderString="Passwort der eigenen Zertifikatidentität";secure.setAccessibilityLabel("Passwort der eigenen Zertifikatidentität");content.addSubview(secure);field=secure;password=secure;prompt.window.initialFirstResponder=secure}
  prompt.accessoryView=content;alert=prompt
  guard run===token,token.lifetime.current,window.isVisible,window.attachedSheet==nil else{finish(token,nil);return}
  prompt.beginSheetModal(for:window){[weak self] reply in
   let secret=field.map{Data($0.stringValue.utf8)};field?.stringValue=""
   guard let self,self.run===token,token.lifetime.current,self.alert===prompt else{return};self.alert=nil;self.password=nil
   guard reply == .alertFirstButtonReturn,let selected=popup.selectedItem,entries.indices.contains(selected.tag),popup.indexOfSelectedItem==selected.tag+1,!needsPassword || secret.map({!$0.isEmpty && $0.count<=1024 && !$0.contains(0)})==true else{self.finish(token,nil);return}
   let selectedEntry=entries[selected.tag]
   self.queue.async{var bytes=secret;defer{if bytes != nil{bytes!.resetBytes(in:bytes!.startIndex..<bytes!.endIndex)}};let result=Result<NativeProtectionApproval,Error>{
    guard token.lifetime.current else{throw NativeProtectionError.cancelled}
    if decrypt{return .decrypted(try broker.decrypt(identityID:selectedEntry.id,generation:selectedEntry.generation,password:bytes!,acknowledge:true))}
    return .encrypted(try broker.protect(identityID:selectedEntry.id,generation:selectedEntry.generation,password:bytes,acknowledge:true))
   };DispatchQueue.main.async{guard self.run===token,token.lifetime.current else{return};switch result{case .success(let approval):self.status(decrypt ? "Entschlüsselung authentifiziert. Nur die unveränderte Originalansicht darf den Inhalt jetzt anzeigen.":"Verschlüsselung erstellt. Der genaue Versand benötigt noch die einmalige aktuelle Quellenprüfung.");self.finish(token,approval);case .failure:self.status("Nicht freigegeben. Prüfe Passwort, Zertifikat und Kontoverbindung. Es gibt keinen unverschlüsselten Ersatzversand; das Original bleibt unverändert.");self.finish(token,nil)}}}
  }
 }
 private func finish(_ token:NativeProtectionPresentation,_ approval:NativeProtectionApproval?){
  guard run===token else{return};run=nil;password?.stringValue="";password=nil;let prompt=alert;alert=nil
  if let prompt,let window,prompt.window.sheetParent===window{window.endSheet(prompt.window,returnCode:.alertSecondButtonReturn);prompt.window.orderOut(nil)}
  let callback=complete;complete=nil;offer=nil;if approval==nil{token.cancel()};callback?(approval)
 }
 func cancel(){guard let token=run else{return};token.cancel();offer?.cancel();finish(token,nil)}
 func drain(_ callback:@escaping @Sendable ()->Void){queue.async(execute:callback)}
}
