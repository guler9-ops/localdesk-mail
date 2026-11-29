import AppKit

private final class LegacyReadLifetime:@unchecked Sendable {
 private let lock=NSLock();private var alive=true
 var current:Bool{lock.lock();defer{lock.unlock()};return alive}
 func cancel(){lock.lock();alive=false;lock.unlock()}
}
private final class LegacyReadPresentation:@unchecked Sendable {
 let lifetime=LegacyReadLifetime(),accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,runtime:NativeCmsRuntime
 private let lock=NSLock();private var broker:NativeLegacyReadBroker?
 init(accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,runtime:NativeCmsRuntime){self.accounts=accounts;self.store=store;self.runtime=runtime}
 func attach(_ value:NativeLegacyReadBroker)->Bool{lock.lock();let yes=lifetime.current;if yes{broker=value};lock.unlock();if !yes{value.cancel()};return yes}
 func cancel(){lifetime.cancel();lock.lock();let value=broker;broker=nil;lock.unlock();value?.cancel()}
}
// Separate native presenter: no browser boolean or GCM approval is sufficient.
// Root supplies its actual admitted identity facade and fixed legacy runtime.
@MainActor final class NativeLegacyReadController {
 private weak var window:NSWindow?;private weak var password:NSSecureTextField?
 private let accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,runtime:NativeCmsRuntime,status:(String)->Void
 private let queue=DispatchQueue(label:"outlook.native.legacy-read",qos:.userInitiated)
 private var run:LegacyReadPresentation?,alert:NSAlert?,complete:((NativeProtectionApproval?)->Void)?
 init(window:NSWindow,accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,runtime:NativeCmsRuntime,status:@escaping(String)->Void){self.window=window;self.accounts=accounts;self.store=store;self.runtime=runtime;self.status=status}
 func begin(_ offer:NativeProtectionOffer,complete:@escaping(NativeProtectionApproval?)->Void){
  guard run==nil,let window,window.isVisible,window.attachedSheet==nil,offer.locallyAlive(),let request=offer.legacyDecryption else{complete(nil);return}
  let token=LegacyReadPresentation(accounts:accounts,store:store,runtime:runtime),lifetime=token.lifetime;run=token;self.complete=complete
  window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)
  offer.whenCancelled{[weak self,weak token]in lifetime.cancel();token?.cancel();DispatchQueue.main.async{guard let self,let token,self.run===token else{return};self.finish(token,nil)}}
  status("Die genaue Originalfassung und eigene Kontoquelle werden geprüft …")
  guard run===token,lifetime.current,window.isVisible,window.attachedSheet==nil,offer.locallyAlive() else{finish(token,nil);return}
  queue.async{let result=Result{
   let broker=try NativeLegacyReadBroker(request:request,accounts:token.accounts,store:token.store,runtime:token.runtime,requestCurrent:{lifetime.current&&offer.current()},requestAlive:{lifetime.current&&offer.locallyAlive()});guard token.attach(broker) else{throw NativeLegacyDecryptError.unavailable};return (broker,try broker.read().entries)
  };DispatchQueue.main.async{guard self.run===token,lifetime.current else{return};switch result{case .failure:self.status("Historisches Original nicht freigegeben. Kontoverbindung und eigene lokale Identität prüfen; nichts wurde verändert.");self.finish(token,nil);case .success(let (broker,entries)):self.choose(token,offer,broker,entries)}}}
 }
 private func choose(_ token:LegacyReadPresentation,_ offer:NativeProtectionOffer,_ broker:NativeLegacyReadBroker,_ entries:[IdentityPublicEntry]){
  guard run===token,token.lifetime.current,let window,window.isVisible,window.attachedSheet==nil,!entries.isEmpty else{finish(token,nil);return}
  let prompt=NSAlert();prompt.messageText="Historisches Original · nur passiv lesen"
  prompt.informativeText=offer.preview+"\n\nDieses CBC-Format hat keinen eingebauten Manipulationsnachweis. Auch veränderte Nachrichten können entschlüsselbar sein. Die Anzeige bleibt deshalb passiver Text. Abgelaufene vorhandene eigene Schlüssel können alte Inhalte lesen; dies erteilt keine neue Sendefreigabe."
  prompt.addButton(withTitle:"Nur diese passive Ansicht freigeben");prompt.addButton(withTitle:"Abbrechen")
  let content=NSView(frame:NSRect(x:0,y:0,width:550,height:120)),menu=NSMenu(),popup=NSPopUpButton(frame:NSRect(x:0,y:88,width:550,height:28))
  let placeholder=NSMenuItem(title:"Eigene lokale Identität bewusst auswählen",action:nil,keyEquivalent:"");placeholder.tag = -1;placeholder.isEnabled=false;menu.addItem(placeholder)
  for (index,entry) in entries.enumerated(){let item=NSMenuItem(title:entry.mailbox+" · SHA-256 "+entry.fingerprint+" · Identität "+String(index+1),action:nil,keyEquivalent:"");item.tag=index;menu.addItem(item)}
  popup.menu=menu;popup.selectItem(at:0);popup.setAccessibilityLabel("Eigene Identität für historisches Lesen");content.addSubview(popup)
  let secure=NSSecureTextField(frame:NSRect(x:0,y:50,width:550,height:26));secure.placeholderString="Passwort der eigenen lokalen Identität";secure.setAccessibilityLabel("Passwort für diese historische Lesefreigabe");content.addSubview(secure);password=secure
  let acknowledgment=NSButton(checkboxWithTitle:"Ich bestätige: kein eingebauter Manipulationsnachweis, nur passive Ansicht.",target:nil,action:nil);acknowledgment.frame=NSRect(x:0,y:4,width:550,height:36);acknowledgment.state = .off;content.addSubview(acknowledgment);prompt.accessoryView=content;prompt.window.initialFirstResponder=secure;alert=prompt
  guard run===token,token.lifetime.current,window.isVisible,window.attachedSheet==nil else{finish(token,nil);return}
  prompt.beginSheetModal(for:window){[weak self]response in
   let secret=secure.stringValue.data(using:.utf8);secure.stringValue=""
   guard let self,self.run===token,token.lifetime.current,self.alert===prompt else{return};self.alert=nil;self.password=nil
   guard response == .alertFirstButtonReturn,acknowledgment.state == .on,let chosen=popup.selectedItem,entries.indices.contains(chosen.tag),popup.indexOfSelectedItem==chosen.tag+1,let secret,!secret.isEmpty,secret.count<=1024,!secret.contains(0) else{self.finish(token,nil);return}
   let entry=entries[chosen.tag];self.status("Nur diese historische Originalfassung wird privat gelesen …")
   self.queue.async{let result=Result{try broker.decrypt(identityID:entry.id,generation:entry.generation,password:secret,acknowledge:true,acknowledgeUnauthenticated:true)};DispatchQueue.main.async{guard self.run===token,token.lifetime.current else{return};switch result{case .failure:self.status("Historisches Original konnte nicht freigegeben werden. Kein Inhalt wurde übernommen.");self.finish(token,nil);case .success(let receipt):self.finish(token,.legacyDecrypted(receipt))}}}
  }
 }
 private func finish(_ token:LegacyReadPresentation,_ result:NativeProtectionApproval?){guard run===token else{return};run=nil;password?.stringValue="";password=nil;let prompt=alert;alert=nil;if let sheet=prompt?.window,let window,sheet.sheetParent===window{window.endSheet(sheet,returnCode:.alertSecondButtonReturn)};let completion=complete;complete=nil;if result==nil{token.cancel()};completion?(result)}
 func cancel(){guard let token=run else{return};token.cancel();finish(token,nil)}
 func drain(completion:@escaping()->Void){queue.async{DispatchQueue.main.async(execute:completion)}}
}
