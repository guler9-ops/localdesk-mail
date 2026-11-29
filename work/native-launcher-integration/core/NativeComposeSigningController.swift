import AppKit

private final class NativeComposePresentation:@unchecked Sendable {
 let accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfx:NativeCmsRuntime,verify:NativeCmsRuntime
 init(accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfx:NativeCmsRuntime,verify:NativeCmsRuntime){self.accounts=accounts;self.store=store;self.pfx=pfx;self.verify=verify}
 private let lock=NSLock();private var alive=true,broker:NativeComposeSigningBroker?
 var current:Bool{lock.lock();defer{lock.unlock()};return alive}
 func attach(_ value:NativeComposeSigningBroker)->Bool{lock.lock();let valid=alive;if valid{broker=value};lock.unlock();if !valid{value.cancel()};return valid}
 func cancel(){lock.lock();alive=false;let b=broker;broker=nil;lock.unlock();b?.cancel()}
}
// Native-only composition: caller supplies actual established NIA and private
// store/runtime, never renderer identity objects or password fields.
@MainActor final class NativeComposeSigningController {
 private weak var window:NSWindow?
 private let accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfx:NativeCmsRuntime,verify:NativeCmsRuntime
 private let status:(String)->Void
 private let queue=DispatchQueue(label:"outlook.compose.native-sign",qos:.userInitiated)
 private var run:NativeComposePresentation?,offer:NativeSigningOffer?,complete:((NativeComposeSignedReceipt?)->Void)?,alert:NSAlert?
 private weak var password:NSSecureTextField?
 init(window:NSWindow,accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,pfxRuntime:NativeCmsRuntime,verificationRuntime:NativeCmsRuntime,status:@escaping(String)->Void){self.window=window;self.accounts=accounts;self.store=store;pfx=pfxRuntime;verify=verificationRuntime;self.status=status}
 func begin(_ offer:NativeSigningOffer,complete:@escaping(NativeComposeSignedReceipt?)->Void){
  guard run==nil,let window=window,window.isVisible,window.attachedSheet==nil,offer.locallyAlive() else{complete(nil);return};let token=NativeComposePresentation(accounts:accounts,store:store,pfx:pfx,verify:verify);run=token;self.offer=offer;self.complete=complete
  offer.whenCancelled{[weak self]in token.cancel();DispatchQueue.main.async{guard let self=self,self.run===token else{return};self.finish(token,nil)}}
  window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true);status("Die genaue Nachricht wird für die native Signaturfreigabe geprüft …")
  guard run===token,token.current,window.isVisible,window.attachedSheet==nil,offer.locallyAlive() else{finish(token,nil);return}
  queue.async{let result=Result{let broker=try NativeComposeSigningBroker(request:offer.request,accounts:token.accounts,store:token.store,pfxRuntime:token.pfx,verifyRuntime:token.verify,requestCurrent:{token.current && offer.current()},requestAlive:{token.current && offer.locallyAlive()});guard token.attach(broker) else{throw NativeComposeSignError.unavailable};return (broker,try broker.read())};DispatchQueue.main.async{guard self.run===token,token.current else{return};switch result{case .failure:self.status("Nicht signiert. Prüfe die Kontoverbindung und öffne die Signaturvorbereitung erneut. Die Nachricht wurde nicht gesendet.");self.finish(token,nil);case .success(let (broker,snapshot)):self.choose(token,offer,broker,snapshot.entries)}}}
 }
 private func choose(_ token:NativeComposePresentation,_ offer:NativeSigningOffer,_ broker:NativeComposeSigningBroker,_ entries:[IdentityPublicEntry]){
  guard run===token,token.current,let window=window,window.isVisible,window.attachedSheet==nil else{finish(token,nil);return};guard !entries.isEmpty else{status("Für dieses Konto fehlt ein passendes lokales Signaturzertifikat. Importiere deine Zertifikatdatei über die Zertifikatverwaltung. Die E-Mail bleibt geöffnet.");finish(token,nil);return}
  let prompt=NSAlert();prompt.messageText="Nachricht digital signieren";prompt.informativeText=offer.preview+"\n\nDie Nachricht wird nicht verschlüsselt und bleibt lesbar. Wähle deine lokale Zertifikatidentität. Das Passwort bleibt auf diesem Mac. Es wird nicht gespeichert."
  prompt.addButton(withTitle:"Signieren");prompt.addButton(withTitle:"Abbrechen")
  let content=NSView(frame:NSRect(x:0,y:0,width:520,height:250)),popup=NSPopUpButton(frame:NSRect(x:0,y:215,width:520,height:28)),menu=NSMenu()
  for (i,entry) in entries.enumerated(){let item=NSMenuItem(title:(entry.subject ?? entry.mailbox)+" · SHA-256 "+entry.fingerprint+" · "+String(i+1),action:nil,keyEquivalent:"");item.tag=i;item.toolTip=entry.mailbox+" · SHA-256 "+entry.fingerprint;menu.addItem(item)}
  popup.menu=menu;popup.selectItem(at:0);popup.setAccessibilityLabel("Zertifikat für diese Signatur")
  let field=NSSecureTextField(frame:NSRect(x:0,y:176,width:520,height:26));field.placeholderString="Passwort der lokalen Zertifikatidentität";field.setAccessibilityLabel("Passwort der lokalen Zertifikatidentität")
  let scroll=NSScrollView(frame:NSRect(x:0,y:0,width:520,height:160));scroll.hasVerticalScroller=true;scroll.borderType = .bezelBorder
  let text=NSTextView(frame:scroll.contentView.bounds);text.isEditable=false;text.isSelectable=true;text.string=String(decoding:offer.request.content,as:UTF8.self);text.setAccessibilityLabel("Exakter MIME-Inhalt der vorbereiteten Signatur");scroll.documentView=text
  content.addSubview(popup);content.addSubview(field);content.addSubview(scroll);prompt.accessoryView=content;prompt.window.initialFirstResponder=field;alert=prompt;password=field
  guard run===token,token.current,window.isVisible,window.attachedSheet==nil else{finish(token,nil);return}
  prompt.beginSheetModal(for:window){[weak self] reply in
   let secret=Data(field.stringValue.utf8);field.stringValue=""
   guard let self=self,self.run===token,token.current,self.alert===prompt else{return};self.alert=nil;self.password=nil
   guard reply == .alertFirstButtonReturn,let selected=popup.selectedItem,entries.indices.contains(selected.tag),popup.indexOfSelectedItem==selected.tag,!secret.isEmpty,secret.count<=1024,!secret.contains(0) else{self.finish(token,nil);return}
   let entry=entries[selected.tag]
   self.queue.async{var bytes=secret;defer{bytes.resetBytes(in:bytes.startIndex..<bytes.endIndex)};let result=Result{guard token.current else{throw NativeComposeSignError.unavailable};return try broker.sign(identityID:entry.id,generation:entry.generation,password:bytes,acknowledge:true)};DispatchQueue.main.async{guard self.run===token,token.current else{return};switch result{case .success(let receipt):self.status("Signatur unabhängig geprüft. Der genaue Versand benötigt noch die einmalige aktuelle Freigabe.");self.finish(token,receipt);case .failure:self.status("Nicht signiert. Prüfe Passwort, Zertifikat und Kontoverbindung. Die Nachricht wurde nicht gesendet und bleibt erhalten.");self.finish(token,nil)}}}
  }
 }
 private func finish(_ token:NativeComposePresentation,_ receipt:NativeComposeSignedReceipt?){
  guard run===token else{return};run=nil;password?.stringValue="";password=nil;let prompt=alert;alert=nil;if let prompt=prompt,let window=window,prompt.window.sheetParent===window{window.endSheet(prompt.window,returnCode:.alertSecondButtonReturn);prompt.window.orderOut(nil)}
  let callback=complete;complete=nil;offer=nil;if receipt==nil{token.cancel()};callback?(receipt)
 }
 func cancel(){guard let token=run else{return};offer?.cancel();finish(token,nil)}
 func drain(_ callback:@escaping @Sendable ()->Void){queue.async(execute:callback)}
}
