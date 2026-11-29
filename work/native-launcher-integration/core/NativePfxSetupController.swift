import AppKit

// A single native presentation lifetime. Local cancellation is immediate;
// authoritative account queries are only made by the worker queue.
// Only this locked state carrier crosses queues. The NIA client serializes its
// own IPC and owns independent state/IO locks; no AppKit object is stored here.
private final class NativePfxSetupRun: @unchecked Sendable {
 private let lock=NSLock()
 private var retired=false
 private var handle:NativeAccountHandle?
 private var broker:NativePfxSetupBroker?
 private let accounts:NativeIdentityAccounts
 init(_ accounts:NativeIdentityAccounts){self.accounts=accounts}
 var current:Bool{lock.lock();defer{lock.unlock()};return !retired}
 func attach(_ value:NativeAccountHandle)->Bool{
  lock.lock();let allowed = !retired;if allowed{handle=value};lock.unlock()
  if !allowed{accounts.release(value)};return allowed
 }
 func attach(_ value:NativePfxSetupBroker)->Bool{
  lock.lock();let allowed = !retired;if allowed{broker=value};lock.unlock()
  if !allowed{value.cancel()};return allowed
 }
 func context()->IdentityImportContext?{
  lock.lock();let h=retired ? nil:handle;lock.unlock()
  guard let h=h,let c=accounts.current(h),current else{return nil}
  return IdentityImportContext(owner:c.owner,accountSource:c.accountSource,mailbox:c.mailbox,generation:c.generation)
 }
 @discardableResult func cancel()->Bool{
  lock.lock();retired=true;let h=handle,b=broker;handle=nil;broker=nil;lock.unlock()
  let uncommitted=b?.cancel() ?? true
  if let h=h{accounts.release(h)};return uncommitted
 }
 deinit{cancel()}
}

// Native sheets only. Caller supplies the pinned worker, private store and an
// already-established private NIA client, never browser-provided authority.
// Inactive integration candidate: not yet wired into Launcher or the bundle.
@MainActor final class NativePfxSetupController {
 private let ended:()->Void
 private weak var parent:NSWindow?
 private let accounts:NativeIdentityAccounts,worker:NativePfxWorkerParent,store:PrivateIdentityBlobStore
 private let sheets:NativePfxSetupSheets
 private let queue=DispatchQueue(label:"outlook.native.pfx.setup",qos:.userInitiated)
 private var run:NativePfxSetupRun?
 private var choice:NSAlert?
 private var committing=false
 private let status:(String)->Void
 init(parent:NSWindow,accounts:NativeIdentityAccounts,worker:NativePfxWorkerParent,
      store:PrivateIdentityBlobStore,status:@escaping(String)->Void,ended:@escaping()->Void={}){
  self.ended=ended;self.parent=parent;self.accounts=accounts;self.worker=worker;self.store=store;self.status=status
  sheets=NativePfxSetupSheets(parent:parent)
 }
 func begin(){
  guard run==nil,let parent=parent,parent.isVisible,parent.attachedSheet==nil else{ended();return}
  let token=NativePfxSetupRun(accounts);run=token;status("Konten werden geladen …")
  guard active(token),parent.isVisible,parent.attachedSheet==nil else{cancel();return}
  perform(token,{try self.accounts.list()}){rows in
   guard !rows.isEmpty else{self.fail(token,"Richte zuerst ein E-Mail-Konto ein.");return}
   self.select(token,title:"Zertifikat für welches Konto?",message:"Wähle das Konto, zu dem deine Zertifikatdatei gehört.",
    labels:rows.map{"\($0.mailbox) · \($0.connectionHint)"},button:"Weiter"){index in
    let selected=rows[index]
    guard selected.supportsProtectedIdentity else{self.fail(token,"Zertifikate für internationale Postfachnamen sind noch nicht freigegeben. Es wird keine Zuordnung übernommen.");return}
    guard !selected.needsReconnect else{self.fail(token,"Verbinde dieses Konto zuerst erneut.");return}
    self.perform(token,{
     guard let handle=try self.accounts.open(accountId:selected.accountId) else{throw NativePfxSetupError.unavailable}
     // The chosen row is a display snapshot. A fresh handle for a replacement
     // account must never silently change what the user selected.
     guard handle.context.accountSource==selected.accountSource,handle.context.mailbox==selected.mailbox else{
      self.accounts.release(handle);throw NativePfxSetupError.unavailable
     }
     guard token.attach(handle),token.context() != nil else{throw NativePfxSetupError.unavailable}
    }){_ in self.chooseFile(token,mailbox:selected.mailbox)}
   }
  }
 }
 private func chooseFile(_ token:NativePfxSetupRun,mailbox:String){
  status("Wähle deine Zertifikatdatei.")
  sheets.chooseFile(uiCurrent:{token.current}){url in
   guard self.active(token) else{return}
   guard let url=url else{self.cancel();return}
   self.perform(token,{try NativePfxFileReader.read(url,current:{token.context() != nil})}){file in
    self.sheets.password(mailbox:mailbox,fileName:file.displayName,uiCurrent:{token.current}){result in
     guard self.active(token) else{return}
     guard let result=result else{self.cancel();return}
     switch result{
     case .failure(let error):self.fail(token,error.localizedDescription)
     case .success(let password):
      self.status("Zertifikatdatei wird geprüft …")
      self.perform(token,{
       let broker=try NativePfxSetupBroker(parent:self.worker,store:self.store,file:file,password:password,context:{[weak token]in token?.context()})
       guard token.attach(broker) else{throw NativePfxSetupError.unavailable}
       return (broker,try broker.inspect())
      }){broker,identities in self.chooseCertificate(token,broker:broker,identities:identities)}
     }
    }
   }
  }
 }
 private func chooseCertificate(_ token:NativePfxSetupRun,broker:NativePfxSetupBroker,identities:[NativePfxInspectedIdentity]){
  let eligible=identities.filter{$0.mailboxMatches && !$0.certificateAuthority && ($0.signAllowed || $0.decryptAllowed)}
  guard !eligible.isEmpty else{fail(token,"Diese Datei enthält kein nutzbares Zertifikat für das gewählte Konto.");return}
  let labels=eligible.map{identity -> String in
   let subject=(try? NativePublicCertificate(der:identity.certificateDER).subject) ?? "Zertifikat"
   return "\(subject) · SHA-256: \(identity.fingerprint)"
  }
  select(token,title:"Zertifikat auswählen",message:"Vergleiche den SHA-256-Fingerabdruck mit deinen Zertifikatunterlagen. Die Auswahl wird anschließend noch einmal geprüft.",labels:labels,button:"Prüfen"){index in
   self.perform(token,{try broker.prepare(fingerprint:eligible[index].fingerprint)}){preview in
    let operations=[preview.signAllowed ? "Signieren":nil,preview.decryptAllowed ? "Entschlüsseln":nil].compactMap{$0}.joined(separator:", ")
    self.select(token,title:"Zertifikat speichern?",message:"Konto: \(preview.commit.mailbox)\nZertifikat: \(preview.subject)\nSHA-256: \(preview.commit.fingerprint)\nNutzbar für: \(operations)\n\nDie Zertifikatdatei wird verschlüsselt lokal gespeichert. Ihr Passwort wird nicht gespeichert. Dies aktiviert keine automatische Verwendung.",labels:nil,button:"Lokal speichern"){_ in
     self.committing=true;self.status("Zertifikat wird gespeichert …")
     self.perform(token,{try broker.confirm(preview)}){_ in
      self.committing=false;self.finish(token,"Das Zertifikat wurde für \(preview.commit.mailbox) gespeichert.")
     }
    }
   }
  }
 }
 private func active(_ token:NativePfxSetupRun)->Bool{run===token && token.current}
 private func perform<T>(_ token:NativePfxSetupRun,_ operation:@escaping()throws->T,_ complete:@escaping(T)->Void){
  queue.async{
   let result=Result{guard token.current else{throw NativePfxSetupError.unavailable};return try operation()}
   DispatchQueue.main.async{
    guard self.active(token) else{return}
    switch result{
    case .success(let value):complete(value)
    case .failure(let error):
     let message:String
     if case IdentityRegistryCommitError.acceptedButUnavailable=error{message="Die Speicherung wurde übernommen, konnte aber nicht abschließend bestätigt werden. Prüfe die gespeicherten Zertifikate vor einem erneuten Import."}
     else if self.committing{message="Die Speicherung konnte nicht bestätigt werden. Prüfe die gespeicherten Zertifikate vor einem erneuten Import."}
     else{message="Der Zertifikatimport konnte nicht fortgesetzt werden. Prüfe Konto, Datei und Passwort und starte ihn erneut."}
     self.fail(token,message)
    }
   }
  }
 }
 private func select(_ token:NativePfxSetupRun,title:String,message:String,labels:[String]?,button:String,complete:@escaping(Int)->Void){
  guard active(token),let parent=parent,parent.isVisible,parent.attachedSheet==nil,choice==nil else{cancel();return}
  let alert=NSAlert();alert.messageText=title;alert.informativeText=message
  alert.addButton(withTitle:button);alert.addButton(withTitle:"Abbrechen")
  var popup:NSPopUpButton?
  if let labels=labels{
   guard !labels.isEmpty else{cancel();return}
   let view=NSPopUpButton(frame:NSRect(x:0,y:0,width:480,height:28)),menu=NSMenu()
   // addItems(withTitles:) coalesces duplicate titles. Explicit menu items keep
   // the selected source index intact even for duplicate mailbox/server labels.
   for (index,label) in labels.enumerated(){
    let duplicate=labels.filter{$0==label}.count>1
    let title=duplicate ? "\(label) · Verbindung \(index+1)":label
    let item=NSMenuItem(title:title,action:nil,keyEquivalent:"");item.tag=index;menu.addItem(item)
   }
   view.menu=menu;view.selectItem(at:0)
   view.setAccessibilityLabel(title);alert.accessoryView=view;popup=view
  }
  choice=alert
  guard active(token),parent.isVisible,parent.attachedSheet==nil else{cancel();return}
  alert.beginSheetModal(for:parent){response in
   guard self.choice===alert else{return};self.choice=nil
   guard self.active(token) else{return}
   guard response == .alertFirstButtonReturn else{self.cancel();return}
   if let popup=popup,let labels=labels{
    guard let selected=popup.selectedItem,labels.indices.contains(selected.tag),
          popup.indexOfSelectedItem==selected.tag else{self.cancel();return}
    complete(selected.tag)
   }else{complete(0)}
  }
 }
 private func finish(_ token:NativePfxSetupRun,_ message:String){
  guard run===token else{return};run=nil;committing=false;token.cancel();status(message);ended()
 }
 private func fail(_ token:NativePfxSetupRun,_ message:String){finish(token,message)}
 // Host must call on window close, app shutdown, session/source replacement and
 // explicit cancel. Outstanding commits retain their honest uncertain outcome.
 func cancel(){
  guard let token=run else{return};run=nil
  let saving=committing;committing=false;let uncommitted=token.cancel()
  sheets.cancel();let alert=choice;choice=nil
  if let alert=alert,let parent=parent,alert.window.sheetParent===parent{parent.endSheet(alert.window,returnCode:.alertSecondButtonReturn);alert.window.orderOut(nil)}
  status(saving && !uncommitted ? "Der Import wurde geschlossen. Eine bereits laufende Speicherung kann noch abgeschlossen werden. Prüfe die gespeicherten Zertifikate.":"Zertifikatimport abgebrochen.");ended()
 }
 // Host calls only after cancel/retire: the marker observes all earlier
 // synchronous worker operations returning through their own child reapers.
 func drainWork(_ completion:@escaping @Sendable ()->Void){queue.async(execute:completion)}
}
