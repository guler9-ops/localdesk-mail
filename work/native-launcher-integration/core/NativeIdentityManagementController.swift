import AppKit

// Locked state carrier only; actual account RPCs remain in the client's own
// bounded IO/state locks. This object contains no AppKit state.
private final class NativeIdentityManagementRun:@unchecked Sendable {
 private let lock=NSLock(),accounts:NativeIdentityAccounts
 private var retired=false,handle:NativeAccountHandle?,broker:NativeIdentityManagementBroker?
 init(_ accounts:NativeIdentityAccounts){self.accounts=accounts}
 var current:Bool{lock.lock();defer{lock.unlock()};return !retired}
 func attach(_ value:NativeAccountHandle)->Bool{lock.lock();let allowed = !retired;if allowed{handle=value};lock.unlock();if !allowed{accounts.release(value)};return allowed}
 func attach(_ value:NativeIdentityManagementBroker)->Bool{lock.lock();let allowed = !retired;if allowed{broker=value};lock.unlock();if !allowed{value.cancel()};return allowed}
 func context()->IdentityImportContext?{lock.lock();let h=retired ? nil:handle;lock.unlock();guard let h=h,let current=accounts.current(h),self.current else{return nil};return IdentityImportContext(owner:current.owner,accountSource:current.accountSource,mailbox:current.mailbox,generation:current.generation)}
 @discardableResult func cancel()->Bool{lock.lock();retired=true;let h=handle,b=broker;handle=nil;broker=nil;lock.unlock();let uncommitted=b?.cancel() ?? true;if let h=h{accounts.release(h)};return uncommitted}
 deinit{cancel()}
}

// Inactive integration candidate. All real queries and registry work run on the
// serial worker; MainActor owns only presentation/local cancellation generation.
@MainActor final class NativeIdentityManagementController {
 private let ended:()->Void
 private weak var parent:NSWindow?
 private let accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,status:(String)->Void
 private let queue=DispatchQueue(label:"outlook.native.identity.management",qos:.userInitiated)
 private var run:NativeIdentityManagementRun?,choice:NSAlert?,committing=false
 init(parent:NSWindow,accounts:NativeIdentityAccounts,store:PrivateIdentityBlobStore,status:@escaping(String)->Void,ended:@escaping()->Void={}){self.ended=ended;self.parent=parent;self.accounts=accounts;self.store=store;self.status=status}
 func begin(){
  guard run==nil,let parent=parent,parent.isVisible,parent.attachedSheet==nil else{ended();return};let token=NativeIdentityManagementRun(accounts);run=token;status("Konten werden geladen …")
  guard active(token),parent.isVisible,parent.attachedSheet==nil else{cancel();return}
  perform(token,{try self.accounts.list()}){rows in
   guard !rows.isEmpty else{self.finish(token,"Richte zuerst ein E-Mail-Konto ein.");return}
   self.select(token,title:"Zertifikate für welches Konto?",message:"Wähle das Konto, dessen lokale Zertifikatzuordnungen du ansehen möchtest.",labels:rows.map{"\($0.mailbox) · \($0.connectionHint)"},button:"Ansehen"){index in
    let selected=rows[index]
    guard selected.supportsProtectedIdentity else{self.finish(token,"Zertifikate für internationale Postfachnamen sind noch nicht freigegeben. Es werden keine Änderungen vorgenommen.");return};guard !selected.needsReconnect else{self.finish(token,"Verbinde dieses Konto zuerst erneut.");return}
    self.perform(token,{
     guard let handle=try self.accounts.open(accountId:selected.accountId) else{throw NativeIdentityManagementError.unavailable}
     guard handle.context.accountSource==selected.accountSource,handle.context.mailbox==selected.mailbox else{self.accounts.release(handle);throw NativeIdentityManagementError.unavailable}
     guard token.attach(handle),token.context() != nil else{throw NativeIdentityManagementError.unavailable}
     let broker=try NativeIdentityManagementBroker(store:self.store,context:{[weak token]in token?.context()});guard token.attach(broker) else{throw NativeIdentityManagementError.unavailable};return (broker,try broker.read())
    }){broker,snapshot in self.show(token,broker:broker,snapshot:snapshot)}
   }
  }
 }
 private func show(_ token:NativeIdentityManagementRun,broker:NativeIdentityManagementBroker,snapshot:IdentityPublicSnapshot){
  guard !snapshot.entries.isEmpty else{finish(token,"Für dieses Konto ist keine lokale Zertifikatzuordnung gespeichert.");return}
  select(token,title:"Gespeicherte Zertifikate",message:"Die Auswahl zeigt nur die lokalen Zuordnungen dieses Kontos. Es werden keine Schlüssel oder Passwörter angezeigt.",labels:snapshot.entries.map{"\($0.subject ?? "Zertifikat") · SHA-256: \($0.fingerprint)"},button:"Entfernen prüfen"){index in
   let selected=snapshot.entries[index]
   self.perform(token,{try broker.prepareRemoval(id:selected.id,generation:selected.generation)}){preview in
    self.select(token,title:"Lokale Zertifikatzuordnung entfernen?",message:"Konto: \(preview.entry.mailbox)\nZertifikat: \(preview.entry.subject ?? "Zertifikat")\nSHA-256: \(preview.entry.fingerprint)\n\nDiese lokale Zuordnung wird entfernt. Das ist keine Sperrung bei einer Zertifizierungsstelle. Verschlüsselte Dateien werden dadurch nicht sicher gelöscht. Bereits versendete Nachrichten bleiben unverändert.",labels:nil,button:"Zuordnung entfernen"){_ in
     self.committing=true;self.status("Die lokale Zuordnung wird entfernt …")
     self.perform(token,{try broker.confirm(preview)}){_ in self.committing=false;self.finish(token,"Die lokale Zertifikatzuordnung wurde entfernt. Verschlüsselte Dateien wurden nicht physisch gelöscht.")}
    }
   }
  }
 }
 private func active(_ token:NativeIdentityManagementRun)->Bool{run===token && token.current}
 private func perform<T>(_ token:NativeIdentityManagementRun,_ operation:@escaping()throws->T,_ complete:@escaping(T)->Void){
  queue.async{let result=Result{guard token.current else{throw NativeIdentityManagementError.unavailable};return try operation()};DispatchQueue.main.async{
   guard self.active(token) else{return};switch result{case .success(let value):complete(value);case .failure(let error):
    let message:String;if case IdentityRegistryCommitError.acceptedButUnavailable=error{message="Das Entfernen wurde übernommen, konnte aber nicht abschließend bestätigt werden. Prüfe die gespeicherten Zuordnungen vor einem weiteren Versuch."}else if self.committing{message="Das Entfernen konnte nicht bestätigt werden. Prüfe zuerst die gespeicherten Zuordnungen."}else{message="Die lokalen Zertifikatzuordnungen konnten nicht sicher geprüft werden. Prüfe die Kontoverbindung und öffne die Liste erneut."};self.finish(token,message)
   }
  }}
 }
 private func select(_ token:NativeIdentityManagementRun,title:String,message:String,labels:[String]?,button:String,complete:@escaping(Int)->Void){
  guard active(token),let parent=parent,parent.isVisible,parent.attachedSheet==nil,choice==nil else{cancel();return};let alert=NSAlert();alert.messageText=title;alert.informativeText=message;alert.addButton(withTitle:button);alert.addButton(withTitle:"Abbrechen");var popup:NSPopUpButton?
  if let labels=labels{guard !labels.isEmpty else{cancel();return};let view=NSPopUpButton(frame:NSRect(x:0,y:0,width:480,height:28)),menu=NSMenu();for (index,label) in labels.enumerated(){let title=labels.filter{$0==label}.count>1 ? "\(label) · Verbindung \(index+1)":label;let item=NSMenuItem(title:title,action:nil,keyEquivalent:"");item.tag=index;menu.addItem(item)};view.menu=menu;view.selectItem(at:0);view.setAccessibilityLabel(title);alert.accessoryView=view;popup=view}
  guard active(token),parent.isVisible,parent.attachedSheet==nil else{cancel();return};choice=alert;alert.beginSheetModal(for:parent){response in guard self.choice===alert else{return};self.choice=nil;guard self.active(token) else{return};guard response == .alertFirstButtonReturn else{self.cancel();return};if let popup=popup,let labels=labels{guard let selected=popup.selectedItem,labels.indices.contains(selected.tag),popup.indexOfSelectedItem==selected.tag else{self.cancel();return};complete(selected.tag)}else{complete(0)}}
 }
 private func finish(_ token:NativeIdentityManagementRun,_ text:String){guard run===token else{return};run=nil;committing=false;token.cancel();status(text);ended()}
 // Host calls on window/source/session replacement; no coordinator mutex or RPC
 // is awaited here. A dispatched registry commit keeps its honest uncertainty.
 func cancel(){guard let token=run else{return};run=nil;let saving=committing;committing=false;let uncommitted=token.cancel();let alert=choice;choice=nil;if let alert=alert,let parent=parent,alert.window.sheetParent===parent{parent.endSheet(alert.window,returnCode:.alertSecondButtonReturn);alert.window.orderOut(nil)};status(saving && !uncommitted ? "Die Verwaltung wurde geschlossen. Ein bereits begonnenes Entfernen kann noch abgeschlossen werden. Prüfe die gespeicherten Zuordnungen.":"Zertifikatverwaltung geschlossen.");ended()}
 // Host calls only after cancel/retire: the marker observes all earlier
 // synchronous worker operations returning through their own child reapers.
 func drainWork(_ completion:@escaping @Sendable ()->Void){queue.async(execute:completion)}
}
