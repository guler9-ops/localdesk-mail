import AppKit

@MainActor struct NativeStorageSetupFactories {
 let makeChoice:()throws->NativeStorageSetupChoice
 let willCommit:(NativeStorageSetupKind)->Bool
 let onService:(NativeStorageSetupKind,NativeStorageHostService)->Void
 let settled:(NativeStorageSetupKind,Result<Void,Error>)->Void
 init(makeChoice:@escaping ()throws->NativeStorageSetupChoice,willCommit:@escaping(NativeStorageSetupKind)->Bool,onService:@escaping(NativeStorageSetupKind,NativeStorageHostService)->Void,settled:@escaping(NativeStorageSetupKind,Result<Void,Error>)->Void={_,_ in}){
  self.makeChoice=makeChoice;self.willCommit=willCommit;self.onService=onService;self.settled=settled
 }
}

// Optional native UI only. Root supplies a compiled-resource admitted factory
// and registers the returned typed service before the onService callback returns.
@MainActor final class NativeStorageSetupController {
 private weak var parent:NSWindow?
 private let flow:NativeStorageSetupFlow
 private let status:(String)->Void,busy:(Bool)->Void,capture:()->NativeStorageSetupFactories
 private var factories:NativeStorageSetupFactories?,preview:NativeStorageSetupPreview?
 private var attempt:NativeStorageSetupAttempt?,choice:NSAlert?,closedObserver:NSObjectProtocol?
 private var retired=false
 convenience init(window:NSWindow,makeOffer:@escaping ()throws->NativeStorageHostSetupOffer,
      status:@escaping(String)->Void={_ in},busy:@escaping(Bool)->Void={_ in},
      onService:@escaping(NativeStorageHostService)->Void){
  self.init(window:window,capture:{NativeStorageSetupFactories(makeChoice:{.new(try makeOffer())},willCommit:{_ in true},onService:{_,service in onService(service)})},status:status,busy:busy)
 }
 init(window:NSWindow,capture:@escaping @MainActor ()->NativeStorageSetupFactories,
      status:@escaping(String)->Void={_ in},busy:@escaping(Bool)->Void={_ in}){
  parent=window;flow=NativeStorageSetupFlow();self.capture=capture;self.status=status;self.busy=busy
  let closingFlow=flow
  closedObserver=NotificationCenter.default.addObserver(forName:NSWindow.willCloseNotification,object:window,queue:.main){[weak self] _ in
   closingFlow.retire()
   // The observer is explicitly registered on the main operation queue.
   DispatchQueue.main.async{self?.retire()}
  }
 }
 var isBusy:Bool{attempt != nil}
 @objc func enable(_ sender:Any?=nil){
  guard !retired,attempt==nil,let window=parent,window.isVisible else{return}
  guard window.attachedSheet==nil else{status("Schließe zuerst den geöffneten Dialog. Danach kannst du die Ablage einrichten.");return}
  busy(true);status("Einrichtung wird geprüft …")
  guard !retired,parent === window,window.isVisible,window.attachedSheet==nil else{busy(false);return}
  let factory=capture()
  guard !retired,parent === window,window.isVisible,window.attachedSheet==nil else{busy(false);return}
  factories=factory
  attempt=flow.prepare(makeChoice:factory.makeChoice){[weak self,weak window,flow] token,result in
   DispatchQueue.main.async{guard let self=self,let window=window else{flow.cancel(token);return};self.prepared(token,result,window)}
  }
  if attempt==nil{busy(false)}
 }
 private func valid(_ token:NativeStorageSetupAttempt,_ window:NSWindow)->Bool{
  !retired && attempt === token && parent === window && window.isVisible && flow.isCurrent(token)
 }
 private func prepared(_ token:NativeStorageSetupAttempt,_ result:Result<NativeStorageSetupPreview,Error>,_ window:NSWindow){
  guard valid(token,window) else{flow.cancel(token);return}
  guard window.attachedSheet==nil else{finish(token,"Ein anderer Dialog ist geöffnet. Die Einrichtung wurde nicht gestartet.");return}
  let view:NativeStorageSetupPreview
  switch result{case .failure(let error):finish(token,Self.message(error));return;case .success(let value):view=value}
  preview=view
  let alert=NSAlert();alert.messageText=view.title
  alert.informativeText=([view.text]+view.portfolio).joined(separator:"\n\n")
  alert.addButton(withTitle:view.button);alert.addButton(withTitle:"Abbrechen");alert.alertStyle = .informational
  choice=alert;status("Bitte bestätige die Einrichtung im geöffneten Dialog.")
  // Native status callbacks may themselves close the window or open a sheet.
  guard valid(token,window),window.attachedSheet==nil else{choice=nil;finish(token,nil);return}
  alert.beginSheetModal(for:window){[weak self,weak window,weak alert] response in
   DispatchQueue.main.async{
    guard let self=self,let window=window,let alert=alert else{return}
    guard self.choice === alert else{return}
    self.choice=nil
    guard self.valid(token,window),window.attachedSheet==nil || window.attachedSheet === alert.window else{self.finish(token,nil);return}
    guard response == .alertFirstButtonReturn else{self.finish(token,"Einrichtung abgebrochen. Die bisherigen Funktionen bleiben verfügbar.");return}
    guard let factory=self.factories,self.preview?.kind == view.kind else{self.finish(token,nil);return}
    guard factory.willCommit(view.kind) else{self.finish(token,"Die Bestätigung ist nicht mehr gültig. Bitte den Einrichtungsstatus prüfen.");return}
    let stoppedWithoutCommit={factory.settled(view.kind,.failure(StorageFailure("setup-retired","Die bestätigte Einrichtung wurde vor dem Start abgebrochen.")))}
    guard self.valid(token,window),window.attachedSheet==nil || window.attachedSheet === alert.window else{stoppedWithoutCommit();self.finish(token,nil);return}
    self.status("Ablage wird eingerichtet …")
    guard self.valid(token,window),window.attachedSheet==nil || window.attachedSheet === alert.window else{stoppedWithoutCommit();self.finish(token,nil);return}
    guard self.flow.commit(token,settled:{kind,result in DispatchQueue.main.async{factory.settled(kind,result)}},{[weak self,weak window,flow=self.flow] current,result in
     DispatchQueue.main.async{guard let self=self,let window=window else{flow.cancel(current);return};self.committed(current,result,window)}
    }) else{stoppedWithoutCommit();self.finish(token,"Die Bestätigung ist nicht mehr gültig. Es wurde keine neue Verbindung gestartet.");return}
   }
  }
 }
 private func committed(_ token:NativeStorageSetupAttempt,_ result:Result<Void,Error>,_ window:NSWindow){
  guard valid(token,window) else{flow.cancel(token);return}
  guard window.attachedSheet==nil else{finish(token,"Die Ablage wurde möglicherweise eingerichtet. Ein anderer Dialog verhindert die Übergabe. Bitte den Einrichtungsstatus prüfen.");return}
  if case .failure(let error)=result{finish(token,Self.message(error));return}
  // Synchronous native handoff: Root first registers its actual lifecycle owner.
  guard let factory=factories,let kind=preview?.kind,flow.transfer(token,receive:{factory.onService(kind,$0)}) else{finish(token,"Die Verbindung konnte nicht übernommen werden. Bitte den Einrichtungsstatus prüfen.");return}
  guard !retired else{return}
  attempt=nil;factories=nil;preview=nil;busy(false);if !retired,attempt==nil{status("Die lokale Ablage ist eingerichtet und wurde an die App übergeben.")}
 }
 private func finish(_ token:NativeStorageSetupAttempt,_ message:String?){
  flow.cancel(token);guard attempt === token else{return};attempt=nil;factories=nil;preview=nil;busy(false);if let message=message,!retired,attempt==nil{status(message)}
 }
 private static func message(_ error:Error)->String{
  guard let value=error as? StorageFailure else{return "Die Einrichtung konnte nicht sicher abgeschlossen werden. Vorhandene Daten bleiben erhalten. Bitte den Einrichtungsstatus prüfen."}
  if value.code=="setup-completed-no-session"{return "Die Einrichtung wurde abgeschlossen, aber es wurde keine neue Verbindung geöffnet. Bitte den Einrichtungsstatus prüfen; nicht automatisch erneut einrichten."}
  if ["setup-unconfirmed","setup-record","setup-restore","setup-anchor","setup-record-missing"].contains(value.code){return "Eine frühere Einrichtung ist nicht eindeutig abgeschlossen. Daten behalten und den Einrichtungsstatus prüfen; nicht zurücksetzen."}
  if ["setup-ticket","setup-offer","setup-retired","admission"].contains(value.code){return "Die Bestätigung ist abgelaufen oder nicht mehr gültig. Es wurde keine neue Verbindung geöffnet. Bitte den Einrichtungsstatus prüfen."}
  return "Die Einrichtung konnte nicht sicher abgeschlossen werden. Vorhandene Daten bleiben erhalten. Bitte den Einrichtungsstatus prüfen."
 }
 func retire(){
  guard !retired else{return};retired=true;attempt=nil;flow.retire();busy(false)
  if let alert=choice,let window=parent,window.attachedSheet === alert.window{window.endSheet(alert.window,returnCode:.abort)}
  choice=nil
 }
 // Register after retire. No AppKit access, blocking wait, or file operation.
 @discardableResult nonisolated func whenDrained(_ completion:@escaping @Sendable ()->Void)->Bool{flow.whenDrained(completion)}
 deinit{
  flow.retire();if let observer=closedObserver{NotificationCenter.default.removeObserver(observer)}
  if let alert=choice,let window=parent{DispatchQueue.main.async{let sheet=alert.window;if window.attachedSheet === sheet{window.endSheet(sheet,returnCode:.abort)}}}
 }
}
