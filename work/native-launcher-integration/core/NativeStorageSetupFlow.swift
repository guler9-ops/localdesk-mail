import Foundation

enum NativeStorageSetupKind:Sendable {case new,legacy}
struct NativeStorageSetupPreview:Sendable {
 let kind:NativeStorageSetupKind,title:String,button:String,text:String,portfolio:[String]
}
enum NativeStorageSetupChoice {
 case new(NativeStorageHostSetupOffer),legacy(NativeStorageHostLegacyOffer)
 var preview:NativeStorageSetupPreview {switch self{
 case .new:return NativeStorageSetupPreview(kind:.new,title:"Erweiterte E-Mail-Ordner einrichten?",button:"Einrichten",text:"Dafür erstellt die App eine geschützte lokale Ablage. Bestehende E-Mails werden dabei nicht verschoben oder gelöscht. Ohne diese Einrichtung bleiben die bisherigen Funktionen verfügbar.",portfolio:[])
 case .legacy(let offer):
  let names=[("journal-v1.json","Versandverlauf"),("folder-intents-v1.json","Ordnerverlauf"),("transfer-intents-v1.json","Verlauf verschobener und kopierter Nachrichten")]
  let rows=names.map{name,title in offer.files.first(where:{$0.name==name}).map{title+": "+String($0.count)+" gespeicherte Einträge"} ?? title+": noch kein gespeicherter Verlauf"}
  return NativeStorageSetupPreview(kind:.legacy,title:"Vorhandene Ablage übernehmen?",button:"Übernehmen und Mailbetrieb neu starten",text:offer.message,portfolio:rows)
 }}
 func cancel(){switch self{case .new(let x):x.cancel();case .legacy(let x):x.cancel()}}
 func commit()throws->NativeStorageHostService {switch self{case .new(let x):return try x.commit();case .legacy(let x):return try x.stopBackendAndCommit(deadline:.now()+10,grace:2)}}
}


// No AppKit/Node/path authority. Serial state, real native work and service
// lifetime are tracked separately from whether a main callback ever runs.
final class NativeStorageSetupAttempt: @unchecked Sendable {
 fileprivate let id=UUID()
 fileprivate init(){}
}
private final class NativeStorageSetupTrackedService: @unchecked Sendable {
 private var owned:NativeStorageHostService?
 private let lock=NSLock(),work:DispatchGroup
 private var released=false
 init(_ service:NativeStorageHostService,_ work:DispatchGroup){self.owned=service;self.work=work;work.enter()}
 var service:NativeStorageHostService?{lock.lock();defer{lock.unlock()};return owned}
 func release(){lock.lock();let leave = !released;released=true;owned=nil;lock.unlock();if leave{work.leave()}}
}
final class NativeStorageSetupFlow: @unchecked Sendable {
 #if STORAGE_SETUP_FLOW_TEST
 var fixtureAfterService:(()->Void)?
 #endif
 typealias Delivery=(@escaping @Sendable ()->Void)->Void
 private enum Phase {case preparing,offered,committing,service,failed}
 private let lock=NSLock(),work=DispatchGroup(),queue=DispatchQueue(label:"outlook.native.storage.setup.work",qos:.userInitiated,attributes:.concurrent)
 private let makeOffer:(()->NativeStorageSetupChoiceResult)?,deliver:Delivery
 private var retired=false,current:NativeStorageSetupAttempt?,phase=Phase.failed
 private var offer:NativeStorageSetupChoice?,tracked:NativeStorageSetupTrackedService?
 // The throwing closure is supplied only by Root's native admitted factory.
 init(makeOffer:@escaping ()throws->NativeStorageHostSetupOffer,deliver:@escaping Delivery={block in DispatchQueue.main.async(execute:block)}){
  self.makeOffer={do{return .success(.new(try makeOffer()))}catch{return .failure(error)}};self.deliver=deliver
 }
 private typealias NativeStorageSetupChoiceResult=Result<NativeStorageSetupChoice,Error>
 init(deliver:@escaping Delivery={block in DispatchQueue.main.async(execute:block)}){makeOffer=nil;self.deliver=deliver}
 func isCurrent(_ token:NativeStorageSetupAttempt)->Bool{lock.lock();defer{lock.unlock()};return !retired && current === token}
 // Caller starts only after its UI has checked the original window/sheet.
 func prepare(_ completion:@escaping @Sendable (NativeStorageSetupAttempt,Result<Void,Error>)->Void)->NativeStorageSetupAttempt?{
  guard let factory=makeOffer else{return nil}
  return prepare(makeChoice:{try factory().get()}){token,result in completion(token,result.map{_ in ()})}
 }
 func prepare(makeChoice:@escaping ()throws->NativeStorageSetupChoice,completion:@escaping @Sendable (NativeStorageSetupAttempt,Result<NativeStorageSetupPreview,Error>)->Void)->NativeStorageSetupAttempt?{
  lock.lock();guard !retired,current==nil else{lock.unlock();return nil};let token=NativeStorageSetupAttempt();current=token;phase = .preparing;work.enter();lock.unlock()
  queue.async{[self]in
   defer{work.leave()};let result=Result{try makeChoice()}
   lock.lock();let accepted = !retired && current === token
   if accepted{switch result{case .success(let value):offer=value;phase = .offered;case .failure:phase = .failed}}
   lock.unlock()
   guard accepted else{if case .success(let value)=result{value.cancel()};return}
   let notification=result.map{$0.preview};deliver{[weak self]in guard let self=self,self.isCurrent(token) else{return};completion(token,notification)}
  };return token
 }
 func commit(_ token:NativeStorageSetupAttempt,settled:(@Sendable (NativeStorageSetupKind,Result<Void,Error>)->Void)?=nil,_ completion:@escaping @Sendable (NativeStorageSetupAttempt,Result<Void,Error>)->Void)->Bool{
  lock.lock();guard !retired,current === token,phase == .offered,let value=offer else{lock.unlock();return false};phase = .committing;work.enter();lock.unlock()
  queue.async{[self]in
   defer{work.leave()}
   do{
    let service=try value.commit()
    #if STORAGE_SETUP_FLOW_TEST
    fixtureAfterService?()
    #endif
    // There is always at least the entered commit scope until this registration.
    let item=NativeStorageSetupTrackedService(service,work)
    service.whenDrained{item.release()}
    if let settled{deliver{settled(value.preview.kind,.success(()))}}
    lock.lock();let accepted = !retired && current === token
    if accepted{offer=nil;tracked=item;phase = .service};lock.unlock()
    guard accepted else{service.retire();return}
    deliver{[weak self]in guard let self=self,self.isCurrent(token) else{return};completion(token,.success(()))}
   }catch{
    if let settled{deliver{settled(value.preview.kind,.failure(error))}}
    lock.lock();let accepted = !retired && current === token
    if accepted{offer=nil;phase = .failed};lock.unlock()
    if accepted{deliver{[weak self]in guard let self=self,self.isCurrent(token) else{return};completion(token,.failure(error))}}
   }
  };return true
 }
 // Must be called synchronously by the native UI after its final window check.
 // Root registers the service before returning; only then is our drain released.
 func transfer(_ token:NativeStorageSetupAttempt,receive:(NativeStorageHostService)->Void)->Bool{
  lock.lock();guard !retired,current === token,phase == .service,let item=tracked,let service=item.service else{lock.unlock();return false};current=nil;tracked=nil;offer=nil;phase = .failed;lock.unlock()
  receive(service);queue.async{item.release()};return true
 }
 private func dispose(_ value:NativeStorageSetupChoice?,_ item:NativeStorageSetupTrackedService?){
  guard value != nil || item != nil else{return};work.enter();let work=self.work
  queue.async{defer{work.leave()};value?.cancel();item?.service?.retire()}
 }
 func cancel(_ token:NativeStorageSetupAttempt){
  lock.lock();guard current === token else{lock.unlock();return};current=nil;phase = .failed;let value=offer,item=tracked;offer=nil;tracked=nil
  // Enter cleanup under the same lock, before retire can observe a drained flow.
  dispose(value,item);lock.unlock()
 }
 func retire(){
  lock.lock();guard !retired else{lock.unlock();return};retired=true;current=nil;phase = .failed;let value=offer,item=tracked;offer=nil;tracked=nil;dispose(value,item);lock.unlock()
 }
 @discardableResult func whenDrained(_ completion:@escaping @Sendable ()->Void)->Bool{
  lock.lock();guard retired else{lock.unlock();return false};work.notify(queue:.global(qos:.utility),execute:completion);lock.unlock();return true
 }
 deinit{retire()}
}
