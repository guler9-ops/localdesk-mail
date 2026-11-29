import Foundation
import CoreFoundation

// Private producer of context/seal/source ACKs. Only an admitted single WK
// document can reach this object; neither browser pairing nor an HTTP endpoint
// constructs it. Durable source facts are read in a separate native content world.
@available(macOS 14.0, *)
// All mutable broker state is confined to the main thread. The pipe callback
// transfers its result to DispatchQueue.main before touching that state.
final class NativeMailSourceBroker: NativeMailDocumentBroker, @unchecked Sendable {
 private let control:NativeMailApiOwnerControl
 private let origin:String,buildId:String
 private let buildTransitionFactory:((NativeMailIsolatedWebView)throws->NativeMailBuildTransitionService)?
 private var buildTransitions:NativeMailBuildTransitionService?
 private weak var document:NativeMailIsolatedWebView?
 private var owner:[String:Any]?,registered=false,closed=false,busy=false,apiLifetime=false
 private var retiring=false
 private var handoffId:String?
 init(control:NativeMailApiOwnerControl,origin:String,buildId:String,buildTransitionFactory:((NativeMailIsolatedWebView)throws->NativeMailBuildTransitionService)?=nil){precondition(Thread.isMainThread);self.control=control;self.origin=origin;self.buildId=buildId;self.buildTransitionFactory=buildTransitionFactory}
 private func bootstrapReply(_ d:NativeMailIsolatedWebView,_ owner:[String:Any])->[String:Any]{
  var result:[String:Any]=["identity":d.identity,"contextHandle":d.contextHandle,"apiOwner":owner]
  if buildTransitions != nil{result["buildTransitions"]=["version":1]}
  return reply(result)
 }
 private func exact(_ row:[String:Any],_ keys:[String])->Bool{Set(row.keys)==Set(keys)}
 private func uuid(_ value:Any?)->String?{guard let s=value as? String,let id=UUID(uuidString:s),id.uuidString.lowercased()==s else{return nil};return s}
 private func integer(_ value:Any?)->Double?{guard let n=value as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID(),n.doubleValue.isFinite,n.doubleValue>=0,n.doubleValue<=9007199254740991,n.doubleValue.rounded(.towardZero)==n.doubleValue else{return nil};return n.doubleValue}
 private func reply(_ result:Any)->[String:Any]{["version":1,"ok":true,"result":result]}
 private func failure(_ code:String="native-source-unavailable")->[String:Any]{["version":1,"ok":false,"error":["code":code,"message":"Die native Speicherfreigabe ist nicht aktuell. Öffne die App erneut oder prüfe die Wiederherstellung."]]}
 private func envelope(_ body:Any,_ d:NativeMailIsolatedWebView)->(String,[String:Any])?{
  guard d.isLive,!closed,!retiring,d.origin==origin,d.buildId==buildId,let e=body as? [String:Any],exact(e,["version","documentNonce","operation","args"]),integer(e["version"])==1,e["documentNonce"] as? String==d.documentNonce,let op=e["operation"] as? String,let args=e["args"] as? [String:Any],let bytes=try? JSONSerialization.data(withJSONObject:e),bytes.count<=256*1024 else{return nil}
  return(op,args)
 }
 private func context(_ args:[String:Any],_ d:NativeMailIsolatedWebView)->Bool{document===d && owner != nil && args["contextHandle"] as? String==d.contextHandle && d.isLive && !closed && !retiring}
 private func localIdentity(_ value:Any?,_ d:NativeMailIsolatedWebView)->Bool{guard let identity=value as? [String:String] else{return false};return identity==d.identity}
 private func apiOwner(_ ack:[String:Any],_ d:NativeMailIsolatedWebView,active:Bool)->[String:Any]?{
  guard exact(ack,["token","bootstrapId","ownerEpoch","profileId","documentId","generation","active"]),let token=ack["token"] as? String,token.utf8.count==64,token.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),uuid(ack["bootstrapId"]) != nil,let epoch=integer(ack["ownerEpoch"]),epoch>0,ack["profileId"] as? String==d.profileId,ack["documentId"] as? String==d.clientId,ack["generation"] as? String==d.generation,let flag=ack["active"] as? NSNumber,CFGetTypeID(flag)==CFBooleanGetTypeID(),flag.boolValue==active else{return nil}
  var result:[String:Any]=["token":token,"bootstrapId":ack["bootstrapId"]!,"ownerEpoch":epoch];if active{result["active"]=true};return result
 }
 private func node(_ op:String,_ args:[String:Any],_ d:NativeMailIsolatedWebView,completion:@escaping(Result<[String:Any],Error>)->Void){
  control.request(op,args:args){[weak self,weak d] result in DispatchQueue.main.async{
   guard let self,let d,!self.closed,self.document===d,d.isLive else{completion(.failure(NativeMailProfileFailure.unavailable));return};completion(result)
  }}
 }
 private func documentArgs(_ d:NativeMailIsolatedWebView)->[String:Any]{["profileId":d.profileId,"documentId":d.clientId,"generation":d.generation]}
 private func begin(_ d:NativeMailIsolatedWebView,completion:@escaping(Result<[String:Any],Error>)->Void){
  node("beginHandoff",[:],d){[self] result in
   if case .success(let row)=result {
    guard row["mode"] as? String=="draining",let id=uuid(row["handoffId"]) else{apiLifetime=false;completion(.failure(NativeMailProfileFailure.unavailable));return}
    handoffId=id
   }
   completion(result)
  }
 }

 func synchronous(_ body:Any,document d:NativeMailIsolatedWebView)->[String:Any]{
  precondition(Thread.isMainThread)
  guard let(op,args)=envelope(body,d),context(args,d) else{return failure()}
  switch op{
  case "assertContext":return reply(exact(args,["contextHandle","identity"]) && localIdentity(args["identity"],d))
  case "assertApiOwner":return reply(exact(args,["contextHandle"]) && apiLifetime && control.isLive)
  case "source-build-assert-authorization":
   guard let service=buildTransitions else{return failure("native-build-transition")}
   return reply(service.synchronousAuthorization(args))
  case "assertSeal":
   guard exact(args,["contextHandle","sealHandle","origin","profileId","scopeKey"]),args["origin"] as? String==origin,args["profileId"] as? String==d.profileId,let seal=args["sealHandle"] as? String,let scope=args["scopeKey"] as? String else{return failure()}
   return reply(d.assertSeal(seal,scope:scope))
  default:return failure("native-sync-operation")
  }
 }
 func receive(_ body:Any,document d:NativeMailIsolatedWebView,completion:@escaping(Any?,String?)->Void){
  precondition(Thread.isMainThread)
  let done:([String:Any])->Void={completion($0,nil)}
  guard let(op,args)=envelope(body,d) else{done(failure());return}
  if op=="bootstrap"{
   guard exact(args,["origin","buildId"]),args["origin"] as? String==origin,args["buildId"] as? String==buildId,!busy,(document==nil || document===d) else{done(failure());return}
   document=d
   if let owner,apiLifetime{
    guard buildTransitionFactory==nil || buildTransitions != nil else{d.revoke();done(failure("native-build-transition"));return}
    done(bootstrapReply(d,owner));return
   }
   busy=true;var input=documentArgs(d);input["origin"]=origin;input["buildId"]=buildId
   node("bindDocument",input,d){[self] result in
    busy=false
    guard case .success(let ack)=result,let pending=apiOwner(ack,d,active:false) else{done(failure("native-api-owner"));return}
    do{
     // A compiled service requirement must fail bootstrap if persistence or
     // policy is unavailable. Never silently advertise the old host shape.
     if let factory=buildTransitionFactory{buildTransitions=try factory(d)}
     guard d.isLive,!closed,document===d else{throw NativeMailProfileFailure.unavailable}
     owner=pending;apiLifetime=true;done(bootstrapReply(d,pending))
    }catch{buildTransitions?.revoke();buildTransitions=nil;d.revoke();done(failure("native-build-transition"))}
   };return
  }
  guard context(args,d) else{done(failure());return}
  switch op{
  case "source-build-review","source-build-prepare","source-build-commit","source-build-abort","source-build-ready":
   guard let service=buildTransitions else{done(failure("native-build-transition"));return}
   service.receive(op,args:args){[self,weak d] result in
    guard let d,context(args,d),buildTransitions===service else{done(failure("native-build-transition"));return}
    switch result{case .success(let value):done(reply(value));case .failure:done(failure("native-build-transition"))}
   }
  case "identify":guard exact(args,["contextHandle"]) else{done(failure());return};done(reply(d.identity))
  case "registerParticipant":
   guard !registered,exact(args,["contextHandle","buildId"]),args["buildId"] as? String==buildId else{done(failure());return};registered=true;done(reply(["registered":true]))
  case "acquireSeal":
   guard registered,exact(args,["contextHandle","origin","profileId","scopeKey"]),args["origin"] as? String==origin,args["profileId"] as? String==d.profileId,let scope=args["scopeKey"] as? String,scope.utf8.count==64,scope.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}) else{done(failure());return}
   do{done(reply(["sealHandle":try d.acquireSeal(scope:scope)]))}catch{done(failure())}
  case "clients","releaseSeal":
   guard exact(args,["contextHandle","sealHandle"]),let seal=args["sealHandle"] as? String else{done(failure());return}
   // The document itself validates the held handle; no page supplied census.
   if op=="releaseSeal"{do{try d.releaseSeal(seal);done(reply(["released":true]))}catch{done(failure())}}
   else if d.holdsSeal(seal){done(reply([d.identity]))}else{done(failure())}
  case "pauseClient","flushClient","verifyClient","resumeClient":
   guard registered,exact(args,["contextHandle","sealHandle","peer","request"]),let seal=args["sealHandle"] as? String,d.holdsSeal(seal),localIdentity(args["peer"],d),let request=args["request"] as? [String:Any],uuid(request["challenge"]) != nil else{done(failure());return}
   // The facade invokes the exact private original participant callback only
   // after this generation/seal check. It returns the real receipt, never ours.
   done(reply(["local":true]))
  case "beginSourcePrepare":
   guard registered,!busy,exact(args,["contextHandle","kind"]),let kind=args["kind"] as? String,["unified-paged-v1","unified-v1"].contains(kind) else{done(failure());return}
   busy=true;begin(d){[self] result in busy=false;switch result{case .success(let row):done(reply(row));case .failure:done(failure("native-api-owner"))}}
  case "confirmSourceBinding":
   guard registered,!busy,exact(args,["contextHandle","activationId","fence"]),let fence=args["fence"] as? [String:Any],let activation=args["activationId"] as? String,activation==fence["activationId"] as? String else{done(failure());return}
   busy=true
   NativeMailSourceWitness.read(d,kind:"binding",proof:["fence":fence]){[self] witness in
    guard case .success=witness,d.isLive,!closed else{busy=false;done(failure("native-source-binding"));return}
    begin(d){[self] started in
     guard case .success=started,let bootstrap=owner?["bootstrapId"] as? String else{busy=false;done(failure("native-api-owner"));return}
     var input=documentArgs(d);input["bootstrapId"]=bootstrap;input["sourceBindingId"]=UUID().uuidString.lowercased()
     node("commitHandoff",input,d){[self] committed in
      guard case .success(let ack)=committed,let active=apiOwner(ack,d,active:true) else{if case .success=committed{apiLifetime=false};busy=false;done(failure("native-source-binding"));return}
      NativeMailSourceWitness.read(d,kind:"binding",proof:["fence":fence]){[self] current in
       busy=false;guard case .success(let after)=current,case .success(let before)=witness,NSDictionary(dictionary:before).isEqual(to:after) else{d.revoke();done(failure("native-source-binding"));return}
       owner=active;apiLifetime=true;handoffId=nil;done(reply(["apiOwner":active]))
      }
     }
    }
   }
  case "abortSourcePrepare":
   guard registered,!busy,exact(args,["contextHandle","mode","head","journalEpoch"]),args["mode"] as? String=="legacy",let handoff=handoffId,let bootstrap=owner?["bootstrapId"] as? String else{done(failure());return}
   busy=true
   NativeMailSourceWitness.read(d,kind:"cancel",proof:["head":args["head"]!,"journalEpoch":args["journalEpoch"]!]){[self] witness in
    guard case .success=witness,d.isLive,!closed else{busy=false;done(failure("native-source-cancel"));return}
    var input=documentArgs(d);input["bootstrapId"]=bootstrap;input["handoffId"]=handoff;input["sourceCancelId"]=UUID().uuidString.lowercased()
    node("cancelHandoff",input,d){[self] cancelled in
     busy=false;guard case .success(let ack)=cancelled,exact(ack,["mode","resumed","handoffId","sourceCancelId"]),ack["mode"] as? String=="legacy",let resumed=ack["resumed"] as? NSNumber,CFGetTypeID(resumed)==CFBooleanGetTypeID(),resumed.boolValue,ack["handoffId"] as? String==handoff,ack["sourceCancelId"] as? String==input["sourceCancelId"] as? String else{done(failure("native-source-cancel"));return}
     handoffId=nil;done(reply(["mode":"legacy"]))
    }
   }
  case "close":
   guard exact(args,["contextHandle"]) else{done(failure());return}
   // Revoke the transition's synchronous CAS authority BEFORE awaiting the
   // private retirement ACK. An uncertain close remains denied until reopen.
   retiring=true;buildTransitions?.revoke();buildTransitions=nil
   // Native WK/source lifetime is independent of the backend API pipe. An
   // offline backend must not prevent real form flush/SourceLease.leave.
   // A lost private pipe already makes every Native API assertion fail; no
   // replacement document can reuse this dead lane. Preserve unknown jobs.
   if !control.isLive{buildTransitions?.revoke();buildTransitions=nil;closed=true;owner=nil;apiLifetime=false;registered=false;handoffId=nil;d.revoke();done(reply(["closed":true,"apiOwner":"unavailable"]));return}
   // Never invoke Prelude here: the outer Native close already awaits its
   // source cleanup, and Prelude in turn awaits this RPC. Avoid that wait cycle.
   node("retireDocument",documentArgs(d),d){[self] result in
    guard case .success(let ack)=result,exact(ack,["retired"]),let retired=ack["retired"] as? NSNumber,CFGetTypeID(retired)==CFBooleanGetTypeID(),retired.boolValue else{done(failure("native-close"));return};buildTransitions?.revoke();buildTransitions=nil;closed=true;owner=nil;apiLifetime=false;registered=false;handoffId=nil;d.revoke();done(reply(["closed":true]))
   }
  default:done(failure("native-operation"))
  }
 }
 func lostDocument(_ d:NativeMailIsolatedWebView){
  precondition(Thread.isMainThread);guard document===d,!closed else{return}
  buildTransitions?.revoke();buildTransitions=nil;closed=true;owner=nil;apiLifetime=false;registered=false;handoffId=nil
  control.request("retireDocument",args:documentArgs(d)){_ in}
 }
}
