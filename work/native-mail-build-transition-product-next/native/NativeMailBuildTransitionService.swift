import Foundation

// Main-thread private Native transition coordinator. This service never writes
// Source IDB, invokes Node jobs, changes API ownership, or publishes a writer.
@available(macOS 14.0, *)
final class NativeMailBuildTransitionService {
 private weak var document:NativeMailIsolatedWebView?
 private let policy:NativeMailBuildTransitionPolicy,markerStore:NativeMailBuildTransitionMarkerStore
 private let identity:[String:String],scope:String
 private var closed=false,busy:UUID?
 private struct Review {let summary:[String:Any],observed:[String:Any],markerRevision:String?}
 private struct Authorization {let marker:NativeMailBuildMarker,seal:String,binding:[String:Any];var status:String}
 private var reviews:[String:Review]=[:],authorizations:[String:Authorization]=[:],seals=Set<String>()
 private let identityKeys=["clientId","generation","origin","profileId","buildId"]
 private let snapshotKeys=["scopeKey","fromBuildId","toBuildId","expectedEpoch","sourceDigest","metadataDigest"]
 private var baseKeys:[String]{identityKeys+["scopeKey"]}
 private var authKeys:[String]{identityKeys+snapshotKeys.filter{$0 != "scopeKey"}+["scopeKey","transitionId","policyId"]}
 init(document:NativeMailIsolatedWebView,policy:NativeMailBuildTransitionPolicy,markerStore:NativeMailBuildTransitionMarkerStore)throws {
  precondition(Thread.isMainThread)
  guard document.isLive,document.buildId==policy.currentBuildId else{throw NativeMailBuildMarkerFailure.unavailable}
  self.document=document;self.policy=policy;self.markerStore=markerStore;identity=document.identity
  scope=try NativeMailBuildTransitionWire.scope(origin:document.origin,profileId:document.profileId)
  _ = try markerStore.read() // Corrupt/unavailable persistence is never no-service.
 }
 private func live()throws->NativeMailIsolatedWebView {
  guard !closed,let d=document,d.isLive,d.buildId==policy.currentBuildId,d.identity==identity else{throw NativeMailBuildMarkerFailure.unavailable};return d
 }
 private func equals(_ a:[String:Any],_ b:[String:Any])->Bool{NSDictionary(dictionary:a).isEqual(to:b)}
 private func bounded(_ args:[String:Any])->Bool{(try? NativeMailBuildTransitionWire.json(args).count).map{$0<=256*1024}==true}
 private func context(_ args:[String:Any],keys:[String])throws->NativeMailIsolatedWebView {
  let d=try live();guard NativeMailBuildTransitionWire.exact(args,keys),bounded(args),args["contextHandle"] as? String==d.contextHandle else{throw NativeMailBuildMarkerFailure.corrupt};return d
 }
 private func binding(_ value:Any?,keys:[String])throws->[String:Any] {
  _ = try live();guard let row=value as? [String:Any],NativeMailBuildTransitionWire.exact(row,keys),bounded(row),identityKeys.allSatisfy({row[$0] as? String==identity[$0]}),row["scopeKey"] as? String==scope else{throw NativeMailBuildMarkerFailure.corrupt};if keys==authKeys{let e=Dictionary(uniqueKeysWithValues:NativeMailBuildTransitionWire.expectedKeys.map{($0,row[$0]!)});guard policy.expected(e,scope:scope)else{throw NativeMailBuildMarkerFailure.corrupt}};return row
 }
 private func markerMatches(_ m:NativeMailBuildMarker)->Bool {
  m.origin==identity["origin"] && m.profileId==identity["profileId"] && m.scopeKey==scope && m.policyId==policy.policyId && m.toBuildId==policy.currentBuildId && policy.reviewedBuildIds.contains(m.fromBuildId)
 }
 private func historicalMarkerMatches(_ m:NativeMailBuildMarker)->Bool {
  m.phase=="committed" && m.origin==identity["origin"] && m.profileId==identity["profileId"] && m.scopeKey==scope && m.toBuildId != policy.currentBuildId && policy.reviewedBuildIds.contains(m.toBuildId) && m.receiptDigest != nil
 }
 private func reviewableMarker(_ m:NativeMailBuildMarker)->Bool{historicalMarkerMatches(m) || (markerMatches(m) && m.phase != "committed")}
 private func readHistorical(_ m:NativeMailBuildMarker,ticket:UUID,completion:@escaping(Result<[String:Any],Error>)->Void){
  do{let d=try live();guard historicalMarkerMatches(m),try markerStore.read()==m else{throw NativeMailBuildMarkerFailure.conflict}
   NativeMailBuildTransitionWitnessReader.readHistoricalCommit(d,policy:policy,marker:m){[weak self] result in
    guard let self,self.busy==ticket else{completion(.failure(NativeMailBuildMarkerFailure.unavailable));return}
    do{_ = try self.live();let row=try result.get();guard try self.markerStore.read()==m,NativeMailBuildTransitionWitnessReader.validHistoricalCommit(row,policy:self.policy,marker:m,scope:self.scope)else{throw NativeMailBuildMarkerFailure.conflict};completion(.success(row))}catch{completion(.failure(error))}
   }
  }catch{completion(.failure(error))}
 }
 private func expected(_ m:NativeMailBuildMarker)->[String:Any]{["transitionId":m.transitionId,"policyId":m.policyId,"scopeKey":scope,"fromBuildId":m.fromBuildId,"toBuildId":m.toBuildId,"expectedEpoch":m.expectedEpoch,"sourceDigest":m.sourceDigest,"metadataDigest":m.metadataDigest]}
 private func authBinding(_ m:NativeMailBuildMarker)->[String:Any]{var b:[String:Any]=identity;b.merge(expected(m)){_,new in new};return b}
 private func summary(_ witness:[String:Any])throws->[String:Any] {
  guard let status=witness["status"] as? String,["offer","resume"].contains(status),let from=witness["fromBuildId"] as? String,policy.reviewedBuildIds.contains(from),witness["toBuildId"] as? String==policy.currentBuildId,let epoch=NativeMailBuildTransitionWire.integer(witness["expectedEpoch"]),epoch>=1,epoch<9007199254740991 else{throw NativeMailBuildMarkerFailure.conflict}
  let digests=status=="resume" ? witness["resumeDigests"] as? [String:Any]:witness
  guard let source=NativeMailBuildTransitionWire.hex(digests?["sourceDigest"]),let metadata=NativeMailBuildTransitionWire.hex(digests?["metadataDigest"])else{throw NativeMailBuildMarkerFailure.corrupt}
  return["status":status,"scopeKey":scope,"fromBuildId":from,"toBuildId":policy.currentBuildId,"expectedEpoch":epoch,"sourceDigest":source,"metadataDigest":metadata]
 }
 private func sameExpected(_ row:[String:Any],_ m:NativeMailBuildMarker)->Bool {
  snapshotKeys.allSatisfy{key in if key=="expectedEpoch"{return NativeMailBuildTransitionWire.integer(row[key])==Double(m.expectedEpoch)};return row[key] as? String==expected(m)[key] as? String}
 }
 private func resumeMatches(_ row:[String:Any],_ marker:NativeMailBuildMarker)->Bool {
  if row["status"] as? String != "resume"{return true}
  guard let receipt=row["receipt"] as? [String:Any],policy.receipt(receipt,scope:scope),receipt["transitionId"] as? String==marker.transitionId,receipt["policyId"] as? String==marker.policyId else{return false}
  return sameExpected(["scopeKey":receipt["scopeKey"]!,"fromBuildId":receipt["fromBuildId"]!,"toBuildId":receipt["toBuildId"]!,"expectedEpoch":receipt["priorEpoch"]!,"sourceDigest":receipt["sourceDigest"]!,"metadataDigest":receipt["metadataDigest"]!],marker)
 }
 private func read(_ phase:String,expected:[String:Any]?=nil,ticket:UUID,completion:@escaping(Result<[String:Any],Error>)->Void){
  do{let d=try live();NativeMailBuildTransitionWitnessReader.read(d,policy:policy,phase:phase,expected:expected){[weak self] result in
   guard let self,self.busy==ticket else{completion(.failure(NativeMailBuildMarkerFailure.unavailable));return}
   do{_ = try self.live();let value=try result.get();guard NativeMailBuildTransitionWitnessReader.valid(value,policy:self.policy,scope:self.scope,phase:phase,expected:expected)else{throw NativeMailBuildMarkerFailure.corrupt};completion(.success(value))}catch{completion(.failure(error))}
  }}catch{completion(.failure(error))}
 }
 private func finish(_ ticket:UUID,_ result:Result<Any,Error>,_ completion:@escaping(Result<Any,Error>)->Void){if busy==ticket{busy=nil};completion(result)}
 private func release(_ handle:String){seals.remove(handle);if let d=document,d.isLive{try? d.releaseSeal(handle)}}
 func revoke(){precondition(Thread.isMainThread);closed=true;busy=nil;reviews.removeAll();for handle in Array(seals){release(handle)};authorizations.removeAll()}
 func synchronousAuthorization(_ args:[String:Any])->Bool {
  precondition(Thread.isMainThread)
  do{let d=try context(args,keys:["contextHandle","authorizationHandle","binding"]);guard let id=NativeMailBuildTransitionWire.uuid(args["authorizationHandle"]),let a=authorizations[id]else{return false};let b=try binding(args["binding"],keys:authKeys);guard a.status=="active",equals(b,a.binding),d.assertSeal(a.seal,scope:scope),a.marker.clientId==d.clientId,a.marker.generation==d.generation,try markerStore.read()==a.marker,a.marker.phase=="prepared"else{return false};return true}catch{return false}
 }
 func receive(_ operation:String,args:[String:Any],completion:@escaping(Result<Any,Error>)->Void){
  precondition(Thread.isMainThread)
  do{_ = try live();guard busy==nil else{throw NativeMailBuildMarkerFailure.conflict};let ticket=UUID();busy=ticket
   switch operation {
   case "source-build-review":review(args,ticket:ticket,completion:completion)
   case "source-build-prepare":prepare(args,ticket:ticket,completion:completion)
   case "source-build-commit":commit(args,ticket:ticket,completion:completion)
   case "source-build-abort":abort(args,ticket:ticket,completion:completion)
   case "source-build-ready":ready(args,ticket:ticket,completion:completion)
   default:finish(ticket,.failure(NativeMailBuildMarkerFailure.corrupt),completion)
   }
  }catch{completion(.failure(error))}
 }
 private func review(_ args:[String:Any],ticket:UUID,completion:@escaping(Result<Any,Error>)->Void){
  do{_ = try context(args,keys:["contextHandle","binding"]);let claim=try binding(args["binding"],keys:baseKeys+["sourceDigest","metadataDigest"]);guard NativeMailBuildTransitionWire.hex(claim["sourceDigest"]) != nil,NativeMailBuildTransitionWire.hex(claim["metadataDigest"]) != nil,reviews.count<16,authorizations.isEmpty else{throw NativeMailBuildMarkerFailure.conflict};let marker=try markerStore.read();if let marker{guard reviewableMarker(marker)else{throw NativeMailBuildMarkerFailure.conflict}}
   read("review",ticket:ticket){[self] result in do{let witness=try result.get();guard witness["sourceDigest"] as? String==claim["sourceDigest"] as? String,witness["metadataDigest"] as? String==claim["metadataDigest"] as? String,try markerStore.read()==marker else{throw NativeMailBuildMarkerFailure.conflict};let s=try summary(witness);if let marker,marker.phase=="prepared"{guard sameExpected(s,marker),resumeMatches(witness,marker)else{throw NativeMailBuildMarkerFailure.conflict}}else{guard s["status"] as? String=="offer"else{throw NativeMailBuildMarkerFailure.conflict}};let publish={ [self] in
    do{_ = try live();guard busy==ticket,try markerStore.read()==marker else{throw NativeMailBuildMarkerFailure.conflict};let id=UUID().uuidString.lowercased();reviews[id]=Review(summary:s,observed:claim,markerRevision:marker?.revision);finish(ticket,.success(["reviewHandle":id,"summary":s]),completion)}catch{finish(ticket,.failure(error),completion)}
   }
   if let m=marker,historicalMarkerMatches(m){guard s["status"] as? String=="offer",s["fromBuildId"] as? String==m.toBuildId else{throw NativeMailBuildMarkerFailure.conflict};readHistorical(m,ticket:ticket){[self] proof in do{_ = try proof.get();publish()}catch{finish(ticket,.failure(error),completion)}}}else{publish()}}catch{finish(ticket,.failure(error),completion)}}
  }catch{finish(ticket,.failure(error),completion)}
 }
 private func publishPrepared(_ s:[String:Any],old:NativeMailBuildMarker?,reviewId:String,seal:String,ticket:UUID,completion:@escaping(Result<Any,Error>)->Void){
  do{let d=try live();guard busy==ticket,d.assertSeal(seal,scope:scope),try markerStore.read()==old else{throw NativeMailBuildMarkerFailure.conflict};let previous=(old?.phase=="prepared") ? old:nil;let record=NativeMailBuildMarker(version:1,phase:"prepared",revision:UUID().uuidString.lowercased(),transitionId:previous?.transitionId ?? UUID().uuidString.lowercased(),policyId:policy.policyId,origin:d.origin,profileId:d.profileId,scopeKey:scope,clientId:d.clientId,generation:d.generation,fromBuildId:s["fromBuildId"] as! String,toBuildId:policy.currentBuildId,expectedEpoch:UInt64(NativeMailBuildTransitionWire.integer(s["expectedEpoch"])!),sourceDigest:s["sourceDigest"] as! String,metadataDigest:s["metadataDigest"] as! String,receiptDigest:nil);try markerStore.compareReplace(expectedRevision:old?.revision,with:record);guard d.isLive,d.assertSeal(seal,scope:scope),try markerStore.read()==record else{throw NativeMailBuildMarkerFailure.unavailable};let handle=UUID().uuidString.lowercased(),b=authBinding(record);authorizations[handle]=Authorization(marker:record,seal:seal,binding:b,status:"active");reviews.removeValue(forKey:reviewId);finish(ticket,.success(["authorizationHandle":handle,"binding":b]),completion)}catch{release(seal);finish(ticket,.failure(error),completion)}
 }
 private func prepare(_ args:[String:Any],ticket:UUID,completion:@escaping(Result<Any,Error>)->Void){
  var seal:String?
  do{let d=try context(args,keys:["contextHandle","reviewHandle","binding"]);_ = try binding(args["binding"],keys:baseKeys);guard let id=NativeMailBuildTransitionWire.uuid(args["reviewHandle"]),let r=reviews[id],authorizations.isEmpty else{throw NativeMailBuildMarkerFailure.conflict};let old=try markerStore.read();guard old?.revision==r.markerRevision else{throw NativeMailBuildMarkerFailure.conflict};if let old{guard reviewableMarker(old)else{throw NativeMailBuildMarkerFailure.conflict}};let acquired=try d.acquireSeal(scope:scope);seal=acquired;seals.insert(acquired)
   read("review",ticket:ticket){[self] result in do{let d=try live();guard d.assertSeal(acquired,scope:scope),try markerStore.read()==old else{throw NativeMailBuildMarkerFailure.conflict};let witness=try result.get(),s=try summary(witness);guard equals(s,r.summary),witness["sourceDigest"] as? String==r.observed["sourceDigest"] as? String,witness["metadataDigest"] as? String==r.observed["metadataDigest"] as? String else{throw NativeMailBuildMarkerFailure.conflict};if let old,old.phase=="prepared"{guard resumeMatches(witness,old)else{throw NativeMailBuildMarkerFailure.conflict}}
    if let old,historicalMarkerMatches(old){
     guard s["status"] as? String=="offer",s["fromBuildId"] as? String==old.toBuildId else{throw NativeMailBuildMarkerFailure.conflict}
     readHistorical(old,ticket:ticket){[self] result in do{_ = try result.get();publishPrepared(s,old:old,reviewId:id,seal:acquired,ticket:ticket,completion:completion)}catch{release(acquired);finish(ticket,.failure(error),completion)}}
    }else if let old,old.phase=="aborted"{
     // A NEW reviewed offer may follow an aborted transition after legitimate
     // old-build data changes. This readonly probe keeps the old transitionId
     // solely to exclude its receipt, and binds the freshly witnessed Source.
     guard s["status"] as? String=="offer",s["fromBuildId"] as? String==old.fromBuildId else{throw NativeMailBuildMarkerFailure.conflict}
     let probe=NativeMailBuildMarker(version:1,phase:"aborted",revision:old.revision,transitionId:old.transitionId,policyId:old.policyId,origin:old.origin,profileId:old.profileId,scopeKey:old.scopeKey,clientId:old.clientId,generation:old.generation,fromBuildId:old.fromBuildId,toBuildId:old.toBuildId,expectedEpoch:UInt64(NativeMailBuildTransitionWire.integer(s["expectedEpoch"])!),sourceDigest:s["sourceDigest"] as! String,metadataDigest:s["metadataDigest"] as! String,receiptDigest:nil)
     readMarker(probe,mode:"abort",ticket:ticket){[self] result in do{_ = try result.get();publishPrepared(s,old:old,reviewId:id,seal:acquired,ticket:ticket,completion:completion)}catch{release(acquired);finish(ticket,.failure(error),completion)}}
    }else{publishPrepared(s,old:old,reviewId:id,seal:acquired,ticket:ticket,completion:completion)}
   }catch{release(acquired);finish(ticket,.failure(error),completion)}}
  }catch{if let seal{release(seal)};finish(ticket,.failure(error),completion)}
 }
 private func owned(_ args:[String:Any],keys:[String])throws->(String,Authorization){
  _ = try context(args,keys:keys);guard let id=NativeMailBuildTransitionWire.uuid(args["authorizationHandle"]),let a=authorizations[id],synchronousAuthorization(["contextHandle":args["contextHandle"]!,"authorizationHandle":id,"binding":args["binding"]!])else{throw NativeMailBuildMarkerFailure.conflict};return(id,a)
 }
 private func held(_ id:String,_ expected:Authorization,status:String)->Bool {
  do{let d=try live();guard let current=authorizations[id],current.status==status,current.marker==expected.marker,current.seal==expected.seal,equals(current.binding,expected.binding),d.assertSeal(current.seal,scope:scope),try markerStore.read()==expected.marker else{return false};return true}catch{return false}
 }
 private func readMarker(_ m:NativeMailBuildMarker?,mode:String,digest:String?=nil,ticket:UUID,completion:@escaping(Result<[String:Any],Error>)->Void){
  do{let d=try live();NativeMailBuildTransitionWitnessReader.readMarker(d,policy:policy,expectedMarker:m.map{expected($0)},mode:mode,receiptDigest:digest){[weak self] result in
   guard let self,self.busy==ticket else{completion(.failure(NativeMailBuildMarkerFailure.unavailable));return}
   do{_ = try self.live();let row=try result.get();let state=row["receiptState"] as? String;let keys=["version","mode","scopeKey","sourceBuildId","sourceEpoch","sourceDigest","receiptState"]+((state=="matching"||state=="foreign") ? ["receiptDigest"]:[])
    guard NativeMailBuildTransitionWire.exact(row,keys),NativeMailBuildTransitionWire.integer(row["version"])==1,row["mode"] as? String==mode,row["scopeKey"] as? String==self.scope,let epoch=NativeMailBuildTransitionWire.integer(row["sourceEpoch"]),NativeMailBuildTransitionWire.hex(row["sourceDigest"]) != nil else{throw NativeMailBuildMarkerFailure.corrupt}
    if mode=="absence"{guard m==nil,state=="absent",row["sourceBuildId"] as? String==self.policy.currentBuildId,epoch>=1 else{throw NativeMailBuildMarkerFailure.conflict}}
    else if mode=="committed"{guard let m,state=="matching",row["sourceBuildId"] as? String==self.policy.currentBuildId,epoch>=Double(m.expectedEpoch)+1,row["receiptDigest"] as? String==digest else{throw NativeMailBuildMarkerFailure.conflict}}
    else{guard let m,["absent","foreign"].contains(state ?? ""),row["sourceBuildId"] as? String==m.fromBuildId,epoch==Double(m.expectedEpoch),row["sourceDigest"] as? String==m.sourceDigest,(state=="absent"||NativeMailBuildTransitionWire.hex(row["receiptDigest"]) != nil)else{throw NativeMailBuildMarkerFailure.conflict}}
    completion(.success(row))
   }catch{completion(.failure(error))}
  }}catch{completion(.failure(error))}
 }
 private func retire(_ id:String,_ a:Authorization){authorizations.removeValue(forKey:id);release(a.seal)}
 private func commit(_ args:[String:Any],ticket:UUID,completion:@escaping(Result<Any,Error>)->Void){
  do{let(id,a)=try owned(args,keys:["contextHandle","authorizationHandle","receipt","binding"]);guard let receipt=args["receipt"] as? [String:Any],policy.receipt(receipt,scope:scope),sameExpected(["scopeKey":receipt["scopeKey"]!,"fromBuildId":receipt["fromBuildId"]!,"toBuildId":receipt["toBuildId"]!,"expectedEpoch":receipt["priorEpoch"]!,"sourceDigest":receipt["sourceDigest"]!,"metadataDigest":receipt["metadataDigest"]!],a.marker),receipt["transitionId"] as? String==a.marker.transitionId,receipt["policyId"] as? String==a.marker.policyId else{throw NativeMailBuildMarkerFailure.corrupt}
   let digest=NativeMailBuildTransitionWire.digest(try NativeMailBuildTransitionWire.json(receipt));var committing=a;committing.status="committing";authorizations[id]=committing
   read("receipt",expected:expected(a.marker),ticket:ticket){[self] result in do{let witness=try result.get();guard let actual=witness["receipt"] as? [String:Any],equals(actual,receipt),held(id,a,status:"committing")else{throw NativeMailBuildMarkerFailure.conflict}
    readMarker(a.marker,mode:"committed",digest:digest,ticket:ticket){[self] result in do{let actual=try result.get();guard NativeMailBuildTransitionWire.integer(actual["sourceEpoch"])==Double(a.marker.expectedEpoch)+1,held(id,a,status:"committing")else{throw NativeMailBuildMarkerFailure.conflict};let m=a.marker,committed=NativeMailBuildMarker(version:1,phase:"committed",revision:UUID().uuidString.lowercased(),transitionId:m.transitionId,policyId:m.policyId,origin:m.origin,profileId:m.profileId,scopeKey:scope,clientId:m.clientId,generation:m.generation,fromBuildId:m.fromBuildId,toBuildId:m.toBuildId,expectedEpoch:m.expectedEpoch,sourceDigest:m.sourceDigest,metadataDigest:m.metadataDigest,receiptDigest:digest);try markerStore.compareReplace(expectedRevision:m.revision,with:committed);_ = try live();guard try markerStore.read()==committed else{throw NativeMailBuildMarkerFailure.unavailable};retire(id,a);finish(ticket,.success(["committed":true]),completion)}catch{retire(id,a);finish(ticket,.failure(error),completion)}}
   }catch{retire(id,a);finish(ticket,.failure(error),completion)}}
  }catch{finish(ticket,.failure(error),completion)}
 }
 private func abort(_ args:[String:Any],ticket:UUID,completion:@escaping(Result<Any,Error>)->Void){
  do{let(id,a)=try owned(args,keys:["contextHandle","authorizationHandle","binding"]);var aborting=a;aborting.status="aborting";authorizations[id]=aborting
   read("review",ticket:ticket){[self] result in do{let witness=try result.get(),s=try summary(witness);guard s["status"] as? String=="offer",sameExpected(s,a.marker),held(id,a,status:"aborting")else{throw NativeMailBuildMarkerFailure.conflict}
    readMarker(a.marker,mode:"abort",ticket:ticket){[self] result in do{_ = try result.get();guard held(id,a,status:"aborting")else{throw NativeMailBuildMarkerFailure.conflict};let m=a.marker,aborted=NativeMailBuildMarker(version:1,phase:"aborted",revision:UUID().uuidString.lowercased(),transitionId:m.transitionId,policyId:m.policyId,origin:m.origin,profileId:m.profileId,scopeKey:scope,clientId:m.clientId,generation:m.generation,fromBuildId:m.fromBuildId,toBuildId:m.toBuildId,expectedEpoch:m.expectedEpoch,sourceDigest:m.sourceDigest,metadataDigest:m.metadataDigest,receiptDigest:nil);try markerStore.compareReplace(expectedRevision:m.revision,with:aborted);_ = try live();guard try markerStore.read()==aborted else{throw NativeMailBuildMarkerFailure.unavailable};retire(id,a);finish(ticket,.success(["aborted":true]),completion)}catch{retire(id,a);finish(ticket,.failure(error),completion)}}
   }catch{retire(id,a);finish(ticket,.failure(error),completion)}}
  }catch{finish(ticket,.failure(error),completion)}
 }
 private func ready(_ args:[String:Any],ticket:UUID,completion:@escaping(Result<Any,Error>)->Void){
  do{_ = try context(args,keys:["contextHandle","binding"]);_ = try binding(args["binding"],keys:baseKeys);guard authorizations.isEmpty else{throw NativeMailBuildMarkerFailure.conflict};let marker=try markerStore.read();if let marker{guard markerMatches(marker),marker.phase != "prepared"else{throw NativeMailBuildMarkerFailure.conflict}}
   read("ready",ticket:ticket){[self] result in do{let witness=try result.get();guard try markerStore.read()==marker else{throw NativeMailBuildMarkerFailure.conflict};let state=witness["status"] as? String
    if let m=marker,m.phase=="committed"{guard state=="current",let digest=m.receiptDigest else{throw NativeMailBuildMarkerFailure.conflict};readMarker(m,mode:"committed",digest:digest,ticket:ticket){[self] result in do{_ = try result.get();guard try markerStore.read()==m else{throw NativeMailBuildMarkerFailure.conflict};finish(ticket,.success(true),completion)}catch{finish(ticket,.failure(error),completion)}}}
    else{guard marker==nil,["current","pristine"].contains(state ?? "")else{throw NativeMailBuildMarkerFailure.conflict};if state=="pristine"{finish(ticket,.success(true),completion)}else{readMarker(nil,mode:"absence",ticket:ticket){[self] result in do{_ = try result.get();guard try markerStore.read()==nil else{throw NativeMailBuildMarkerFailure.conflict};finish(ticket,.success(true),completion)}catch{finish(ticket,.failure(error),completion)}}}}
   }catch{finish(ticket,.failure(error),completion)}}
  }catch{finish(ticket,.failure(error),completion)}
 }
}
