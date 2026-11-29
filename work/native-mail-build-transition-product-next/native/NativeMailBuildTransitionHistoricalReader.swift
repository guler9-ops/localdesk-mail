import Foundation
import WebKit

@available(macOS 14.0, *)
extension NativeMailBuildTransitionWitnessReader {
 // The predecessor receipt is supplied by the private persisted Native marker,
 // never by a web argument. The NEW compiled policy must approve its target as
 // our predecessor. This proves a historical commit, not readiness for our build.
 static func readHistoricalCommit(_ d:NativeMailIsolatedWebView,policy:NativeMailBuildTransitionPolicy,marker:NativeMailBuildMarker,completion:@escaping(Result<[String:Any],Error>)->Void){
  do{
   let m=try marker.validated()
   guard d.isLive,d.buildId==policy.currentBuildId,m.phase=="committed",m.origin==d.origin,m.profileId==d.profileId,m.toBuildId != policy.currentBuildId,policy.reviewedBuildIds.contains(m.toBuildId),let digest=m.receiptDigest else{throw NativeMailBuildMarkerFailure.unavailable}
   let scope=try NativeMailBuildTransitionWire.scope(origin:d.origin,profileId:d.profileId)
   guard m.scopeKey==scope else{throw NativeMailBuildMarkerFailure.corrupt}
   let identity=d.identity
   let expected:[String:Any]=["transitionId":m.transitionId,"policyId":m.policyId,"scopeKey":scope,"fromBuildId":m.fromBuildId,"toBuildId":m.toBuildId,"expectedEpoch":m.expectedEpoch,"sourceDigest":m.sourceDigest,"metadataDigest":m.metadataDigest]
   let input:[String:Any]=["version":1,"origin":d.origin,"scopeKey":scope,"currentBuildId":m.toBuildId,"mode":"committed","expected":expected,"receiptDigest":digest]
   d.view.callAsyncJavaScript(NativeMailBuildTransitionMarkerWitness.program,arguments:["expected":input],in:nil,in:WKContentWorld.world(name:"OutlookMailBuildTransitionHistoricalWitness.v1")){[weak d] result in
    do{
     guard let d,d.isLive,d.identity==identity,d.buildId==policy.currentBuildId else{throw NativeMailBuildMarkerFailure.unavailable}
     guard case .success(let value)=result,let row=value as? [String:Any],validHistoricalCommit(row,policy:policy,marker:m,scope:scope)else{throw NativeMailBuildMarkerFailure.corrupt}
     completion(.success(row))
    }catch{completion(.failure(error))}
   }
  }catch{completion(.failure(error))}
 }
 static func validHistoricalCommit(_ row:[String:Any],policy:NativeMailBuildTransitionPolicy,marker m:NativeMailBuildMarker,scope:String)->Bool {
  guard (try? m.validated()) != nil,m.phase=="committed",policy.reviewedBuildIds.contains(m.toBuildId),m.toBuildId != policy.currentBuildId,m.scopeKey==scope,let digest=m.receiptDigest,
   NativeMailBuildTransitionWire.exact(row,["version","mode","scopeKey","sourceBuildId","sourceEpoch","sourceDigest","receiptState","receiptDigest"]),
   NativeMailBuildTransitionWire.integer(row["version"])==1,row["mode"] as? String=="committed",row["scopeKey"] as? String==scope,row["sourceBuildId"] as? String==m.toBuildId,
   let epoch=NativeMailBuildTransitionWire.integer(row["sourceEpoch"]),epoch>=Double(m.expectedEpoch)+1,NativeMailBuildTransitionWire.hex(row["sourceDigest"]) != nil,
   row["receiptState"] as? String=="matching",row["receiptDigest"] as? String==digest,
   let size=try? NativeMailBuildTransitionWire.json(row).count,size<=256*1024 else{return false}
  return true
 }
}
