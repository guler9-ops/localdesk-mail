import Foundation
import WebKit

@available(macOS 14.0, *)
enum NativeMailBuildTransitionWitnessReader {
 static func read(_ document:NativeMailIsolatedWebView,policy:NativeMailBuildTransitionPolicy,phase:String,expected:[String:Any]?=nil,completion:@escaping(Result<[String:Any],Error>)->Void){
  precondition(Thread.isMainThread)
  guard document.isLive,document.buildId==policy.currentBuildId,["review","receipt","ready"].contains(phase),let scope=try? NativeMailBuildTransitionWire.scope(origin:document.origin,profileId:document.profileId),(phase=="receipt" ? (expected != nil && policy.expected(expected!,scope:scope)):expected==nil)else{completion(.failure(NativeMailBuildMarkerFailure.unavailable));return}
  var args:[String:Any]=["version":1,"origin":document.origin,"scopeKey":scope,"currentBuildId":policy.currentBuildId,"reviewedBuildIds":policy.reviewedBuildIds.sorted(),"phase":phase];if let expected{args["expected"]=expected}
  document.view.callAsyncJavaScript(NativeMailBuildTransitionWitness.program,arguments:["expected":args],in:nil,in:WKContentWorld.world(name:"OutlookMailBuildTransitionWitness.v1")){[weak document] result in
   guard let document,document.isLive,document.buildId==policy.currentBuildId else{completion(.failure(NativeMailBuildMarkerFailure.unavailable));return}
   switch result {
   case .failure(let error):completion(.failure(error))
   case .success(let object):
    guard let row=object as? [String:Any],(try? NativeMailBuildTransitionWire.json(row).count).map({$0<=256*1024})==true,valid(row,policy:policy,scope:scope,phase:phase,expected:expected)else{completion(.failure(NativeMailBuildMarkerFailure.corrupt));return}
    completion(.success(row))
   }
  }
 }
 static func valid(_ row:[String:Any],policy:NativeMailBuildTransitionPolicy,scope:String,phase:String,expected:[String:Any]?)->Bool {
  let base=["version","status","scopeKey","toBuildId"],details=["fromBuildId","expectedEpoch","mode"]
  guard NativeMailBuildTransitionWire.integer(row["version"])==1,row["scopeKey"] as? String==scope,row["toBuildId"] as? String==policy.currentBuildId,let status=row["status"] as? String else{return false}
  if phase=="ready" {
   if status=="pristine"{return NativeMailBuildTransitionWire.exact(row,base)}
   return status=="current" && NativeMailBuildTransitionWire.exact(row,base+details) && row["fromBuildId"] as? String==policy.currentBuildId && (NativeMailBuildTransitionWire.integer(row["expectedEpoch"]) ?? 0)>=1 && ["legacy","idb","blocked"].contains(row["mode"] as? String ?? "")
  }
  let replay=row["receipt"] != nil || row["resumeDigests"] != nil
  guard NativeMailBuildTransitionWire.exact(row,base+details+["sourceDigest","metadataDigest"]+(replay ? ["receipt","resumeDigests"]:[])),NativeMailBuildTransitionWire.hex(row["sourceDigest"]) != nil,NativeMailBuildTransitionWire.hex(row["metadataDigest"]) != nil,(NativeMailBuildTransitionWire.integer(row["expectedEpoch"]) ?? 0)>=1,["legacy","idb"].contains(row["mode"] as? String ?? "")else{return false}
  if !replay {return phase=="review" && ((status=="offer" && policy.reviewedBuildIds.contains(row["fromBuildId"] as? String ?? "")) || (status=="current" && row["fromBuildId"] as? String==policy.currentBuildId))}
  guard let receipt=row["receipt"] as? [String:Any],policy.receipt(receipt,scope:scope),let digests=row["resumeDigests"] as? [String:Any],NativeMailBuildTransitionWire.exact(digests,["sourceDigest","metadataDigest"]),digests["sourceDigest"] as? String==receipt["sourceDigest"] as? String,digests["metadataDigest"] as? String==receipt["metadataDigest"] as? String,row["fromBuildId"] as? String==receipt["fromBuildId"] as? String,NativeMailBuildTransitionWire.integer(row["expectedEpoch"])==NativeMailBuildTransitionWire.integer(receipt["priorEpoch"])else{return false}
  if phase=="review"{return status=="resume"}
  guard phase=="receipt",status=="current",let expected else{return false}
  let actual:[String:Any]=["transitionId":receipt["transitionId"]!,"policyId":receipt["policyId"]!,"scopeKey":scope,"fromBuildId":receipt["fromBuildId"]!,"toBuildId":policy.currentBuildId,"expectedEpoch":receipt["priorEpoch"]!,"sourceDigest":receipt["sourceDigest"]!,"metadataDigest":receipt["metadataDigest"]!]
  return NSDictionary(dictionary:actual).isEqual(to:expected)
 }
}
