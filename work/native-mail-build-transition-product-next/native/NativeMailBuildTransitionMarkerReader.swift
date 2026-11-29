import Foundation
import WebKit

@available(macOS 14.0, *)
extension NativeMailBuildTransitionWitnessReader {
 static func readMarker(_ document:NativeMailIsolatedWebView,policy:NativeMailBuildTransitionPolicy,expectedMarker:[String:Any]?=nil,mode:String,receiptDigest:String?=nil,completion:@escaping(Result<[String:Any],Error>)->Void){
  precondition(Thread.isMainThread)
  guard document.isLive,document.buildId==policy.currentBuildId,["absence","abort","committed"].contains(mode),let scope=try? NativeMailBuildTransitionWire.scope(origin:document.origin,profileId:document.profileId)else{completion(.failure(NativeMailBuildMarkerFailure.unavailable));return}
  if mode=="absence" {guard expectedMarker==nil,receiptDigest==nil else{completion(.failure(NativeMailBuildMarkerFailure.corrupt));return}}
  else {guard let expectedMarker,policy.expected(expectedMarker,scope:scope),(mode=="committed" ? NativeMailBuildTransitionWire.hex(receiptDigest) != nil:receiptDigest==nil)else{completion(.failure(NativeMailBuildMarkerFailure.corrupt));return}}
  var args:[String:Any]=["version":1,"origin":document.origin,"scopeKey":scope,"currentBuildId":policy.currentBuildId,"mode":mode];if let expectedMarker{args["expected"]=expectedMarker};if let receiptDigest{args["receiptDigest"]=receiptDigest}
  document.view.callAsyncJavaScript(NativeMailBuildTransitionMarkerWitness.program,arguments:["expected":args],in:nil,in:WKContentWorld.world(name:"OutlookMailBuildTransitionMarkerWitness.v1")){[weak document] result in
   guard let document,document.isLive,document.buildId==policy.currentBuildId else{completion(.failure(NativeMailBuildMarkerFailure.unavailable));return}
   switch result {
   case .failure(let error):completion(.failure(error))
   case .success(let object):
    guard let row=object as? [String:Any],(try? NativeMailBuildTransitionWire.json(row).count).map({$0<=256*1024})==true,validMarker(row,policy:policy,scope:scope,expectedMarker:expectedMarker,mode:mode,receiptDigest:receiptDigest)else{completion(.failure(NativeMailBuildMarkerFailure.corrupt));return};completion(.success(row))
   }
  }
 }
 static func validMarker(_ row:[String:Any],policy:NativeMailBuildTransitionPolicy,scope:String,expectedMarker:[String:Any]?,mode:String,receiptDigest:String?)->Bool {
  let base=["version","mode","scopeKey","sourceBuildId","sourceEpoch","sourceDigest","receiptState"]
  guard NativeMailBuildTransitionWire.integer(row["version"])==1,row["mode"] as? String==mode,row["scopeKey"] as? String==scope,NativeMailBuildTransitionWire.hex(row["sourceDigest"]) != nil,let epoch=NativeMailBuildTransitionWire.integer(row["sourceEpoch"]),epoch>=1,let state=row["receiptState"] as? String else{return false}
  if mode=="absence" {return expectedMarker==nil && receiptDigest==nil && NativeMailBuildTransitionWire.exact(row,base) && row["sourceBuildId"] as? String==policy.currentBuildId && ["absent","present"].contains(state)}
  guard let expectedMarker,policy.expected(expectedMarker,scope:scope)else{return false}
  if mode=="committed" {return state=="matching" && NativeMailBuildTransitionWire.exact(row,base+["receiptDigest"]) && row["sourceBuildId"] as? String==policy.currentBuildId && epoch>=(NativeMailBuildTransitionWire.integer(expectedMarker["expectedEpoch"]) ?? 9007199254740991)+1 && NativeMailBuildTransitionWire.hex(receiptDigest) != nil && row["receiptDigest"] as? String==receiptDigest}
  guard mode=="abort",receiptDigest==nil,["absent","foreign"].contains(state),NativeMailBuildTransitionWire.exact(row,base+(state=="foreign" ? ["receiptDigest"]:[])),row["sourceBuildId"] as? String==expectedMarker["fromBuildId"] as? String,epoch==NativeMailBuildTransitionWire.integer(expectedMarker["expectedEpoch"]),row["sourceDigest"] as? String==expectedMarker["sourceDigest"] as? String else{return false}
  return state=="absent" || NativeMailBuildTransitionWire.hex(row["receiptDigest"]) != nil
 }
}
