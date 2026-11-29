import Foundation
import CoreFoundation
import CryptoKit

enum NativeMailBuildTransitionWire {
 static func hex(_ value:Any?)->String?{guard let s=value as? String,s.utf8.count==64,s.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)})else{return nil};return s}
 static func uuid(_ value:Any?)->String?{guard let s=value as? String,UUID(uuidString:s)?.uuidString.lowercased()==s else{return nil};return s}
 static func integer(_ value:Any?)->Double?{guard let n=value as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID(),n.doubleValue.isFinite,n.doubleValue>=0,n.doubleValue<=9007199254740991,n.doubleValue.rounded(.towardZero)==n.doubleValue else{return nil};return n.doubleValue}
 static func exact(_ row:[String:Any],_ keys:[String])->Bool{Set(row.keys)==Set(keys)}
 static func digest(_ bytes:Data)->String{SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined()}
 static func json(_ value:Any)throws->Data{guard JSONSerialization.isValidJSONObject(value)else{throw NativeMailBuildMarkerFailure.corrupt};return try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.withoutEscapingSlashes])}
 static func scope(origin:String,profileId:String)throws->String {
  // Byte-identical to OriginSourceLease JSON.stringify({origin,profileId,keys}).
  // Field order is intentional, not canonical/sorted object order.
  func quoted(_ s:String)throws->String{let d=try JSONSerialization.data(withJSONObject:[s],options:[.withoutEscapingSlashes]);let t=String(decoding:d,as:UTF8.self);return String(t.dropFirst().dropLast())}
  let keys=["outlook-demo-mail","outlook-demo-folders","outlook-demo-mail-folder-parents","outlook-demo-favorites","outlook-demo-compose-recovery"].sorted()
  let k=String(decoding:try JSONSerialization.data(withJSONObject:keys,options:[.withoutEscapingSlashes]),as:UTF8.self)
  return digest(Data(("{\"origin\":"+(try quoted(origin))+",\"profileId\":"+(try quoted(profileId))+",\"keys\":"+k+"}").utf8))
 }
 static let expectedKeys=["transitionId","policyId","scopeKey","fromBuildId","toBuildId","expectedEpoch","sourceDigest","metadataDigest"]
 static let receiptKeys=["id","version","transitionId","policyId","scopeKey","fromBuildId","toBuildId","priorEpoch","newEpoch","sourceDigest","metadataDigest","state"]
}

// Only trusted Native factory/spec construction supplies this policy. This
// type never derives predecessor approval from a web/HTTP/ENV request.
struct NativeMailBuildTransitionPolicy {
 let currentBuildId:String,reviewedBuildIds:Set<String>,policyId:String
 init(currentBuildId:String,reviewedBuildIds:Set<String>)throws {
  guard NativeMailBuildTransitionWire.hex(currentBuildId) != nil,reviewedBuildIds.count<=16,!reviewedBuildIds.contains(currentBuildId),reviewedBuildIds.allSatisfy({NativeMailBuildTransitionWire.hex($0) != nil})else{throw NativeMailBuildMarkerFailure.corrupt}
  self.currentBuildId=currentBuildId;self.reviewedBuildIds=reviewedBuildIds
  policyId=NativeMailBuildTransitionWire.digest(try NativeMailBuildTransitionWire.json(["version":1,"currentBuildId":currentBuildId,"reviewedBuildIds":reviewedBuildIds.sorted()]))
 }
 func expected(_ row:[String:Any],scope:String)->Bool {
  NativeMailBuildTransitionWire.exact(row,NativeMailBuildTransitionWire.expectedKeys) && NativeMailBuildTransitionWire.uuid(row["transitionId"]) != nil && row["policyId"] as? String==policyId && row["scopeKey"] as? String==scope && reviewedBuildIds.contains(row["fromBuildId"] as? String ?? "") && row["toBuildId"] as? String==currentBuildId && (NativeMailBuildTransitionWire.integer(row["expectedEpoch"]) ?? 0)>=1 && (NativeMailBuildTransitionWire.integer(row["expectedEpoch"]) ?? 9007199254740991)<9007199254740991 && NativeMailBuildTransitionWire.hex(row["sourceDigest"]) != nil && NativeMailBuildTransitionWire.hex(row["metadataDigest"]) != nil
 }
 func receipt(_ row:[String:Any],scope:String)->Bool {
  guard NativeMailBuildTransitionWire.exact(row,NativeMailBuildTransitionWire.receiptKeys),row["id"] as? String=="source-build-transition-last",NativeMailBuildTransitionWire.integer(row["version"])==1,row["state"] as? String=="source-committed",let prior=NativeMailBuildTransitionWire.integer(row["priorEpoch"]),let next=NativeMailBuildTransitionWire.integer(row["newEpoch"]),next==prior+1 else{return false}
  return expected(["transitionId":row["transitionId"]!,"policyId":row["policyId"]!,"scopeKey":row["scopeKey"]!,"fromBuildId":row["fromBuildId"]!,"toBuildId":row["toBuildId"]!,"expectedEpoch":prior,"sourceDigest":row["sourceDigest"]!,"metadataDigest":row["metadataDigest"]!],scope:scope)
 }
}
