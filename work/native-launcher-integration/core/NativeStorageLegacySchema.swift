import Foundation
import CoreFoundation

// Read-only v1 portfolio validation mirrors the three original journal
// decoders. It never normalizes or serializes their persisted source bytes.
enum NativeStorageLegacySchema {
 private static func fail()->StorageFailure{StorageFailure("legacy-schema","Diese vorhandene Ablage benötigt weitere Prüfung. Alle Daten bleiben erhalten.")}
 private static func object(_ x:Any?)->[String:Any]?{x as? [String:Any]}
 private static func allowed(_ x:[String:Any],_ keys:[String])->Bool{Set(x.keys).isSubset(of:Set(keys))}
 private static func regex(_ x:Any?,_ pattern:String)->Bool{guard let s=x as? String else{return false};return s.range(of:pattern,options:.regularExpression) != nil}
 private static func id(_ x:Any?)->Bool{regex(x,"^[A-Za-z0-9_-]{1,255}$")}
 private static func stamp(_ x:Any?)->Bool{guard let n=storageInteger(x) else{return false};return n>=0}
 private static func string(_ x:Any?,_ min:Int,_ max:Int)->Bool{guard let s=x as? String else{return false};return s.utf16.count>=min && s.utf16.count<=max}
 private static func boolean(_ x:Any?)->Bool{guard let n=x as? NSNumber else{return false};return CFGetTypeID(n)==CFBooleanGetTypeID()}
 private static func state(_ x:Any?)->Bool{regex(x,"^[\\x21-\\x7e]{1,256}$")}
 private static func one(_ x:Any?,_ values:[String])->Bool{guard let s=x as? String else{return false};return values.contains(s)}
 private static func optional(_ row:[String:Any],_ key:String,_ validator:(Any?)->Bool)->Bool{row[key]==nil || validator(row[key])}
 private static func nullOrID(_ x:Any?)->Bool{x is NSNull || id(x)}
 private static func role(_ x:Any?)->Bool{x is NSNull || regex(x,"^[a-z][a-z0-9-]{0,40}$")}
 private static func email(_ x:Any?)->Bool{string(x,0,254) && regex(x,"^\\S+@\\S+$")}
 private static func folderName(_ x:Any?)->Bool{
  guard let s=x as? String,(1...45).contains(s.unicodeScalars.count),s.uppercased() != "INBOX" else{return false}
  return !s.unicodeScalars.contains{CharacterSet.controlCharacters.contains($0) || $0=="/" || $0=="\\"}
 }
 private static func box(_ x:Any?)->Bool{
  guard let o=object(x),allowed(o,["id","name","role","parentId"]) else{return false}
  return id(o["id"]) && string(o["name"],1,1000) && role(o["role"]) && o["parentId"] is NSNull
 }
 static func validate(_ bytes:Data,name:String)throws->Int{
  guard bytes.count<=500000 else{throw fail()};let v=try NativeStorageJSON.object(bytes)
  let submission=name=="journal-v1.json",folders=name=="folder-intents-v1.json"
  guard ["journal-v1.json","folder-intents-v1.json","transfer-intents-v1.json"].contains(name),allowed(v,submission ? ["version","rows"]:["version","resources","rows"]),storageInteger(v["version"])==1,let rows=v["rows"] as? [[String:Any]],rows.count<=50 else{throw fail()}
  var resources:[String:Any]=[:]
  if !submission{guard let found=object(v["resources"]),found.count<=(folders ? 50:1250),found.allSatisfy({storageHex($0.key) && stamp($0.value)}) else{throw fail()};resources=found}
  var seen=Set<String>()
  for row in rows{
   guard storageHex(row["id"]),seen.insert(row["id"] as! String).inserted,storageHex(row["revision"]),storageHex(row["owner"]),stamp(row["createdAt"]),let source=object(row["source"]) else{throw fail()}
   if submission{
    guard allowed(row,["id","revision","owner","source","fingerprint","state","createdAt","emailId","submissionId","messageId"]),storageHex(row["fingerprint"]),one(row["state"],["drafting","draft-created","submitting","accepted","unknown","rejected","observed","reviewed"]),allowed(source,["provider","identity","connection"]),source["provider"] as? String=="fastmail",storageHex(source["connection"]),storageHex(source["identity"]),optional(row,"emailId",id),optional(row,"submissionId",id),regex(row["messageId"],"^<[a-f0-9]{64}@outlook-local.invalid>$") else{throw fail()}
   }else if folders{
    guard allowed(row,["id","revision","owner","source","resource","resourceVersion","operation","name","previousName","mailboxId","mailboxRole","mailboxState","state","createdAt","dispatchedAt","completedAt","resultId","detail"]),allowed(source,["accountId","accountSource","revision","identity","email"]),string(source["accountId"],0,100),storageHex(source["identity"]),email(source["email"]),regex(source["accountSource"],"^[a-f0-9]{32}$"),string(source["revision"],1,128),storageHex(row["resource"]),stamp(row["resourceVersion"]),one(row["operation"],["create","rename","delete"]),folderName(row["name"]),string(row["previousName"],0,1000),nullOrID(row["mailboxId"]),role(row["mailboxRole"]),state(row["mailboxState"]),one(row["state"],["prepared","dispatching","accepted","rejected","unknown","cancelled","clarified"]),optional(row,"dispatchedAt",stamp),optional(row,"completedAt",stamp),optional(row,"resultId",id),optional(row,"detail",{one($0,["state-mismatch","denied","not-empty","has-children","provider-rejected","response-unconfirmed","cancelled","manually-clarified"])}),let resource=row["resource"] as? String,let maximum=storageInteger(resources[resource]),let version=storageInteger(row["resourceVersion"]),version<=maximum else{throw fail()}
   }else{
    guard allowed(row,["id","revision","owner","source","from","to","fromSource","toSource","operation","intent","mailboxDigest","preparedEmailState","dispatchEmailState","state","createdAt","dispatchedAt","completedAt","verificationRequired","items"]),allowed(source,["accountId","accountSource","revision","identity","email","providerAccountId"]),regex(source["accountId"],"^[A-Za-z0-9_-]{1,100}$"),regex(source["accountSource"],"^[a-f0-9]{32}$"),state(source["revision"]),storageHex(source["identity"]),email(source["email"]),id(source["providerAccountId"]),box(row["from"]),box(row["to"]),(row["from"] as? [String:Any])?["id"] as? String != (row["to"] as? [String:Any])?["id"] as? String,regex(row["fromSource"],"^[a-f0-9]{32}$"),regex(row["toSource"],"^[a-f0-9]{32}$"),one(row["operation"],["copy","move"]),one(row["intent"],["copy","move","archive","trash"]),((row["operation"] as? String=="copy")==((row["intent"] as? String)=="copy")),storageHex(row["mailboxDigest"]),state(row["preparedEmailState"]),optional(row,"dispatchEmailState",state),one(row["state"],["prepared","dispatching","completed","unknown","cancelled"]),optional(row,"dispatchedAt",stamp),optional(row,"completedAt",stamp),boolean(row["verificationRequired"]),let items=row["items"] as? [[String:Any]],(1...25).contains(items.count) else{throw fail()}
    var emails=Set<String>()
    for item in items{
     guard allowed(item,["emailId","blobId","membershipDigest","targetMember","resource","resourceVersion","state","reason","reportedAccepted"]),id(item["emailId"]),id(item["blobId"]),storageHex(item["membershipDigest"]),boolean(item["targetMember"]),stamp(item["resourceVersion"]),one(item["state"],["prepared","pending","noop","accepted","rejected","unknown","clarified"]),one(item["reason"],["none","denied","not-found","state-mismatch","membership-changed","response-unconfirmed","provider-rejected","manually-clarified"]),boolean(item["reportedAccepted"]),let emailID=item["emailId"] as? String,emails.insert(emailID).inserted,let resource=item["resource"] as? String,resource==storageHash(try JSONSerialization.data(withJSONObject:["fastmail-transfer-v1",source["identity"]!,source["providerAccountId"]!,emailID],options:[.withoutEscapingSlashes])),let maximum=storageInteger(resources[resource]),let version=storageInteger(item["resourceVersion"]),version<=maximum else{throw fail()}
    }
   }
  }
  return rows.count
 }
}
