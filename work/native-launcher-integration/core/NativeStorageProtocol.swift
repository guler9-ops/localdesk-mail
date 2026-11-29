import Foundation

// Serial native protocol adapter only. The installed Host must still supply
// actual admitted kernel ownership, private pipes and retirement work scopes.
final class NativeStorageEnvelopeSession {
 private var clientNonce:String?,epoch:String?,sequence=0
 private let nativeNonce=storageNonce()
 private var ids=Set<String>()
 private(set) var retired=false
 private let handle:([String:Any])throws->[String:Any]
 private static let schemas:[String:[String]]=["owner-proof":[],"status":[],"inspect":[],"legacy":[],"prepare-sources":["expected"],"begin":["expectedSources"],"recover":["transitionId"],"stage":["transitionId"],"activate":["transitionId"],"read":[],"guard":[],"cas":["expected","payload"]]
 private static let authorityFailures:Set<String>=["lease-lost","commit-unconfirmed","admission","owner-record","owner-record-stale","owner-record-missing","legacy-owner","source-stale","source-alias","foreign-intent","foreign-freeze","path"]
 init(handle:@escaping([String:Any])throws->[String:Any]){self.handle=handle}
 func retire(){retired=true}
 private func invalid()throws->Never{retired=true;throw StorageFailure("storage-frame-binding","Invalid private storage binding")}
 private func uuid(_ value:Any?)->String?{guard let text=value as? String,text.range(of:"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$",options:.regularExpression) != nil else{return nil};return text}
 func receive(_ raw:Data)throws->[String:Any]{
  guard !Thread.isMainThread,!retired else{try invalid()}
  let q:[String:Any];do{q=try NativeStorageJSON.object(raw)}catch{retired=true;throw error}
  guard storageInteger(q["version"])==1,q["domain"] as? String=="NJP1",let id=uuid(q["id"]),ids.count<65536,!ids.contains(id) else{try invalid()}
  if clientNonce==nil{
   guard storageExact(q,["version","domain","type","id","nonce"]),q["type"] as? String=="hello",storageHex(q["nonce"]),let nonce=q["nonce"] as? String else{try invalid()}
   let proof:[String:Any];do{proof=try handle(["id":id,"command":"owner-proof"])}catch{retired=true;throw error}
   guard storageExact(proof,["domain","epoch","root","sourceNames","profileIdentity","configDigest","sourceSetDigest"]),proof["domain"] as? String=="NJP1",["epoch","profileIdentity","configDigest","sourceSetDigest"].allSatisfy({storageHex(proof[$0])}),let root=proof["root"] as? String,root.hasPrefix("/"),root.utf8.count<=4096,!root.unicodeScalars.contains(where:{$0.value<32 || $0.value==127}),let names=proof["sourceNames"] as? [String:String],names==["folders":"folder-intents-v1.json","transfers":"transfer-intents-v1.json"] else{try invalid()}
   ids.insert(id);clientNonce=nonce;epoch=proof["epoch"] as? String
   var answer=proof;answer["version"]=1;answer["type"]="hello";answer["id"]=id;answer["clientNonce"]=nonce;answer["nativeNonce"]=nativeNonce;return answer
  }
  guard storageExact(q,["version","domain","type","id","clientNonce","nativeNonce","epoch","sequence","command","input"]),q["type"] as? String=="command",q["clientNonce"] as? String==clientNonce,q["nativeNonce"] as? String==nativeNonce,q["epoch"] as? String==epoch,let number=storageInteger(q["sequence"]),sequence<9007199254740991,number==sequence+1,let command=q["command"] as? String,let fields=Self.schemas[command],let input=q["input"] as? [String:Any],storageExact(input,fields) else{try invalid()}
  sequence=number;ids.insert(id)
  var request=input;request["id"]=id;request["command"]=command
  var answer:[String:Any]=["version":1,"domain":"NJP1","type":"result","id":id,"clientNonce":clientNonce!,"nativeNonce":nativeNonce,"epoch":epoch!,"sequence":number]
  do{answer["result"]=try handle(request)}catch{
   let code=(error as? StorageFailure)?.code ?? "storage-native"
   guard code.range(of:"^[a-z][a-z0-9-]{0,79}$",options:.regularExpression) != nil else{try invalid()}
   answer["type"]="error";answer["code"]=code
   if Self.authorityFailures.contains(code){retired=true}
  }
  return answer
 }
}
