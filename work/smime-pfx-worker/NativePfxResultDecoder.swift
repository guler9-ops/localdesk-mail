import Foundation
import CryptoKit

// Only the strict decoder in this file can mint a selected-identity receipt.
struct NativePfxSelectedIdentity {
 let pfxDigest: String
 let certificateDER: Data
 let fingerprint: String
 let mailbox: String
 let inputDigest: String
 let signAllowed: Bool
 let decryptAllowed: Bool
 // These invariants are established by complete-frame/exit/digest/facts validation.
 var macVerified: Bool {true}
 var possessionVerified: Bool {true}
 fileprivate init(pfxDigest: String, certificateDER: Data, fingerprint: String, mailbox: String, inputDigest: String, signAllowed: Bool, decryptAllowed: Bool) {
  self.pfxDigest=pfxDigest; self.certificateDER=certificateDER; self.fingerprint=fingerprint
  self.mailbox=mailbox; self.inputDigest=inputDigest; self.signAllowed=signAllowed; self.decryptAllowed=decryptAllowed
 }
}
struct NativePfxInspectedIdentity {
 let fingerprint: String
 let certificateDER: Data
 let mailboxMatches: Bool
 let certificateAuthority: Bool
 let timeStatus: String
 let signAllowed: Bool
 let decryptAllowed: Bool
}
enum NativePfxJobResult {
 case inspected([NativePfxInspectedIdentity])
 case selected(NativePfxSelectedIdentity)
 case signed(Data, detached: Bool)
 case decrypted(Data, cipherBits: Int)
 case failed(String)
}
private indirect enum PfxJSON {
    case string(String), number(Int), bool(Bool), array([PfxJSON]), object([(String, PfxJSON)])
}
private struct PfxJSONParser {
    let bytes: [UInt8]
    var offset = 0
    var tokens = 0
    mutating func value(depth: Int = 0) throws -> PfxJSON {
        tokens += 1
        guard depth <= 8, tokens <= 2048, offset < bytes.count else { throw NativeCmsBridgeError.protocolViolation }
        switch bytes[offset] {
        case 34: return .string(try string())
        case 123:
            offset += 1; var fields = [(String, PfxJSON)](); var seen = Set<String>()
            if take(125) { return .object(fields) }
            while true {
                let key = try string()
                guard seen.insert(key).inserted, take(58) else { throw NativeCmsBridgeError.protocolViolation }
                fields.append((key, try value(depth: depth + 1)))
                if take(125) { break }
                guard take(44) else { throw NativeCmsBridgeError.protocolViolation }
            }
            return .object(fields)
        case 91:
            offset += 1; var values = [PfxJSON]()
            if take(93) { return .array(values) }
            while true {
                values.append(try value(depth: depth + 1))
                if take(93) { break }
                guard take(44) else { throw NativeCmsBridgeError.protocolViolation }
            }
            return .array(values)
        case 116:
            guard literal("true") else { throw NativeCmsBridgeError.protocolViolation }; return .bool(true)
        case 102:
            guard literal("false") else { throw NativeCmsBridgeError.protocolViolation }; return .bool(false)
        case 48...57:
            let start = offset; var number = 0
            while offset < bytes.count, (48...57).contains(bytes[offset]) {
                guard offset - start < 10, number <= (Int.max - 9) / 10 else { throw NativeCmsBridgeError.protocolViolation }
                number = number * 10 + Int(bytes[offset] - 48); offset += 1
            }
            guard offset - start == 1 || bytes[start] != 48 else { throw NativeCmsBridgeError.protocolViolation }
            return .number(number)
        default: throw NativeCmsBridgeError.protocolViolation
        }
    }
    mutating func take(_ byte: UInt8) -> Bool {
        if offset < bytes.count, bytes[offset] == byte { offset += 1; return true }; return false
    }
    mutating func literal(_ text: String) -> Bool {
        let value = Array(text.utf8)
        guard bytes.count - offset >= value.count, Array(bytes[offset..<(offset + value.count)]) == value else { return false }
        offset += value.count; return true
    }
    mutating func string() throws -> String {
        guard take(34) else { throw NativeCmsBridgeError.protocolViolation }
        let start = offset
        while offset < bytes.count, bytes[offset] != 34 {
            guard bytes[offset] >= 32, bytes[offset] <= 126, bytes[offset] != 92 else { throw NativeCmsBridgeError.protocolViolation }
            offset += 1
        }
        guard take(34) else { throw NativeCmsBridgeError.protocolViolation }
        return String(decoding: bytes[start..<(offset - 1)], as: UTF8.self)
    }
}

struct NativePfxResultDecoder {
 static let metadataMax=32768, payloadMax=24*1024*1024
 static let frameMax=metadataMax+payloadMax+12
 static func lengths(_ bytes: Data) throws -> (metadata:Int,payload:Int) {
  guard bytes.count>=12,Array(bytes.prefix(4))==[83,67,77,50] else{throw NativeCmsBridgeError.protocolViolation}
  let b=[UInt8](bytes.prefix(12));func n(_ p:Int)->Int{Int(b[p])<<24|Int(b[p+1])<<16|Int(b[p+2])<<8|Int(b[p+3])}
  let m=n(4),p=n(8);guard m>0,m<=metadataMax,p<=payloadMax else{throw NativeCmsBridgeError.protocolViolation};return(m,p)
 }
 private static func object(_ value:PfxJSON,_ names:[String])throws->[PfxJSON]{guard case .object(let pairs)=value,pairs.map({$0.0})==names else{throw NativeCmsBridgeError.facts};return pairs.map{$0.1}}
 private static func text(_ value:PfxJSON)throws->String{guard case .string(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func number(_ value:PfxJSON)throws->Int{guard case .number(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func bool(_ value:PfxJSON)throws->Bool{guard case .bool(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func array(_ value:PfxJSON)throws->[PfxJSON]{guard case .array(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func yes(_ value:PfxJSON)throws{guard try bool(value) else{throw NativeCmsBridgeError.facts}}
 private static func equal(_ value:PfxJSON,_ expected:String)throws{guard try text(value)==expected else{throw NativeCmsBridgeError.facts}}
 private static func digest(_ bytes:Data)->String{SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined()}
 static func decode(_ bytes:Data,expected:NativePfxFrame,exitCode:Int32)throws->NativePfxJobResult {
  let sizes=try lengths(bytes);guard bytes.count==12+sizes.metadata+sizes.payload else{throw NativeCmsBridgeError.protocolViolation}
  var parser=PfxJSONParser(bytes:Array(bytes[12..<(12+sizes.metadata)]));let root=try parser.value()
  guard parser.offset==parser.bytes.count,case .object(let pairs)=root,pairs.count>=9 else{throw NativeCmsBridgeError.protocolViolation}
  let prefix=["v","jobId","operation","profile","mailbox","selectedFingerprint","pfxDigest","inputDigest","state"]
  guard Array(pairs.prefix(9)).map({$0.0})==prefix else{throw NativeCmsBridgeError.protocolViolation}
  let v=pairs.map{$0.1};guard try number(v[0])==2 else{throw NativeCmsBridgeError.protocolViolation}
  for (i,s) in [(1,expected.jobID),(2,expected.operation.rawValue),(3,expected.profile.rawValue),(4,expected.mailbox),(5,expected.selectedFingerprint),(6,expected.pfxDigest),(7,expected.inputDigest)]{try equal(v[i],s)}
  if try text(v[8])=="failed"{
   guard pairs.map({$0.0})==prefix+["errorCode"],exitCode==2,sizes.payload==0 else{throw NativeCmsBridgeError.protocolViolation}
   let code=try text(v[9]);guard ["protocol","limit","unsupported","identity","selection","mailbox","policy","unlock_failed","crypto","io","cancelled"].contains(code) else{throw NativeCmsBridgeError.facts};return .failed(code)
  }
  try equal(v[8],"complete")
  guard pairs.map({$0.0})==prefix+["resultDigest","resultLength","facts"],exitCode==0 else{throw NativeCmsBridgeError.protocolViolation}
  let payload=bytes.subdata(in:(12+sizes.metadata)..<bytes.count)
  guard try number(v[10])==payload.count,try text(v[9])==digest(payload) else{throw NativeCmsBridgeError.protocolViolation}
  switch expected.operation {
  case .inspect,.select:
   let f=try object(v[11],["macVerified","bagCount","keyBagCount","certBagCount","certificates","identities","selectedFingerprint"])
   try yes(f[0]);try equal(f[6],expected.selectedFingerprint)
   let bags=try number(f[1]),keys=try number(f[2]),certBags=try number(f[3])
   guard bags>=2,bags<=64,keys>=1,keys<=8,certBags>=1,certBags<=32,keys+certBags<=bags,payload.count<=2*1024*1024 else{throw NativeCmsBridgeError.facts}
   let certs=try array(f[4]),identities=try array(f[5]);guard !certs.isEmpty,certs.count<=certBags,!identities.isEmpty,identities.count<=certs.count else{throw NativeCmsBridgeError.facts}
   var certificates=[(String,Data)](),end=0,last=""
   for cert in certs {
    let c=try object(cert,["fingerprint","offset","length"]),fp=try text(c[0]),offset=try number(c[1]),count=try number(c[2])
    guard offset==end,count>0,count<=65536,offset<=payload.count-count,fp>last else{throw NativeCmsBridgeError.facts}
    let der=payload.subdata(in:offset..<(offset+count));guard digest(der)==fp else{throw NativeCmsBridgeError.facts}
    certificates.append((fp,der));end+=count;last=fp
   }
   guard end==payload.count else{throw NativeCmsBridgeError.facts}
   var result=[NativePfxInspectedIdentity](),seen=Set<Int>()
   for identity in identities {
    let i=try object(identity,["fingerprint","certIndex","possessionVerified","mailboxMatches","ca","timeStatus","ku","eku","signAllowed","decryptAllowed"])
    let index=try number(i[1]);guard certificates.indices.contains(index),seen.insert(index).inserted else{throw NativeCmsBridgeError.facts}
    try equal(i[0],certificates[index].0);try yes(i[2])
    let mailbox=try bool(i[3]),ca=try bool(i[4]),time=try text(i[5]),ku=try object(i[6],["present","digitalSignature","keyEncipherment"]),eku=try object(i[7],["present","emailProtection"])
    let kp=try bool(ku[0]),ks=try bool(ku[1]),ke=try bool(ku[2]),ep=try bool(eku[0]),ee=try bool(eku[1]),sign=try bool(i[8]),decrypt=try bool(i[9])
    guard ["current","expired","notYetValid"].contains(time),(!sign || (mailbox && !ca && time=="current" && (!kp || ks) && (!ep || ee))),(!decrypt || (mailbox && !ca && time != "notYetValid" && (!kp || ke) && (!ep || ee))) else{throw NativeCmsBridgeError.facts}
    result.append(NativePfxInspectedIdentity(fingerprint:certificates[index].0,certificateDER:certificates[index].1,mailboxMatches:mailbox,certificateAuthority:ca,timeStatus:time,signAllowed:sign,decryptAllowed:decrypt))
   }
   if expected.operation == .inspect {return .inspected(result)}
   guard certs.count==1,result.count==1,let selected=result.first,selected.fingerprint==expected.selectedFingerprint,selected.mailboxMatches,(selected.signAllowed || selected.decryptAllowed) else{throw NativeCmsBridgeError.facts}
   return .selected(NativePfxSelectedIdentity(pfxDigest:expected.pfxDigest,certificateDER:selected.certificateDER,fingerprint:selected.fingerprint,mailbox:expected.mailbox,inputDigest:expected.inputDigest,signAllowed:selected.signAllowed,decryptAllowed:selected.decryptAllowed))
  case .sign:
   let f=try object(v[11],["macVerified","selectedFingerprint","possessionVerified","mailboxMatches","signatureAlgorithm","detached","chainEmbedded"])
   try yes(f[0]);try equal(f[1],expected.selectedFingerprint);try yes(f[2]);try yes(f[3]);try equal(f[4],"RSA-SHA256")
   let detached=try bool(f[5]);guard detached==(expected.profile == .detached),try !bool(f[6]),!payload.isEmpty else{throw NativeCmsBridgeError.facts}
   return .signed(payload,detached:detached)
  case .decrypt:
   let f=try object(v[11],["macVerified","selectedFingerprint","possessionVerified","mailboxMatches","integrity","contentType","cipher","tagBytes"])
   try yes(f[0]);try equal(f[1],expected.selectedFingerprint);try yes(f[2]);try yes(f[3]);try equal(f[4],"authenticated");try equal(f[5],"1.2.840.113549.1.9.16.1.23")
   let bits=expected.profile == .aes128 ? 128:256;try equal(f[6],"AES-\(bits)-GCM");guard try number(f[7])==16,payload.count<=20*1024*1024 else{throw NativeCmsBridgeError.facts};return .decrypted(payload,cipherBits:bits)
  }
 }
}
