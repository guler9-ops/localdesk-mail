import Foundation
import CryptoKit
enum NativeLegacyPfxJobResult {case decrypted(Data,cipherBits:Int);case failed(String)}
private indirect enum LegacyPfxJSON {
    case string(String), number(Int), bool(Bool), array([LegacyPfxJSON]), object([(String, LegacyPfxJSON)])
}
private struct LegacyPfxJSONParser {
    let bytes: [UInt8]
    var offset = 0
    var tokens = 0
    mutating func value(depth: Int = 0) throws -> LegacyPfxJSON {
        tokens += 1
        guard depth <= 8, tokens <= 2048, offset < bytes.count else { throw NativeCmsBridgeError.protocolViolation }
        switch bytes[offset] {
        case 34: return .string(try string())
        case 123:
            offset += 1; var fields = [(String, LegacyPfxJSON)](); var seen = Set<String>()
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
            offset += 1; var values = [LegacyPfxJSON]()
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

struct NativeLegacyPfxResultDecoder {
 static let metadataMax=32768, payloadMax=24*1024*1024
 static let frameMax=metadataMax+payloadMax+12
 static func lengths(_ bytes: Data) throws -> (metadata:Int,payload:Int) {
  guard bytes.count>=12,Array(bytes.prefix(4))==[76,68,67,49] else{throw NativeCmsBridgeError.protocolViolation}
  let b=[UInt8](bytes.prefix(12));func n(_ p:Int)->Int{Int(b[p])<<24|Int(b[p+1])<<16|Int(b[p+2])<<8|Int(b[p+3])}
  let m=n(4),p=n(8);guard m>0,m<=metadataMax,p<=payloadMax else{throw NativeCmsBridgeError.protocolViolation};return(m,p)
 }
 private static func object(_ value:LegacyPfxJSON,_ names:[String])throws->[LegacyPfxJSON]{guard case .object(let pairs)=value,pairs.map({$0.0})==names else{throw NativeCmsBridgeError.facts};return pairs.map{$0.1}}
 private static func text(_ value:LegacyPfxJSON)throws->String{guard case .string(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func number(_ value:LegacyPfxJSON)throws->Int{guard case .number(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func bool(_ value:LegacyPfxJSON)throws->Bool{guard case .bool(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func array(_ value:LegacyPfxJSON)throws->[LegacyPfxJSON]{guard case .array(let x)=value else{throw NativeCmsBridgeError.facts};return x}
 private static func yes(_ value:LegacyPfxJSON)throws{guard try bool(value) else{throw NativeCmsBridgeError.facts}}
 private static func equal(_ value:LegacyPfxJSON,_ expected:String)throws{guard try text(value)==expected else{throw NativeCmsBridgeError.facts}}
 private static func digest(_ bytes:Data)->String{SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined()}
 static func decode(_ bytes:Data,expected:NativeLegacyPfxFrame,exitCode:Int32)throws->NativeLegacyPfxJobResult {
  let sizes=try lengths(bytes);guard bytes.count==12+sizes.metadata+sizes.payload else{throw NativeCmsBridgeError.protocolViolation}
  var parser=LegacyPfxJSONParser(bytes:Array(bytes[12..<(12+sizes.metadata)]));let root=try parser.value()
  guard parser.offset==parser.bytes.count,case .object(let pairs)=root,pairs.count>=9 else{throw NativeCmsBridgeError.protocolViolation}
  let prefix=["v","jobId","operation","profile","mailbox","selectedFingerprint","pfxDigest","inputDigest","state"]
  guard Array(pairs.prefix(9)).map({$0.0})==prefix else{throw NativeCmsBridgeError.protocolViolation}
  let v=pairs.map{$0.1};guard try number(v[0])==3 else{throw NativeCmsBridgeError.protocolViolation}
  for (i,s) in [(1,expected.jobID),(2,expected.operation.rawValue),(3,expected.profile.rawValue),(4,expected.mailbox),(5,expected.selectedFingerprint),(6,expected.pfxDigest),(7,expected.inputDigest)]{try equal(v[i],s)}
  if try text(v[8])=="failed"{
   guard pairs.map({$0.0})==prefix+["errorCode"],exitCode==2,sizes.payload==0 else{throw NativeCmsBridgeError.protocolViolation}
   let code=try text(v[9]);guard ["protocol","limit","unsupported","legacy-decrypt-failed","crypto"].contains(code) else{throw NativeCmsBridgeError.facts};return .failed(code)
  }
  try equal(v[8],"complete")
  guard pairs.map({$0.0})==prefix+["resultDigest","resultLength","facts"],exitCode==0 else{throw NativeCmsBridgeError.protocolViolation}
  let payload=bytes.subdata(in:(12+sizes.metadata)..<bytes.count)
  guard try number(v[10])==payload.count,try text(v[9])==digest(payload) else{throw NativeCmsBridgeError.protocolViolation}
  let facts=try object(v[11],["pfxMacVerified","selectedFingerprint","possessionVerified","mailboxMatches","integrity","contentType","cipher","legacyReadOnly"])
  try yes(facts[0]);try equal(facts[1],expected.selectedFingerprint);try yes(facts[2]);try yes(facts[3]);try equal(facts[4],"not-provided");try equal(facts[5],"1.2.840.113549.1.7.3");try yes(facts[7])
  let bits=expected.profile == .aes128 ? 128:256;try equal(facts[6],"AES-\(bits)-CBC");guard payload.count<=20*1024*1024 else{throw NativeCmsBridgeError.facts};return .decrypted(payload,cipherBits:bits)
 }
}
