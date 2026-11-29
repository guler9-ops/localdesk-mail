struct ProtectionChannelFailure:Error{let code:String;let message:String;init(_ code:String,_ message:String){self.code=code;self.message=message}}
import Foundation

// Validate duplicate keys, depth/tokens, integer range and UTF8 before Foundation
// decoding. Escaped keys compare by their decoded value, not raw spelling.
struct NativeProtectionJSON {
 var bytes:[UInt8];var p=0,tokens=0
 mutating func ws(){while p<bytes.count && [9,10,13,32].contains(bytes[p]){p+=1}}
 mutating func take(_ b:UInt8)->Bool{ws();if p<bytes.count && bytes[p]==b{p+=1;return true};return false}
 mutating func string()throws->String{
  ws();let start=p;guard take(34) else{throw ProtectionChannelFailure("protocol","JSON string required")}
  var escaped=false
  while p<bytes.count {
   let b=bytes[p];p+=1
   if !escaped && b==34 {
    guard p-start<=32_000_000,let value=try JSONSerialization.jsonObject(with:Data([91]+Array(bytes[start..<p])+[93])) as? [String],value.count==1 else{throw ProtectionChannelFailure("protocol","Invalid JSON string")};return value[0]
   }
   guard b>=32 else{throw ProtectionChannelFailure("protocol","JSON control character")}
   if escaped{escaped=false}else if b==92{escaped=true}
  };throw ProtectionChannelFailure("protocol","Unterminated JSON string")
 }
 mutating func value(_ depth:Int=0)throws{
  ws();tokens+=1;guard depth<=20,tokens<=40000,p<bytes.count else{throw ProtectionChannelFailure("protocol","JSON bounds")}
  switch bytes[p] {
  case 123:
   p+=1;var names=Set<String>();if take(125){return}
   while true{let key=try string();guard names.insert(key).inserted,take(58) else{throw ProtectionChannelFailure("protocol","Duplicate JSON key")};try value(depth+1);if take(125){return};guard take(44) else{throw ProtectionChannelFailure("protocol","JSON object")}}
  case 91:p+=1;if take(93){return};while true{try value(depth+1);if take(93){return};guard take(44) else{throw ProtectionChannelFailure("protocol","JSON array")}}
  case 34:_=try string()
  case 48...57:
   let start=p;while p<bytes.count && bytes[p]>=48 && bytes[p]<=57{p+=1}
   guard p-start<=16,(p-start==1 || bytes[start] != 48),let n=UInt64(String(decoding:bytes[start..<p],as:UTF8.self)),n<=9007199254740991 else{throw ProtectionChannelFailure("protocol","JSON integer")}
  default:
   for literal in ["true","false","null"]{let b=Array(literal.utf8);if bytes.count-p>=b.count && Array(bytes[p..<p+b.count])==b{p+=b.count;return}}
   throw ProtectionChannelFailure("protocol","Invalid JSON value")
  }
 }
 static func object(_ data:Data)throws->[String:Any]{
  guard !data.isEmpty,data.count<=36_000_000,let text=String(data:data,encoding:.utf8),!text.hasPrefix("\u{feff}") else{throw ProtectionChannelFailure("protocol","Strict bounded UTF8 required")}
  var parser=NativeProtectionJSON(bytes:Array(data));try parser.value();parser.ws();guard parser.p==parser.bytes.count,let result=try JSONSerialization.jsonObject(with:data) as? [String:Any] else{throw ProtectionChannelFailure("protocol","Exact JSON object required")};return result
 }
}
