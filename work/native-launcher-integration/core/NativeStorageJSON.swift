import Foundation

// NJP1 has its own bounds and numeric grammar. Never use permissive Foundation
// object decoding alone: duplicate decoded keys must fail before dispatch.
struct NativeStorageJSON {
 private let bytes:[UInt8]
 private var p=0,tokens=0
 private init(_ data:Data){bytes=Array(data)}
 private mutating func white(){while p<bytes.count && [9,10,13,32].contains(bytes[p]){p+=1}}
 private mutating func take(_ byte:UInt8)->Bool{white();guard p<bytes.count,bytes[p]==byte else{return false};p+=1;return true}
 private func failure()->StorageFailure{StorageFailure("storage-frame-encoding","Invalid private storage frame")}
 private mutating func codeUnit()throws->UInt16{
  guard p+4<=bytes.count else{throw failure()};var value:UInt16=0
  for _ in 0..<4{let b=bytes[p];p+=1;let digit:UInt16
   switch b{case 48...57:digit=UInt16(b-48);case 65...70:digit=UInt16(b-55);case 97...102:digit=UInt16(b-87);default:throw failure()}
   value=value*16+digit
  };return value
 }
 private mutating func string()throws->String{
  white();let start=p;guard take(34) else{throw failure()}
  while p<bytes.count{
   let b=bytes[p];p+=1
   if b==34{
    let wrapped=Data([91]+Array(bytes[start..<p])+[93])
    guard let values=try JSONSerialization.jsonObject(with:wrapped) as? [String],values.count==1 else{throw failure()};return values[0]
   }
   guard b>=32 else{throw failure()}
   if b==92{
    guard p<bytes.count else{throw failure()};let escape=bytes[p];p+=1
    if escape==117{
     let unit=try codeUnit()
     if (0xD800...0xDBFF).contains(unit){guard p+2<=bytes.count,bytes[p]==92,bytes[p+1]==117 else{throw failure()};p+=2;let low=try codeUnit();guard (0xDC00...0xDFFF).contains(low) else{throw failure()}}
     else if (0xDC00...0xDFFF).contains(unit){throw failure()}
    }else{guard [34,92,47,98,102,110,114,116].contains(escape) else{throw failure()}}
   }
  };throw failure()
 }
 private mutating func value(_ depth:Int)throws{
  white();tokens+=1;guard depth<=64,tokens<=500000,p<bytes.count else{throw failure()}
  switch bytes[p]{
  case 123:
   p+=1;var keys=Set<String>();if take(125){return}
   while true{let key=try string();guard keys.insert(key).inserted,take(58) else{throw failure()};try value(depth+1);if take(125){return};guard take(44) else{throw failure()}}
  case 91:
   p+=1;if take(93){return};while true{try value(depth+1);if take(93){return};guard take(44) else{throw failure()}}
  case 34:_=try string()
  default:
   for word in ["true","false","null"]{let literal=Array(word.utf8);if bytes.count-p>=literal.count && Array(bytes[p..<p+literal.count])==literal{p+=literal.count;return}}
   let start=p
   if bytes[p]==45{p+=1};guard p<bytes.count else{throw failure()}
   if bytes[p]==48{p+=1}else{guard (49...57).contains(bytes[p]) else{throw failure()};while p<bytes.count && (48...57).contains(bytes[p]){p+=1}}
   if p<bytes.count && bytes[p]==46{p+=1;let begin=p;while p<bytes.count && (48...57).contains(bytes[p]){p+=1};guard p>begin else{throw failure()}}
   if p<bytes.count && [69,101].contains(bytes[p]){p+=1;if p<bytes.count && [43,45].contains(bytes[p]){p+=1};let begin=p;while p<bytes.count && (48...57).contains(bytes[p]){p+=1};guard p>begin else{throw failure()}}
   guard let number=Double(String(decoding:bytes[start..<p],as:UTF8.self)),number.isFinite else{throw failure()}
  }
 }
 static func object(_ data:Data)throws->[String:Any]{
  guard !data.isEmpty,data.count<2_250_000,let text=String(data:data,encoding:.utf8),!text.hasPrefix("\u{feff}") else{throw StorageFailure("storage-frame-encoding","Strict bounded UTF8 required")}
  var parser=NativeStorageJSON(data);try parser.value(0);parser.white()
  guard parser.p==parser.bytes.count,let result=try JSONSerialization.jsonObject(with:data) as? [String:Any] else{throw StorageFailure("storage-frame-encoding","Exact storage object required")};return result
 }
}
