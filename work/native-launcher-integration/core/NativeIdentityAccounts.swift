import Foundation
import Darwin
import Security

enum NativeIdentityAccountsError: Error {case unavailable,protocolViolation,timeout,mainThread}

private indirect enum NiaJSON {
    case null, string(String), number(Int), bool(Bool), array([NiaJSON]), object([(String, NiaJSON)])
}
private struct NiaJSONParser {
    let bytes: [UInt8]
    var offset = 0
    var tokens = 0
    mutating func value(depth: Int = 0) throws -> NiaJSON {
        tokens += 1
        guard depth <= 8, tokens <= 1024, offset < bytes.count else { throw NativeIdentityAccountsError.protocolViolation }
        switch bytes[offset] {
        case 34: return .string(try string())
        case 123:
            offset += 1; var fields = [(String, NiaJSON)](); var seen = Set<String>()
            if take(125) { return .object(fields) }
            while true {
                let key = try string()
                guard seen.insert(key).inserted, take(58) else { throw NativeIdentityAccountsError.protocolViolation }
                fields.append((key, try value(depth: depth + 1)))
                if take(125) { break }
                guard take(44) else { throw NativeIdentityAccountsError.protocolViolation }
            }
            return .object(fields)
        case 91:
            offset += 1; var values = [NiaJSON]()
            if take(93) { return .array(values) }
            while true {
                values.append(try value(depth: depth + 1))
                if take(93) { break }
                guard take(44) else { throw NativeIdentityAccountsError.protocolViolation }
            }
            return .array(values)
        case 110:
            guard literal("null") else { throw NativeIdentityAccountsError.protocolViolation }; return .null
        case 116:
            guard literal("true") else { throw NativeIdentityAccountsError.protocolViolation }; return .bool(true)
        case 102:
            guard literal("false") else { throw NativeIdentityAccountsError.protocolViolation }; return .bool(false)
        case 48...57:
            let start = offset; var number = 0
            while offset < bytes.count, (48...57).contains(bytes[offset]) {
                guard offset - start < 10, number <= (Int.max - 9) / 10 else { throw NativeIdentityAccountsError.protocolViolation }
                number = number * 10 + Int(bytes[offset] - 48); offset += 1
            }
            guard offset - start == 1 || bytes[start] != 48 else { throw NativeIdentityAccountsError.protocolViolation }
            return .number(number)
        default: throw NativeIdentityAccountsError.protocolViolation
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
        guard take(34) else { throw NativeIdentityAccountsError.protocolViolation }
        let start = offset
        while offset < bytes.count, bytes[offset] != 34 {
            guard bytes[offset] >= 32, bytes[offset] <= 126, bytes[offset] != 92 else { throw NativeIdentityAccountsError.protocolViolation }
            offset += 1
        }
        guard take(34) else { throw NativeIdentityAccountsError.protocolViolation }
        return String(decoding: bytes[start..<(offset - 1)], as: UTF8.self)
    }
}

struct NativeAccountContext:Equatable {
 let owner:String
 let accountSource:String
 let mailbox:String
 let generation:String
 static func ==(left:Self,right:Self)->Bool{left.owner==right.owner&&left.accountSource==right.accountSource&&Array(left.mailbox.utf8)==Array(right.mailbox.utf8)&&left.generation==right.generation}
 var supportsProtectedIdentity:Bool{mailbox.utf8.allSatisfy{$0<128}}
}
struct NativeAccountSummary {
 let accountId:String
 let accountSource:String
 let mailbox:String
 let auth:String
 let connectionHint:String
 let needsReconnect:Bool
 var supportsProtectedIdentity:Bool{mailbox.utf8.allSatisfy{$0<128}}
}
final class NativeAccountHandle {
 fileprivate let token:String
 fileprivate let channel:String
 private let lock=NSLock();private var retired=false,releaseClaimed=false
 fileprivate func claimRelease()->Bool{lock.lock();defer{lock.unlock()};retired=true;if releaseClaimed{return false};releaseClaimed=true;return true}
 fileprivate func retire(){lock.lock();retired=true;lock.unlock()}
 fileprivate func isRetired()->Bool{lock.lock();defer{lock.unlock()};return retired}
 let context:NativeAccountContext
 fileprivate init(token:String,context:NativeAccountContext,channel:String){self.token=token;self.context=context;self.channel=channel}
}
final class NativeIdentityAccounts {
 private let ioLock=NSLock(),stateLock=NSLock()
 private var readFD:Int32,writeFD:Int32,retired=false,sequence=0,incarnation="",pending=0
 private let background=DispatchQueue(label:"outlook.native.identity.rpc-release")
 private let channel=UUID().uuidString.lowercased(),owner:String,timeout:UInt64,cancelled:()->Bool
 init(responseFD:Int32,requestFD:Int32,owner:String,timeoutMilliseconds:Int=500,cancelled:@escaping()->Bool)throws{
  guard Self.hex(owner),timeoutMilliseconds>0,timeoutMilliseconds<=500,responseFD>=3,requestFD>=3,responseFD != requestFD else{throw NativeIdentityAccountsError.unavailable}
  var a=stat(),b=stat();guard fstat(responseFD,&a)==0,fstat(requestFD,&b)==0,a.st_mode&S_IFMT==S_IFIFO,b.st_mode&S_IFMT==S_IFIFO,!(a.st_dev==b.st_dev&&a.st_ino==b.st_ino) else{throw NativeIdentityAccountsError.unavailable}
  let r=fcntl(responseFD,F_DUPFD_CLOEXEC,16);guard r>=16 else{throw NativeIdentityAccountsError.unavailable}
  let w=fcntl(requestFD,F_DUPFD_CLOEXEC,16);guard w>=16 else{close(r);throw NativeIdentityAccountsError.unavailable}
  var duplicateA=stat(),duplicateB=stat(),sourceA=stat(),sourceB=stat()
  guard fstat(r,&duplicateA)==0,fstat(w,&duplicateB)==0,fstat(responseFD,&sourceA)==0,fstat(requestFD,&sourceB)==0,
   duplicateA.st_dev==a.st_dev,duplicateA.st_ino==a.st_ino,duplicateB.st_dev==b.st_dev,duplicateB.st_ino==b.st_ino,
   sourceA.st_dev==a.st_dev,sourceA.st_ino==a.st_ino,sourceB.st_dev==b.st_dev,sourceB.st_ino==b.st_ino else{close(r);close(w);throw NativeIdentityAccountsError.unavailable}
  guard fcntl(r,F_SETFL,fcntl(r,F_GETFL)|O_NONBLOCK)==0,fcntl(w,F_SETFL,fcntl(w,F_GETFL)|O_NONBLOCK)==0,fcntl(w,F_SETNOSIGPIPE,1)==0 else{close(r);close(w);throw NativeIdentityAccountsError.unavailable}
  readFD=r;writeFD=w;self.owner=owner;timeout=UInt64(timeoutMilliseconds)*1_000_000;self.cancelled=cancelled
 }
 deinit{if readFD>=0{close(readFD)};if writeFD>=0{close(writeFD)}}
 private static func hex(_ s:String)->Bool{s.utf8.count==64&&s.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}}
 private static func uuid(_ s:String)->Bool{UUID(uuidString:s)?.uuidString.lowercased()==s}
 private static func accountID(_ s:String)->Bool{s.utf8.count==36&&UUID(uuidString:s)?.uuidString.lowercased()==s.lowercased()}
 private static func string(_ v:NiaJSON)throws->String{guard case .string(let s)=v else{throw NativeIdentityAccountsError.protocolViolation};return s}
 private static func object(_ v:NiaJSON,_ keys:[String])throws->[NiaJSON]{guard case .object(let p)=v,p.map({$0.0})==keys else{throw NativeIdentityAccountsError.protocolViolation};return p.map{$0.1}}
 private static func bool(_ v:NiaJSON)throws->Bool{guard case .bool(let b)=v else{throw NativeIdentityAccountsError.protocolViolation};return b}
 private static func eaiMailbox(_ profile:NiaJSON,_ encoded:NiaJSON)throws->String{
  guard try string(profile)=="eai-utf8-v1" else{throw NativeIdentityAccountsError.protocolViolation}
  let value=try string(encoded)
  guard !value.isEmpty,value.utf8.count<=340,let data=Data(base64Encoded:value),data.count<=254,data.base64EncodedString()==value,let mailbox=String(data:data,encoding:.utf8),Data(mailbox.utf8)==data else{throw NativeIdentityAccountsError.protocolViolation}
  let parts=mailbox.split(separator:"@",omittingEmptySubsequences:false)
  guard parts.count==2 else{throw NativeIdentityAccountsError.protocolViolation}
  let local=String(parts[0]),domain=String(parts[1])
  guard !local.isEmpty,local.utf8.count<=64,local.utf8.contains(where:{$0>127}),!local.hasPrefix("."),!local.hasSuffix("."),!local.contains(".."),local.range(of:#"[\s\p{Cc}<>,;():"\\]"#,options:.regularExpression)==nil,domain.utf8.allSatisfy({$0<128}),domain==domain.lowercased(),domain.range(of:#"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])$"#,options:.regularExpression) != nil else{throw NativeIdentityAccountsError.protocolViolation}
  return mailbox
 }
 private static func context(_ v:NiaJSON)throws->NativeAccountContext{
  if case .object(let pairs)=v,pairs.map({$0.0})==["owner","accountSource","mailboxProfile","mailboxUtf8Base64","generation"]{
   let f=try object(v,["owner","accountSource","mailboxProfile","mailboxUtf8Base64","generation"]),who=try string(f[0]),source=try string(f[1]),mailbox=try eaiMailbox(f[2],f[3]),generation=try string(f[4])
   guard hex(who),source.utf8.count==32,source.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),uuid(generation) else{throw NativeIdentityAccountsError.protocolViolation}
   return NativeAccountContext(owner:who,accountSource:source,mailbox:mailbox,generation:generation)
  }
  let f=try object(v,["owner","accountSource","mailbox","generation"]);let who=try string(f[0]),source=try string(f[1]),mailbox=try string(f[2]),generation=try string(f[3])
  guard hex(who),source.utf8.count==32,source.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),uuid(generation),mailbox.count<=254,mailbox==mailbox.lowercased(),mailbox.range(of:#"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil else{throw NativeIdentityAccountsError.protocolViolation}
  return NativeAccountContext(owner:who,accountSource:source,mailbox:mailbox,generation:generation)
 }
 private func isRetired()->Bool{stateLock.lock();defer{stateLock.unlock()};return retired}
 private func closeOwned(){if readFD>=0{close(readFD);readFD = -1};if writeFD>=0{close(writeFD);writeFD = -1}}
 func invalidate(){stateLock.lock();retired=true;stateLock.unlock();if ioLock.try(){closeOwned();ioLock.unlock()}}
 private func rpc(_ method:String,_ payload:String)throws->NiaJSON{
  guard !Thread.isMainThread else{throw NativeIdentityAccountsError.mainThread}
  stateLock.lock();guard !retired,pending<8 else{stateLock.unlock();throw NativeIdentityAccountsError.unavailable};pending+=1;stateLock.unlock()
  defer{stateLock.lock();pending-=1;stateLock.unlock()}
  let start=DispatchTime.now().uptimeNanoseconds,deadline=start+timeout
  while !ioLock.try(){guard !isRetired(),!cancelled(),DispatchTime.now().uptimeNanoseconds<deadline else{throw NativeIdentityAccountsError.timeout};Thread.sleep(forTimeInterval:0.001)}
  defer{if isRetired(){closeOwned()};ioLock.unlock()}
  do{
   guard !isRetired(),!cancelled(),sequence<9_007_199_254_740_991 else{throw NativeIdentityAccountsError.unavailable}
   sequence+=1;let id=UUID().uuidString.lowercased();var nonceBytes=[UInt8](repeating:0,count:32);guard SecRandomCopyBytes(kSecRandomDefault,nonceBytes.count,&nonceBytes)==errSecSuccess else{throw NativeIdentityAccountsError.unavailable};let nonce=nonceBytes.map{String(format:"%02x",$0)}.joined()
   let text="{\"v\":1,\"channel\":\"\(channel)\",\"process\":\"\(incarnation)\",\"requestId\":\"\(id)\",\"nonce\":\"\(nonce)\",\"seq\":\(sequence),\"method\":\"\(method)\",\"payload\":\(payload)}"
   let body=Data(text.utf8);guard body.count<=16384 else{throw NativeIdentityAccountsError.protocolViolation};let n=UInt32(body.count);var frame=Data([78,73,65,49,UInt8((n>>24)&255),UInt8((n>>16)&255),UInt8((n>>8)&255),UInt8(n&255)]);frame.append(body)
   var offset=0,response=Data(),expected:Int?
   while true{
    guard !isRetired(),!cancelled(),DispatchTime.now().uptimeNanoseconds<deadline else{throw NativeIdentityAccountsError.timeout}
    var fds=[pollfd(fd:offset<frame.count ? writeFD:-1,events:Int16(POLLOUT),revents:0),pollfd(fd:readFD,events:Int16(POLLIN),revents:0)]
    if poll(&fds,2,10)<0{if errno==EINTR{continue};throw NativeIdentityAccountsError.unavailable}
    if offset<frame.count&&fds[0].revents != 0{let wrote=frame.withUnsafeBytes{write(writeFD,$0.baseAddress!.advanced(by:offset),frame.count-offset)};if wrote>0{offset+=wrote}else if errno != EAGAIN&&errno != EINTR{throw NativeIdentityAccountsError.unavailable}}
    if fds[1].revents != 0{var b=[UInt8](repeating:0,count:16392);let got=read(readFD,&b,b.count);if got==0{throw NativeIdentityAccountsError.unavailable};if got<0{if errno==EAGAIN||errno==EINTR{continue};throw NativeIdentityAccountsError.unavailable};response.append(contentsOf:b.prefix(got));guard response.count<=16392 else{throw NativeIdentityAccountsError.protocolViolation}
     if response.count>=8{let h=[UInt8](response.prefix(8));guard Array(h.prefix(4))==[78,73,65,49] else{throw NativeIdentityAccountsError.protocolViolation};let size=Int(h[4])<<24|Int(h[5])<<16|Int(h[6])<<8|Int(h[7]);guard size>0,size<=16384 else{throw NativeIdentityAccountsError.protocolViolation};expected=size+8}
    }
    if let count=expected,response.count>=count{
     guard response.count==count,offset==frame.count,DispatchTime.now().uptimeNanoseconds<deadline,!isRetired(),!cancelled() else{throw NativeIdentityAccountsError.protocolViolation}
     var parser=NiaJSONParser(bytes:Array(response.dropFirst(8)));let root=try parser.value();guard parser.offset==parser.bytes.count else{throw NativeIdentityAccountsError.protocolViolation}
     let fields=try Self.object(root,["v","channel","process","requestId","nonce","seq","method","result"])
     guard case .number(1)=fields[0],try Self.string(fields[1])==channel,try Self.string(fields[3])==id,try Self.string(fields[4])==nonce,case .number(let seq)=fields[5],seq==sequence,try Self.string(fields[6])==method else{throw NativeIdentityAccountsError.protocolViolation}
     let process=try Self.string(fields[2]);guard Self.uuid(process),incarnation.isEmpty||process==incarnation else{throw NativeIdentityAccountsError.protocolViolation};incarnation=process
     return fields[7]
    }
   }
  }catch{stateLock.lock();retired=true;stateLock.unlock();throw error}
 }
 private func validated<T>(_ body:()throws->T)throws->T{do{return try body()}catch NativeIdentityAccountsError.mainThread{throw NativeIdentityAccountsError.mainThread}catch{invalidate();throw error}}
 func establish()throws{try validated{let f=try Self.object(rpc("hello","{\"owner\":\"\(owner)\"}"),["owner"]);guard try Self.string(f[0])==owner else{throw NativeIdentityAccountsError.protocolViolation}}}
 func list()throws->[NativeAccountSummary]{try validated{
  let f=try Self.object(rpc("list","{}"),["accounts"]);guard case .array(let rows)=f[0],rows.count<=20 else{throw NativeIdentityAccountsError.protocolViolation}
  var seen=Set<String>();return try rows.map{v in
   if case .object(let pairs)=v,pairs.map({$0.0})==["accountId","accountSource","mailboxProfile","mailboxUtf8Base64","auth","connectionHint","needsReconnect"]{
    let f=try Self.object(v,["accountId","accountSource","mailboxProfile","mailboxUtf8Base64","auth","connectionHint","needsReconnect"]),id=try Self.string(f[0]),source=try Self.string(f[1]),mailbox=try Self.eaiMailbox(f[2],f[3]),auth=try Self.string(f[4]),hint=try Self.string(f[5])
    guard Self.accountID(id),seen.insert(id).inserted,source.utf8.count==32,source.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),auth=="password",!hint.isEmpty,hint.utf8.count<=253,hint.utf8.allSatisfy({$0>=33&&$0<=126}),hint.range(of:#"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil else{throw NativeIdentityAccountsError.protocolViolation}
    return NativeAccountSummary(accountId:id,accountSource:source,mailbox:mailbox,auth:auth,connectionHint:hint,needsReconnect:try Self.bool(f[6]))
   }
   let f=try Self.object(v,["accountId","accountSource","mailbox","auth","connectionHint","needsReconnect"]);let id=try Self.string(f[0]),source=try Self.string(f[1]),mailbox=try Self.string(f[2]),auth=try Self.string(f[3]),hint=try Self.string(f[4]);guard Self.accountID(id),seen.insert(id).inserted,source.count==32,source.allSatisfy({"0123456789abcdef".contains($0)}),mailbox.count<=254,mailbox==mailbox.lowercased(),mailbox.range(of:#"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil,["password","google","yahoo","fastmail"].contains(auth),!hint.isEmpty,hint.utf8.count<=253,hint.utf8.allSatisfy({$0>=33&&$0<=126}),auth=="password" ? hint.range(of:#"^[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil:hint==["google":"Google","yahoo":"Yahoo","fastmail":"Fastmail"][auth] else{throw NativeIdentityAccountsError.protocolViolation};return NativeAccountSummary(accountId:id,accountSource:source,mailbox:mailbox,auth:auth,connectionHint:hint,needsReconnect:try Self.bool(f[5]))}
 }}
 func open(accountId:String)throws->NativeAccountHandle?{try validated{
  guard Self.accountID(accountId) else{throw NativeIdentityAccountsError.unavailable};let f=try Self.object(rpc("open","{\"accountId\":\"\(accountId)\"}"),["token","context"])
  if case .null=f[1]{guard try Self.string(f[0])=="" else{throw NativeIdentityAccountsError.protocolViolation};return nil}
  let token=try Self.string(f[0]),context=try Self.context(f[1]);guard Self.uuid(token),context.owner==owner else{throw NativeIdentityAccountsError.protocolViolation};return NativeAccountHandle(token:token,context:context,channel:channel)
 }}
 func current(_ handle:NativeAccountHandle)->NativeAccountContext?{
  if isRetired()||handle.isRetired()||handle.channel != channel{return nil}
  do{let f=try Self.object(rpc("current","{\"token\":\"\(handle.token)\"}"),["current","context"])
   if try !Self.bool(f[0]){guard case .null=f[1] else{throw NativeIdentityAccountsError.protocolViolation};handle.retire();return nil}
   let context=try Self.context(f[1]);guard context==handle.context,context.owner==owner else{throw NativeIdentityAccountsError.protocolViolation};guard !isRetired(),!handle.isRetired() else{return nil};return context
  }catch NativeIdentityAccountsError.mainThread{handle.retire();return nil}
  catch{invalidate();handle.retire();return nil}
 }
 private func releaseNow(_ handle:NativeAccountHandle){_ = try? validated{let f=try Self.object(rpc("release","{\"token\":\"\(handle.token)\"}"),["released"]);guard try Self.bool(f[0]) else{throw NativeIdentityAccountsError.protocolViolation}}}
 func release(_ handle:NativeAccountHandle){guard handle.channel==channel,handle.claimRelease() else{return};if Thread.isMainThread{background.async{[weak self]in self?.releaseNow(handle)}}else{releaseNow(handle)}}
}
