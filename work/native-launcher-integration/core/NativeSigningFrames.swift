import Foundation
import Darwin

final class NativeSigningFrames {
 private let reader:Int32,writer:Int32,current:()->Bool,writeLock=NSLock()
 init(reader:Int32,writer:Int32,current:@escaping()->Bool)throws{
  var a=stat(),b=stat();guard fstat(reader,&a)==0,fstat(writer,&b)==0,a.st_mode&S_IFMT==S_IFIFO,b.st_mode&S_IFMT==S_IFIFO,a.st_ino != b.st_ino || a.st_dev != b.st_dev,fcntl(reader,F_SETFL,fcntl(reader,F_GETFL)|O_NONBLOCK)==0,fcntl(writer,F_SETFL,fcntl(writer,F_GETFL)|O_NONBLOCK)==0,fcntl(writer,F_SETNOSIGPIPE,1)==0 else{throw SigningChannelFailure("pipes","Distinct private signing pipes required")}
  self.reader=reader;self.writer=writer;self.current=current
 }
 private func read(_ size:Int,idle:Bool=false)throws->Data?{
  var bytes=Data(),deadline:UInt64?=idle ? nil:DispatchTime.now().uptimeNanoseconds+5_000_000_000
  while current(){
   if let end=deadline,DispatchTime.now().uptimeNanoseconds>=end{throw SigningChannelFailure("timeout","Partial signing frame")}
   var p=pollfd(fd:reader,events:Int16(POLLIN),revents:0);if poll(&p,1,20)<=0{continue}
   var chunk=[UInt8](repeating:0,count:min(65536,size-bytes.count));let n=Darwin.read(reader,&chunk,chunk.count)
   if n==0{if bytes.isEmpty{return nil};throw SigningChannelFailure("frame","Truncated signing frame")}
   if n<0{if errno==EAGAIN || errno==EINTR{continue};throw SigningChannelFailure("io","Signing read failed")}
   if deadline==nil{deadline=DispatchTime.now().uptimeNanoseconds+5_000_000_000};bytes.append(chunk,count:n);if bytes.count==size{return bytes}
  };throw SigningChannelFailure("retired","Signing lane retired")
 }
 func next()throws->[String:Any]?{
  guard !Thread.isMainThread else{throw SigningChannelFailure("main","No main-thread signing IPC")};guard let header=try read(8,idle:true) else{return nil}
  guard Array(header.prefix(4))==[78,83,67,49] else{throw SigningChannelFailure("domain","Wrong private signing domain")}
  let n=header.dropFirst(4).reduce(UInt32(0)){($0<<8)|UInt32($1)};guard n>0,n<=16_000_000,let body=try read(Int(n)) else{throw SigningChannelFailure("limit","Signing frame limit")};return try NativeSigningJSON.object(body)
 }
 func write(_ value:[String:Any],milliseconds:UInt64=5000)throws{
  guard !Thread.isMainThread else{throw SigningChannelFailure("main","No main-thread signing IPC")}
  let body=try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys]);guard body.count<=16_000_000 else{throw SigningChannelFailure("limit","Signing response limit")};let n=UInt32(body.count),bytes=Data([78,83,67,49,UInt8((n>>24)&255),UInt8((n>>16)&255),UInt8((n>>8)&255),UInt8(n&255)])+body
  writeLock.lock();defer{writeLock.unlock()};let deadline=DispatchTime.now().uptimeNanoseconds+milliseconds*1_000_000
  try bytes.withUnsafeBytes{raw in var offset=0;while offset<raw.count{guard current(),DispatchTime.now().uptimeNanoseconds<deadline else{throw SigningChannelFailure("retired","Signing response unavailable")};let n=Darwin.write(writer,raw.baseAddress!.advanced(by:offset),raw.count-offset);if n>0{offset+=n}else if errno==EINTR{continue}else if errno==EAGAIN{var p=pollfd(fd:writer,events:Int16(POLLOUT),revents:0);_ = poll(&p,1,10)}else{throw SigningChannelFailure("io","Signing write failed")}}}
 }
 func closing(_ body:()->Void){writeLock.lock();defer{writeLock.unlock()};body()}
}
