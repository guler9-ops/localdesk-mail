import Foundation
import Darwin

// Owns only the already admitted native parent's NJP1 endpoints and kernel.
// Construction is not admission: the installed Host must create both kernel and
// work scope from its actual initial resource/port admission before transferring
// sole serial ownership here. No path, ENV, browser flag or FD number is decoded.
final class NativeStoragePipeLane {
 private let input:FileHandle,output:FileHandle,scope:NativeStorageWorkscope
 private var kernel:NativeMailStorageCoordinator?
 private let lock=NSLock()
 private var started=false
 init(input:FileHandle,output:FileHandle,kernel:NativeMailStorageCoordinator,scope:NativeStorageWorkscope)throws{
  var a=stat(),b=stat()
  guard fstat(input.fileDescriptor,&a)==0,fstat(output.fileDescriptor,&b)==0,
        a.st_mode&S_IFMT==S_IFIFO,b.st_mode&S_IFMT==S_IFIFO,
        a.st_dev != b.st_dev || a.st_ino != b.st_ino else{throw StorageFailure("storage-private-pipe","Distinct native pipes required")}
  for fd in [input.fileDescriptor,output.fileDescriptor]{let flags=fcntl(fd,F_GETFL);guard flags>=0,fcntl(fd,F_SETFL,flags|O_NONBLOCK)==0,fcntl(fd,F_SETFD,FD_CLOEXEC)==0 else{throw StorageFailure("storage-private-pipe","Cannot secure native pipes")}}
  guard fcntl(output.fileDescriptor,F_SETNOSIGPIPE,1)==0 else{throw StorageFailure("storage-private-pipe","Cannot secure native response pipe")}
  self.input=input;self.output=output;self.kernel=kernel;self.scope=scope
 }
 func retire(){scope.retire()}
 private func writeResponse(_ value:[String:Any])throws{
  var bytes=try storageJson(value);bytes.append(10)
  guard bytes.count<=2_250_000 else{throw StorageFailure("storage-frame-limit","Response exceeds private bound")}
  let deadline=DispatchTime.now().uptimeNanoseconds+5_000_000_000
  try bytes.withUnsafeBytes{raw in
   var offset=0
   while offset<bytes.count{
    guard scope.current,DispatchTime.now().uptimeNanoseconds<deadline else{throw StorageFailure("storage-owner-lost","Response not confirmed")}
    let n=Darwin.write(output.fileDescriptor,raw.baseAddress!.advanced(by:offset),bytes.count-offset)
    if n>0{offset+=n;continue}
    if n<0 && errno==EINTR{continue}
    guard n<0 && [EAGAIN,EWOULDBLOCK].contains(errno) else{throw StorageFailure("storage-owner-lost","Response pipe closed")}
    var event=pollfd(fd:output.fileDescriptor,events:Int16(POLLOUT),revents:0)
    let result=poll(&event,1,100)
    guard result>=0 || errno==EINTR else{throw StorageFailure("storage-owner-lost","Response poll failed")}
    guard event.revents & Int16(POLLERR|POLLNVAL|POLLHUP)==0 else{throw StorageFailure("storage-owner-lost","Response pipe closed")}
   }
  }
 }
 func run()throws{
  guard !Thread.isMainThread else{throw StorageFailure("admission","Native storage must run off main")}
  lock.lock();guard !started else{lock.unlock();throw StorageFailure("storage-owner-lost","Storage lane cannot reopen")};started=true;lock.unlock()
  defer{scope.retire();scope.end();kernel=nil;try? input.close();try? output.close()}
  let session=NativeStorageEnvelopeSession{[self]request in guard let value=kernel else{throw StorageFailure("storage-owner-lost","Kernel released")};return try value.handle(request)}
  var buffer=Data(),chunk=[UInt8](repeating:0,count:65536)
  while !scope.isRetired{
   var event=pollfd(fd:input.fileDescriptor,events:Int16(POLLIN),revents:0)
   let ready=poll(&event,1,100)
   if ready<0{if errno==EINTR{continue};throw StorageFailure("storage-owner-lost","Request poll failed")}
   // A nonblocking read also observes EOF when a FIFO implementation does not
   // report a poll event for its last writer closing. EAGAIN still means idle.
   guard event.revents & Int16(POLLERR|POLLNVAL)==0 else{throw StorageFailure("storage-owner-lost","Request pipe failed")}
   let n=Darwin.read(input.fileDescriptor,&chunk,chunk.count)
   if n==0{guard buffer.isEmpty else{throw StorageFailure("storage-frame-encoding","Truncated private frame")};return}
   if n<0{if [EINTR,EAGAIN,EWOULDBLOCK].contains(errno){continue};throw StorageFailure("storage-owner-lost","Request read failed")}
   buffer.append(contentsOf:chunk.prefix(n))
   while let end=buffer.firstIndex(of:10){
    guard end+1<=2_250_000 else{throw StorageFailure("storage-frame-limit","Private frame too large")}
    let frame=Data(buffer.prefix(end));buffer.removeSubrange(...end)
    guard scope.begin() else{return}
    do{let response=try session.receive(frame);try writeResponse(response);scope.end()}
    catch{scope.end();throw error}
    if session.retired{scope.retire();return}
   }
   guard buffer.count<2_250_000 else{throw StorageFailure("storage-frame-limit","Private frame too large")}
  }
 }
}
