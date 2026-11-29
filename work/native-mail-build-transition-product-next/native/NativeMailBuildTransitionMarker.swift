import Foundation
import Darwin

enum NativeMailBuildMarkerFailure: Error { case unavailable, corrupt, conflict }
struct NativeMailBuildMarker: Codable, Equatable {
 let version:Int
 let phase:String,revision:String,transitionId:String,policyId:String
 let origin:String,profileId:String,scopeKey:String,clientId:String,generation:String
 let fromBuildId:String,toBuildId:String
 let expectedEpoch:UInt64
 let sourceDigest:String,metadataDigest:String
 let receiptDigest:String?
 func validated() throws -> Self {
  func hex(_ s:String)->Bool{s.utf8.count==64 && s.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}}
  func uuid(_ s:String)->Bool{UUID(uuidString:s)?.uuidString.lowercased()==s}
  guard version==1,["prepared","committed","aborted"].contains(phase),uuid(revision),uuid(transitionId),hex(policyId),uuid(profileId),uuid(clientId),uuid(generation),hex(scopeKey),hex(fromBuildId),hex(toBuildId),fromBuildId != toBuildId,expectedEpoch>=1,expectedEpoch<9007199254740991,hex(sourceDigest),hex(metadataDigest),let url=URLComponents(string:origin),["http","https"].contains(url.scheme ?? ""),url.host != nil,url.user==nil,url.password==nil,url.path.isEmpty,url.query==nil,url.fragment==nil else{throw NativeMailBuildMarkerFailure.corrupt}
  if phase=="committed" {guard let receiptDigest,hex(receiptDigest) else{throw NativeMailBuildMarkerFailure.corrupt}}
  else if receiptDigest != nil {throw NativeMailBuildMarkerFailure.corrupt}
  return self
 }
 static func decode(_ data:Data)throws->Self {
  guard data.count<=65536,let row=try JSONSerialization.jsonObject(with:data) as? [String:Any] else{throw NativeMailBuildMarkerFailure.corrupt}
  let base:Set<String>=["version","phase","revision","transitionId","policyId","origin","profileId","scopeKey","clientId","generation","fromBuildId","toBuildId","expectedEpoch","sourceDigest","metadataDigest"]
  guard Set(row.keys)==(row["phase"] as? String=="committed" ? base.union(["receiptDigest"]):base) else{throw NativeMailBuildMarkerFailure.corrupt}
  return try JSONDecoder().decode(Self.self,from:data).validated()
 }
}

// Metadata persistence only. A live admitted profile and independent isolated
// witness/service remain REQUIRED callers. This file grants no Source/API rights.
final class NativeMailBuildTransitionMarkerStore {
 private let fd:Int32,path:String,profileId:String,identity:stat
 private let lifetime:()->Bool
 private let lock=NSLock()
 private var closed=false
 private let filename="source-build-transition-v1.json"
 init(directory:URL,profileId:String,assertLifetime:@escaping()->Bool)throws {
  guard directory.isFileURL,UUID(uuidString:profileId)?.uuidString.lowercased()==profileId,assertLifetime(),let raw=realpath(directory.path,nil) else{throw NativeMailBuildMarkerFailure.unavailable}
  let canonical=String(cString:raw);free(raw)
  guard canonical==directory.path else{throw NativeMailBuildMarkerFailure.unavailable}
  let d=open(canonical,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
  guard d>=0 else{throw NativeMailBuildMarkerFailure.unavailable}
  var st=stat()
  guard fstat(d,&st)==0,st.st_mode&S_IFMT==S_IFDIR,st.st_uid==getuid(),st.st_mode&0o777==0o700 else{Darwin.close(d);throw NativeMailBuildMarkerFailure.unavailable}
  fd=d;path=canonical;self.profileId=profileId;identity=st;lifetime=assertLifetime
 }
 private func live()throws {
  var st=stat(),named=stat()
  guard !closed,lifetime(),fstat(fd,&st)==0,lstat(path,&named)==0,st.st_dev==identity.st_dev,st.st_ino==identity.st_ino,named.st_dev==st.st_dev,named.st_ino==st.st_ino,st.st_uid==getuid(),st.st_mode&S_IFMT==S_IFDIR,st.st_mode&0o777==0o700 else{throw NativeMailBuildMarkerFailure.unavailable}
 }
 private func same(_ a:stat,_ b:stat)->Bool{a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_nlink==b.st_nlink && a.st_size==b.st_size && a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec && a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec}
 private func readLocked()throws->NativeMailBuildMarker? {
  try live();let f=openat(fd,filename,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
  if f<0 {if errno==ENOENT{return nil};throw NativeMailBuildMarkerFailure.corrupt}
  defer{Darwin.close(f)};var before=stat(),after=stat(),named=stat()
  guard fstat(f,&before)==0,before.st_mode&S_IFMT==S_IFREG,before.st_uid==getuid(),before.st_nlink==1,before.st_mode&0o777==0o600,before.st_size>0,before.st_size<=65536 else{throw NativeMailBuildMarkerFailure.corrupt}
  var bytes=[UInt8](repeating:0,count:Int(before.st_size)),offset=0
  while offset<bytes.count {let remaining=bytes.count-offset;let n=bytes.withUnsafeMutableBytes{Darwin.read(f,$0.baseAddress!.advanced(by:offset),remaining)};if n<0&&errno==EINTR{continue};guard n>0 else{throw NativeMailBuildMarkerFailure.corrupt};offset+=n}
  var extra:UInt8=0;guard Darwin.read(f,&extra,1)==0,fstat(f,&after)==0,fstatat(fd,filename,&named,AT_SYMLINK_NOFOLLOW)==0,same(before,after),same(after,named) else{throw NativeMailBuildMarkerFailure.corrupt}
  try live();let record=try NativeMailBuildMarker.decode(Data(bytes));guard record.profileId==profileId else{throw NativeMailBuildMarkerFailure.corrupt};return record
 }
 func read()throws->NativeMailBuildMarker? {lock.lock();defer{lock.unlock()};return try readLocked()}
 func compareReplace(expectedRevision:String?,with record:NativeMailBuildMarker)throws {
  lock.lock();defer{lock.unlock()};let next=try record.validated();guard next.profileId==profileId else{throw NativeMailBuildMarkerFailure.corrupt}
  let old=try readLocked();guard old?.revision==expectedRevision,next.revision != old?.revision else{throw NativeMailBuildMarkerFailure.conflict}
  if let old {
   if old.phase=="prepared" {guard next.transitionId==old.transitionId,next.policyId==old.policyId,next.origin==old.origin,next.scopeKey==old.scopeKey,next.fromBuildId==old.fromBuildId,next.toBuildId==old.toBuildId,next.expectedEpoch==old.expectedEpoch,next.sourceDigest==old.sourceDigest,next.metadataDigest==old.metadataDigest else{throw NativeMailBuildMarkerFailure.conflict};if next.phase != "prepared" {guard next.clientId==old.clientId,next.generation==old.generation else{throw NativeMailBuildMarkerFailure.conflict}}}
   else {guard next.phase=="prepared",next.origin==old.origin,next.scopeKey==old.scopeKey,next.transitionId != old.transitionId,next.fromBuildId==(old.phase=="committed" ? old.toBuildId:old.fromBuildId),next.expectedEpoch>=old.expectedEpoch+(old.phase=="committed" ? 1:0) else{throw NativeMailBuildMarkerFailure.conflict}}
  }else{guard next.phase=="prepared" else{throw NativeMailBuildMarkerFailure.conflict}}
  let encoder=JSONEncoder();encoder.outputFormatting=[.sortedKeys];let data=try encoder.encode(next);guard data.count<=65536 else{throw NativeMailBuildMarkerFailure.corrupt}
  let temporary=".source-build-transition-"+UUID().uuidString.lowercased()+".tmp"
  let f=openat(fd,temporary,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard f>=0 else{throw NativeMailBuildMarkerFailure.unavailable}
  var renamed=false;defer{Darwin.close(f);if !renamed{unlinkat(fd,temporary,0)}}
  try data.withUnsafeBytes{buf in var offset=0;while offset<buf.count {let n=Darwin.write(f,buf.baseAddress!.advanced(by:offset),buf.count-offset);if n<0&&errno==EINTR{continue};guard n>0 else{throw NativeMailBuildMarkerFailure.unavailable};offset+=n}}
  guard fchmod(f,0o600)==0,fsync(f)==0 else{throw NativeMailBuildMarkerFailure.unavailable};try live()
  // A concurrent substitution is refused; only this fixed private entry is replaced.
  guard try readLocked()==old else{throw NativeMailBuildMarkerFailure.conflict}
  guard renameat(fd,temporary,fd,filename)==0 else{throw NativeMailBuildMarkerFailure.unavailable};renamed=true
  guard fsync(fd)==0 else{throw NativeMailBuildMarkerFailure.unavailable};try live();guard try readLocked()==next else{throw NativeMailBuildMarkerFailure.corrupt}
 }
 func close(){lock.lock();defer{lock.unlock()};if !closed{closed=true;Darwin.close(fd)}}
 deinit{close()}
}
