// Derived journal kernel only. No executable entry or host/GUI authority is implemented here.
import Foundation
import CryptoKit
import CoreFoundation
import Darwin
typealias StorageVnodeEvent = Darwin.kevent
@_silgen_name("kevent") private func storageKernelEvent(_ queue:Int32,_ changes:UnsafePointer<StorageVnodeEvent>?,_ changeCount:Int32,_ events:UnsafeMutablePointer<StorageVnodeEvent>?,_ eventCount:Int32,_ timeout:UnsafePointer<timespec>?)->Int32
struct StorageFailure: Error { let code:String;let message:String;init(_ c:String,_ m:String){code=c;message=m} }
func storageCanonicalPath(_ value:String)throws->String{guard let result=realpath(value,nil) else{throw StorageFailure("path","Cannot resolve physical path")};defer{free(result)};return String(cString:result)}
func storageHash(_ data:Data)->String{SHA256.hash(data:data).map{String(format:"%02x",$0)}.joined()}
func storageNonce()->String{(0..<32).map{_ in String(format:"%02x",UInt8.random(in:0...255))}.joined()}
func storageJson(_ value:Any)throws->Data{try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.fragmentsAllowed])}
func storageInteger(_ value:Any?)->Int?{guard let number=value as? NSNumber,CFGetTypeID(number) != CFBooleanGetTypeID(),number.doubleValue.isFinite,number.doubleValue.rounded()==number.doubleValue,abs(number.doubleValue)<=9007199254740991 else{return nil};return number.intValue}
func storageObject(_ data:Data)throws->[String:Any]{guard let text=String(data:data,encoding:.utf8),!text.hasPrefix("\u{feff}"),let result=try JSONSerialization.jsonObject(with:data) as? [String:Any] else{throw StorageFailure("json","Strict UTF8 object required")};return result}
func storageHex(_ value:Any?)->Bool{guard let s=value as? String else{return false};return s.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil}
func storageExact(_ value:[String:Any],_ keys:[String])->Bool{Set(value.keys)==Set(keys)}
func storageStatFD(_ fd:Int32)throws->stat{var s=stat();guard fstat(fd,&s)==0 else{throw StorageFailure("fs","fstat failed")};return s}
func storageIdentity(_ s:stat)->[String:Any]{["device":String(s.st_dev),"inode":String(s.st_ino),"uid":s.st_uid,"mode":s.st_mode & 0o7777]}
func storageEqual(_ a:Any,_ b:Any)->Bool{(try? storageJson(a))==(try? storageJson(b))}
enum NativeStorageInitialOwnerRestriction {
 case absent
 case existing(file:stat,sha256:String)
 // Ordinary completed profiles may contain owned journals. This is only an
 // additional original-owner restriction, never empty-root adoption authority.
 case checkedExisting(file:stat,sha256:String)
 case legacyAdoption(files:[String:NativeStorageLegacyFile],root:[String:Any])
}
struct NativeStorageLegacyFile {let file:stat,sha256:String}
final class NativeMailStorageCoordinator {
 let root:String,session=storageNonce();private var token="";var rootFD:Int32 = -1,lockFD:Int32 = -1,kq:Int32 = -1;var chain:[[String:Any]]=[];var watchedFDs:[Int32]=[];var leaseLost=false;var sourceFD:Int32 = -1;var sourceIdentity:[String:Any]?;var frozenDigest:String?;var manifestReceipt:[String:Any]?;var currentReceipt:[String:Any]?;var targetFD:Int32 = -1;var sourceFDs:[String:Int32]=[:]
 private var mutationTouched=false
 private func recordMutation(_ result:Int32)->Int32{if result==0{mutationTouched=true};return result}
 let sourceNames:[String:String];let intentName="joint-transition-intent-v3.json",forwardName="joint-forward-v3.json",lockName="joint-coordinator.lock";let maxBytes=2_000_000
 private let initialOwnerRestriction:NativeStorageInitialOwnerRestriction?
 private let admission:()->Bool
 private let profilePurpose:String
 private var ownerRecordFD:Int32 = -1
 private var ownerRecordStat:stat?
 private(set) var profileIdentity=""
 private let ownerRecordName="storage-owner-v1.json"
 static func defaultProfile(port:Int)throws->String{
  guard (1024...65535).contains(port) else{throw StorageFailure("profile","OS profile unavailable")}
  var record=passwd(),result:UnsafeMutablePointer<passwd>?;var buffer=[CChar](repeating:0,count:65536)
  guard getpwuid_r(getuid(),&record,&buffer,buffer.count,&result)==0,result != nil,record.pw_uid==getuid(),let directory=record.pw_dir,let home=String(validatingUTF8:directory),home.hasPrefix("/"),!home.contains("\0"),!home.contains("\r"),!home.contains("\n"),home.utf8.count<=4096 else{throw StorageFailure("profile","OS profile unavailable")}
  return home+"/Library/Application Support/Outlook Lokal/Fastmail Submission/"+String(port)
 }
 convenience init(port:Int,admitted:@escaping()->Bool)throws{
  guard !Thread.isMainThread,admitted() else{throw StorageFailure("admission","Native storage is unavailable")}
  try self.init(profile:Self.defaultProfile(port:port),admitted:admitted,testOnly:false)
 }
 convenience init(port:Int,admitted:@escaping()->Bool,initialOwner:NativeStorageInitialOwnerRestriction)throws{
  guard !Thread.isMainThread,admitted() else{throw StorageFailure("admission","Native storage is unavailable")}
  try self.init(profile:Self.defaultProfile(port:port),admitted:admitted,testOnly:false,initialOwner:initialOwner)
 }
 #if STORAGE_KERNEL_TEST
 convenience init(testRoot:String,admitted:@escaping()->Bool)throws{
  let root=try storageCanonicalPath(testRoot),temporary=try storageCanonicalPath(NSTemporaryDirectory())
  guard !Thread.isMainThread,root==testRoot,root.hasPrefix(temporary+"/"),URL(fileURLWithPath:root).lastPathComponent.hasPrefix("mail-storage-kernel-") else{throw StorageFailure("test-only","Private test root required")}
  try self.init(profile:root,admitted:admitted,testOnly:true)
 }
 #endif
 private init(profile:String,admitted:@escaping()->Bool,testOnly:Bool,initialOwner:NativeStorageInitialOwnerRestriction?=nil)throws{
  self.root=try storageCanonicalPath(profile);self.admission=admitted;self.initialOwnerRestriction=initialOwner;self.profilePurpose=testOnly ? "outlook-storage-kernel-test":"outlook-local-storage-owner"
  self.sourceNames=["folders":"folder-intents-v1.json","transfers":"transfer-intents-v1.json"]
  guard root==profile else{throw StorageFailure("profile-alias","Native profile aliases are not admitted")}
  guard admitted(),!Thread.isMainThread else{throw StorageFailure("admission","Native storage is unavailable")}
  var initialized=false;defer{if !initialized{cleanupDescriptors()}}
  let path=try walk();rootFD=path.0;chain=path.1;let rs=try storageStatFD(rootFD)
  guard rs.st_uid==getuid(),rs.st_mode & 0o777==0o700 else{throw StorageFailure("owner","Unsafe profile root")}
  guard !exists(".harness-owner") else{throw StorageFailure("legacy-owner","An old harness owner is not product authority")}
  if testOnly{let marker=try read(".storage-kernel-test",limit:128);guard marker.0==Data("NJP1 KERNEL TEST ONLY\n".utf8) else{throw StorageFailure("test-only","Private test marker required")}}
  else{guard !exists(".storage-kernel-test") else{throw StorageFailure("legacy-owner","A test profile is not product authority")}}
  let lockFlags:Int32
  switch initialOwnerRestriction{case .checkedExisting?:lockFlags=O_RDWR|O_NOFOLLOW|O_CLOEXEC;case .legacyAdoption?:lockFlags=O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC;default:lockFlags=O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC}
  lockFD=openat(rootFD,lockName,lockFlags,0o600);guard lockFD>=0 else{throw StorageFailure("lock","Cannot open coordinator")};try secure(lockFD)
  guard flock(lockFD,LOCK_EX|LOCK_NB)==0 else{throw StorageFailure("busy","Another native owner is alive")}
  kq=kqueue();guard kq>=0,fcntl(kq,F_SETFD,FD_CLOEXEC)==0 else{throw StorageFailure("watch","kqueue unavailable")}
  let watched=try walk(watch:true);close(watched.0);try watch(lockFD);try authority()
  try loadProfileOwner()
  if exists(intentName){_ = try intent()}
  initialized=true
 }
 private func ownerRecordBytes(_ value:[String:Any])throws->Data{try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.withoutEscapingSlashes])}
 private func sameOwnerStat(_ a:stat,_ b:stat)->Bool{
  a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_gid==b.st_gid && a.st_nlink==b.st_nlink && a.st_flags==b.st_flags && a.st_size==b.st_size && a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec && a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec
 }
 private func loadProfileOwner()throws{
  try authority()
  try checkLegacyAdoption(ownerCreated:false)
  let emptyRecovery:Bool
  switch initialOwnerRestriction{case .absent?,.existing?:emptyRecovery=true;default:emptyRecovery=false}
  if emptyRecovery{
   var permitted:Set<String>=["storage-firstcontainer-v1.json",lockName,ownerRecordName]
   #if STORAGE_FIRSTCONTAINER_TEST
   if profilePurpose=="outlook-storage-kernel-test"{permitted.insert(".storage-kernel-test")}
   #endif
   guard Set(try FileManager.default.contentsOfDirectory(atPath:root)).isSubset(of:permitted) else{throw StorageFailure("owner-recovery-content","Unknown data cannot be adopted during setup recovery")}
  }
  let createOwner:Bool
  switch initialOwnerRestriction {
   case .absent?:createOwner=true
   case .legacyAdoption?:guard !exists(ownerRecordName) else{throw StorageFailure("owner-record-race","Legacy ownership changed")};createOwner=true
   case .existing?,.checkedExisting?:guard exists(ownerRecordName) else{throw StorageFailure("owner-record-missing","Expected original owner is missing")};createOwner=false
   case nil:createOwner = !exists(ownerRecordName)
  }
  if createOwner{
   guard ![intentName,forwardName,"folder-transition-intent.json","folder-forward-v2.json",".writer",".writer.lock"].contains(where:exists) else{throw StorageFailure("owner-record-missing","An existing transition has no native owner record")}
   for name in sourceNames.values where exists(name){let fd=openat(rootFD,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else{throw StorageFailure("legacy-source","Cannot inspect existing source")};defer{close(fd)};try secure(fd);let stat=try storageStatFD(fd);guard stat.st_flags & UInt32(UF_IMMUTABLE|UF_APPEND|SF_IMMUTABLE|SF_APPEND)==0 else{throw StorageFailure("legacy-source","An unowned source is already frozen")};for tag in ["com.outlook.joint-transition","com.outlook.folder-transition"]{guard fgetxattr(fd,tag,nil,0,0,0)<0,errno==ENOATTR else{throw StorageFailure("legacy-source","An existing source has unknown transition ownership")}}}
   let fd=openat(rootFD,ownerRecordName,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard fd>=0 else{throw StorageFailure("owner-record-race","A profile owner appeared during creation")};defer{close(fd)};try secure(fd)
   let record:[String:Any]=["version":1,"purpose":profilePurpose,"profileId":storageNonce(),"secret":storageNonce(),"rootPath":root,"rootChain":chain,"sourceNames":sourceNames,"ownerFile":storageIdentity(try storageStatFD(fd))],data=try ownerRecordBytes(record)
   try data.withUnsafeBytes{raw in var position=0;while position<data.count{let n=Darwin.write(fd,raw.baseAddress!.advanced(by:position),data.count-position);guard n>0 else{throw StorageFailure("owner-record-write","Cannot write profile owner")};position+=n}}
   guard fsync(fd)==0,fsync(rootFD)==0 else{throw StorageFailure("owner-record-unconfirmed","Profile owner durability is unconfirmed")};try authority()
   try checkLegacyAdoption(ownerCreated:true)
  }
  let fd=openat(rootFD,ownerRecordName,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else{throw StorageFailure("owner-record","Cannot open profile owner")};var adopted=false;defer{if !adopted{close(fd)}};try secure(fd)
  let before=try storageStatFD(fd);guard before.st_flags==0,before.st_size>0,before.st_size<=16384 else{throw StorageFailure("owner-record","Unsafe profile owner")}
  var bytes=Data(),buffer=[UInt8](repeating:0,count:4096);while true{let n=Darwin.read(fd,&buffer,buffer.count);if n==0{break};guard n>0,bytes.count+n<=16384 else{throw StorageFailure("owner-record","Profile owner is too large")};bytes.append(buffer,count:n)}
  switch initialOwnerRestriction{case .existing(let expected,let sha)?,.checkedExisting(let expected,let sha)?:guard sameOwnerStat(expected,before),storageHash(bytes)==sha else{throw StorageFailure("owner-record-stale","Expected original owner changed")};default:break}
  let value=try storageObject(bytes)
  guard storageExact(value,["version","purpose","profileId","secret","rootPath","rootChain","sourceNames","ownerFile"]),storageInteger(value["version"])==1,value["purpose"] as? String==profilePurpose,storageHex(value["profileId"]),storageHex(value["secret"]),value["rootPath"] as? String==root,storageEqual(value["rootChain"] ?? NSNull(),chain),storageEqual(value["sourceNames"] ?? NSNull(),sourceNames),storageEqual(value["ownerFile"] ?? NSNull(),storageIdentity(before)),try ownerRecordBytes(value)==bytes else{throw StorageFailure("owner-record","Profile owner does not match the actual native profile")}
  var visible=stat();guard fstatat(rootFD,ownerRecordName,&visible,AT_SYMLINK_NOFOLLOW)==0,sameOwnerStat(before,try storageStatFD(fd)),sameOwnerStat(before,visible) else{throw StorageFailure("owner-record-stale","Profile owner changed while opening")}
  ownerRecordFD=fd;ownerRecordStat=before;adopted=true;token=value["secret"] as! String;profileIdentity=value["profileId"] as! String
  try watch(fd,metadata:true);try authority()
 }
 private func checkLegacyAdoption(ownerCreated:Bool)throws{
  guard case .legacyAdoption(let files,let expectedRoot)?=initialOwnerRestriction else{return}
  guard files["storage-legacy-adoption-v1.json"] != nil,Set(files.keys).isSubset(of:["journal-v1.json","folder-intents-v1.json","transfer-intents-v1.json","storage-legacy-adoption-v1.json"]) else{throw StorageFailure("legacy-adoption-stale","Unknown legacy portfolio")}
  var permitted=Set(files.keys);permitted.insert(lockName);if ownerCreated{permitted.insert(ownerRecordName)}
  #if STORAGE_FIRSTCONTAINER_TEST
  if profilePurpose=="outlook-storage-kernel-test"{permitted.insert(".storage-kernel-test")}
  #endif
  guard storageEqual(expectedRoot,storageIdentity(try storageStatFD(rootFD))),Set(try FileManager.default.contentsOfDirectory(atPath:root))==permitted else{throw StorageFailure("legacy-adoption-stale","Legacy contents changed")}
  for(name,expected)in files{
   guard expected.file.st_flags==0,expected.file.st_mode & S_IFMT==S_IFREG,expected.file.st_size>0,expected.file.st_size<=500000 else{throw StorageFailure("legacy-adoption-stale","Unsafe legacy portfolio")}
   let(bytes,file)=try read(name,limit:500000);var visible=stat()
   guard sameOwnerStat(file,expected.file),storageHash(bytes)==expected.sha256,fstatat(rootFD,name,&visible,AT_SYMLINK_NOFOLLOW)==0,sameOwnerStat(file,visible) else{throw StorageFailure("legacy-adoption-stale","Legacy contents changed")}
  }
 }
 var configurationDigest:String{
  func quoted(_ value:String)->String{String(data:try! JSONSerialization.data(withJSONObject:value,options:[.fragmentsAllowed,.withoutEscapingSlashes]),encoding:.utf8)!}
  let sources=["folders","transfers"].map{role in let path=root+"/"+sourceNames[role]!;return "{\"role\":"+quoted(role)+",\"configuredPath\":"+quoted(path)+",\"path\":"+quoted(path)+"}"}.joined(separator:",")
  return storageHash(Data(("["+sources+"]").utf8))
 }

 deinit{cleanupDescriptors()}
 private func cleanupDescriptors(){
  for fd in sourceFDs.values{close(fd)};sourceFDs.removeAll()
  for fd in watchedFDs{close(fd)};watchedFDs.removeAll()
  if ownerRecordFD>=0{close(ownerRecordFD);ownerRecordFD = -1}
  if targetFD>=0{close(targetFD);targetFD = -1};if sourceFD>=0{close(sourceFD);sourceFD = -1}
  if kq>=0{close(kq);kq = -1};if lockFD>=0{flock(lockFD,LOCK_UN);close(lockFD);lockFD = -1};if rootFD>=0{close(rootFD);rootFD = -1}
 }
 func secure(_ fd:Int32)throws{let s=try storageStatFD(fd);guard s.st_mode & S_IFMT == S_IFREG,s.st_uid==getuid(),s.st_nlink==1,s.st_mode & 0o777==0o600 else{throw StorageFailure("owner","Unsafe file owner/type/link/mode")}}
 func walk(watch:Bool=false)throws->(Int32,[[String:Any]]){
  var fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard fd>=0 else{throw StorageFailure("path","Cannot pin root")};var snapshots:[[String:Any]]=[]
  do{for part in root.split(separator:"/"){
   let next=openat(fd,String(part),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);close(fd);fd=next;guard fd>=0 else{throw StorageFailure("path","Ancestor path changed: "+String(part)+" errno="+String(errno))};snapshots.append(storageIdentity(try storageStatFD(fd)))
   if watch {try self.watch(fd)}
  };return(fd,snapshots)}catch{if fd>=0{close(fd)};throw error}
 }
 func watch(_ fd:Int32,metadata:Bool=false)throws{let watched=fcntl(fd,F_DUPFD_CLOEXEC,16);guard watched>=0 else{throw StorageFailure("watch","Cannot retain vnode")};watchedFDs.append(watched);var event=StorageVnodeEvent(ident:UInt(watched),filter:Int16(EVFILT_VNODE),flags:UInt16(EV_ADD|EV_CLEAR),fflags:UInt32(NOTE_RENAME|NOTE_DELETE|NOTE_REVOKE|(metadata ? NOTE_WRITE|NOTE_EXTEND|NOTE_ATTRIB:0)),data:0,udata:nil);guard storageKernelEvent(kq,&event,1,nil,0,nil)==0 else{throw StorageFailure("watch","Cannot watch vnode")}}
 func authority()throws{
  guard admission() else{leaseLost=true;throw StorageFailure("admission","Native host authority ended")}
  guard !leaseLost else{throw StorageFailure("lease-lost","Native path authority was lost")}
  if kq>=0{var events=[StorageVnodeEvent](repeating:StorageVnodeEvent(),count:32),timeout=timespec(tv_sec:0,tv_nsec:0);let count=events.withUnsafeMutableBufferPointer{storageKernelEvent(kq,nil,0,$0.baseAddress,Int32($0.count),&timeout)};if count != 0{leaseLost=true;throw StorageFailure("lease-lost","An ancestor vnode changed")}}
  let latest=try walk();defer{close(latest.0)};guard storageEqual(latest.1,chain),storageEqual(storageIdentity(try storageStatFD(latest.0)),storageIdentity(try storageStatFD(rootFD))) else{leaseLost=true;throw StorageFailure("lease-lost","Full parent path authority changed")}
  var visible=stat();guard fstatat(rootFD,lockName,&visible,AT_SYMLINK_NOFOLLOW)==0,storageEqual(storageIdentity(visible),storageIdentity(try storageStatFD(lockFD))),visible.st_nlink==1,flock(lockFD,LOCK_EX|LOCK_NB)==0 else{leaseLost=true;throw StorageFailure("lease-lost","NativeMailStorageCoordinator inode changed")}
  if ownerRecordFD>=0{var visibleOwner=stat();guard let original=ownerRecordStat,fstatat(rootFD,ownerRecordName,&visibleOwner,AT_SYMLINK_NOFOLLOW)==0,sameOwnerStat(original,try storageStatFD(ownerRecordFD)),sameOwnerStat(original,visibleOwner) else{leaseLost=true;throw StorageFailure("owner-record-stale","Native profile owner changed")}}
 }
 func read(_ name:String,limit:Int?=nil)throws->(Data,stat){let fd=openat(rootFD,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else{throw StorageFailure(errno==ENOENT ? "missing":"fs","Cannot open "+name)};defer{close(fd)};try secure(fd);let s=try storageStatFD(fd);guard s.st_size>=0,s.st_size<=Int64(limit ?? maxBytes) else{throw StorageFailure("limit","File too large")};var bytes=Data(),buffer=[UInt8](repeating:0,count:65536);while true{let n=Darwin.read(fd,&buffer,buffer.count);if n==0{break};guard n>0,bytes.count+n<=(limit ?? maxBytes) else{throw StorageFailure("limit","Bounded read failed")};bytes.append(buffer,count:n)};return(bytes,s)}
 func exists(_ name:String)->Bool{var s=stat();return fstatat(rootFD,name,&s,AT_SYMLINK_NOFOLLOW)==0}
 func atomic(_ name:String,_ data:Data)throws{
  try authority();guard data.count<=maxBytes else{throw StorageFailure("limit","File quota exceeded")};let temporary=".native-"+storageNonce()+".tmp",fd=openat(rootFD,temporary,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard fd>=0 else{throw StorageFailure("fs","Cannot stage image")};var renamed=false;defer{close(fd);if !renamed{unlinkat(rootFD,temporary,0)}}
  do{try data.withUnsafeBytes{raw in var position=0;while position<data.count{let count=Darwin.write(fd,raw.baseAddress!.advanced(by:position),data.count-position);guard count>0 else{throw StorageFailure("fs","Write failed")};position+=count}}
  guard fsync(fd)==0 else{throw StorageFailure("fs","File sync failed")};try authority();guard renameat(rootFD,temporary,rootFD,name)==0 else{throw StorageFailure("fs","Atomic rename failed")};renamed=true;mutationTouched=true;guard fsync(rootFD)==0 else{throw StorageFailure("commit-unconfirmed","Parent sync failed after rename")};try authority()}catch{if renamed{throw StorageFailure("commit-unconfirmed","Image may have committed; native authority/parent sync was not confirmed")};throw error}
 }
 // Both configured sources are pinned before any intent or flag operation.
 func sources(materialize:Bool=false)throws->[[String:Any]]{
  try authority();var records:[[String:Any]]=[]
  for role in ["folders","transfers"]{let name=sourceNames[role]!
   if !exists(name),materialize,!exists(intentName){let fd=openat(rootFD,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);if fd>=0{mutationTouched=true;defer{close(fd)};let empty=try storageJson(["version":1,"resources":[String:Any](),"rows":[Any]()]);try empty.withUnsafeBytes{raw in var offset=0;while offset<empty.count{let n=Darwin.write(fd,raw.baseAddress!.advanced(by:offset),empty.count-offset);guard n>0 else{throw StorageFailure("materialize","Empty source write failed")};offset+=n}};guard fsync(fd)==0,fsync(rootFD)==0 else{throw StorageFailure("materialize","Empty source sync failed")}}else if errno != EEXIST{throw StorageFailure("materialize","Cannot exclusively create missing source")}}
   if sourceFDs[role]==nil{let fd=openat(rootFD,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else{throw StorageFailure("missing","Configured source missing; recovery never guesses/recreates it")};do{try secure(fd)}catch{close(fd);throw error};sourceFDs[role]=fd}
   let held=try storageStatFD(sourceFDs[role]!),row=try read(name,limit:500000);var visible=stat();guard fstatat(rootFD,name,&visible,AT_SYMLINK_NOFOLLOW)==0,storageEqual(storageIdentity(held),storageIdentity(row.1)),storageEqual(storageIdentity(held),storageIdentity(visible)) else{throw StorageFailure("source-stale","Configured source vnode changed")}
   let image=try storageObject(row.0);guard storageExact(image,["version","resources","rows"]),storageInteger(image["version"])==1,image["resources"] is [String:Any],image["rows"] is [[String:Any]] else{throw StorageFailure("legacy-schema","Strict v1 source required")}
   records.append(["role":role,"name":name,"file":storageIdentity(held),"hash":storageHash(row.0),"originalFlags":held.st_flags,"image":image])
  }
  guard !storageEqual(records[0]["file"]!,records[1]["file"]!) else{throw StorageFailure("source-alias","Configured sources must be different canonical vnodes")};return records
 }
 func record(_ source:[String:Any])->[String:Any]{var value=source;value.removeValue(forKey:"image");return value}
 func intent()throws->[String:Any]?{if !exists(intentName){return nil};let value=try storageObject(read(intentName).0)
  guard storageExact(value,["version","transitionId","phase","owner","sources","profileId","targetName","coordinator","rootPath","rootChain"]),storageInteger(value["version"])==3,storageHex(value["transitionId"]),storageHex(value["profileId"]),value["owner"] as? String==storageHash(Data(token.utf8)),value["rootPath"] as? String==root,storageEqual(value["rootChain"] ?? NSNull(),chain),storageEqual(value["coordinator"] ?? NSNull(),storageIdentity(try storageStatFD(lockFD))),["planned","frozen","staged","active"].contains(value["phase"] as? String ?? ""),value["targetName"] as? String=="joint-intents-v3-"+(value["profileId"] as? String ?? "")+".json",let rows=value["sources"] as? [[String:Any]],rows.count==2 else{throw StorageFailure("foreign-intent","Complete owned dual-source intent required")}
  for (index,role) in ["folders","transfers"].enumerated(){let row=rows[index];guard storageExact(row,["role","name","file","hash","originalFlags"]),row["role"] as? String==role,row["name"] as? String==sourceNames[role],row["file"] is [String:Any],storageHex(row["hash"]),let flags=storageInteger(row["originalFlags"]),flags>=0,flags<=Int(UInt32.max) else{throw StorageFailure("foreign-intent","Source set ownership differs")}}
  guard !storageEqual(rows[0]["file"]!,rows[1]["file"]!) else{throw StorageFailure("source-alias","Aliased source records")};return value
 }
 func tag(_ role:String)throws->String?{var bytes=[UInt8](repeating:0,count:128);let n=fgetxattr(sourceFDs[role]!,"com.outlook.joint-transition",&bytes,bytes.count,0,0);if n<0{if errno==ENOATTR{return nil};throw StorageFailure("xattr","Cannot read ownership tag")};guard n<=128,let text=String(bytes:bytes.prefix(n),encoding:.utf8) else{throw StorageFailure("xattr","Bad ownership tag")};return text}
 func ownership(_ value:[String:Any],_ current:[[String:Any]],requireFrozen:Bool)throws{
  let stored=value["sources"] as! [[String:Any]]
  for i in 0..<2{let role=current[i]["role"] as! String;guard storageEqual(stored[i]["file"]!,current[i]["file"]!),stored[i]["hash"] as? String==current[i]["hash"] as? String else{throw StorageFailure("source-stale","Source changed after full-set ownership record")};if requireFrozen{guard try tag(role)==(value["transitionId"] as! String)+":"+role,(try storageStatFD(sourceFDs[role]!)).st_flags & UInt32(UF_IMMUTABLE) != 0 else{throw StorageFailure("foreign-freeze","Every source needs owned tag and immutable flag")}}}
 }
 func failpoint(_ request:[String:Any],_ phase:String){
  #if STORAGE_KERNEL_TEST
  if phase=="after-cas",request["crashAt"] as? String=="after-cas-authority-loss"{leaseLost=true;return}
  if request["crashAt"] as? String==phase{_exit(73)}
  #endif
 }
 func begin(_ request:[String:Any],recover:Bool)throws->[String:Any]{
  let current=try sources(),stored=try intent();var value:[String:Any]
  if let prior=stored{guard recover,request["transitionId"] as? String==prior["transitionId"] as? String else{throw StorageFailure("resume-required","Explicit owned recovery required")};value=prior;try ownership(value,current,requireFrozen:false);if value["phase"] as? String=="active"{return try snapshot()}}
  else{guard !recover,let expected=request["expectedSources"] as? [[String:Any]],storageEqual(expected,current.map{record($0)}) else{throw StorageFailure("source-stale","Explicit complete source preview changed")}
   for row in current{let role=row["role"] as! String;guard (try storageStatFD(sourceFDs[role]!)).st_flags & UInt32(UF_IMMUTABLE)==0,try tag(role)==nil else{throw StorageFailure("foreign-freeze","Preexisting source flags/tags are not ours")}}
   let profile=storageNonce();value=["version":3,"transitionId":storageNonce(),"phase":"planned","owner":storageHash(Data(token.utf8)),"sources":current.map{record($0)},"profileId":profile,"targetName":"joint-intents-v3-"+profile+".json","coordinator":storageIdentity(try storageStatFD(lockFD)),"rootPath":root,"rootChain":chain];try atomic(intentName,storageJson(value));failpoint(request,"after-intent")
  }
  // An incomplete pair is never inferred from hash+flags; the full intent was
  // made durable first and each file has its distinct ownership tag.
  for (i,role) in ["folders","transfers"].enumerated(){try authority();_ = try sources();let expected=(value["transitionId"] as! String)+":"+role,fd=sourceFDs[role]!,flags=(try storageStatFD(fd)).st_flags
   if let actual=try tag(role){guard actual==expected else{throw StorageFailure("foreign-freeze","Foreign source ownership tag")}}
   else{guard flags & UInt32(UF_IMMUTABLE)==0,value["phase"] as? String=="planned" else{throw StorageFailure("foreign-freeze","Flag alone cannot recover source ownership")};let bytes=Data(expected.utf8);guard recordMutation(bytes.withUnsafeBytes({fsetxattr(fd,"com.outlook.joint-transition",$0.baseAddress,bytes.count,0,0)}))==0,fsync(fd)==0 else{throw StorageFailure("xattr","Cannot mark source ownership")}}
   failpoint(request,"after-tag"+String(i+1));let original=(value["sources"] as! [[String:Any]])[i]["originalFlags"] as! NSNumber;guard recordMutation(fchflags(fd,original.uint32Value|UInt32(UF_IMMUTABLE)))==0,fsync(fd)==0,fsync(rootFD)==0 else{throw StorageFailure("freeze","Source freeze failed")};failpoint(request,"after-flag"+String(i+1));try ownership(value,sources(),requireFrozen:false)
  }
  try ownership(value,sources(),requireFrozen:true);if value["phase"] as? String=="planned"{value["phase"]="frozen";try atomic(intentName,storageJson(value))};return ["transitionId":value["transitionId"]!,"phase":value["phase"]!]
 }
 func frozen(_ value:[String:Any])throws{try authority();guard ["frozen","staged","active"].contains(value["phase"] as? String ?? "") else{throw StorageFailure("freeze-unconfirmed","Explicit recovery required")};try ownership(value,sources(),requireFrozen:true)}
 func provenance(_ value:[String:Any])->[String:Any]{["transitionId":value["transitionId"]!,"sources":value["sources"]!]}
 func validateImage(_ image:[String:Any],_ value:[String:Any])throws{
  guard storageExact(image,["version","profileId","imageRevision","sequence","legacySources","folders","transfers","treeEpochs"]),storageInteger(image["version"])==3,image["profileId"] as? String==value["profileId"] as? String,storageHex(image["imageRevision"]),let seq=storageInteger(image["sequence"]),seq>=0,storageEqual(image["legacySources"] ?? NSNull(),provenance(value)),image["treeEpochs"] is [String:Any] else{throw StorageFailure("image-schema","Strict shared successor v3 required")}
  for name in ["folders","transfers"]{guard let data=image[name] as? [String:Any],storageExact(data,["resources","rows"]),data["resources"] is [String:Any],data["rows"] is [[String:Any]] else{throw StorageFailure("image-schema","Both strict namespaces required")}}
  // Native provenance must survive even an invalid private caller proposal.
  for source in try sources(){let name=source["role"] as! String,original=(source["image"] as! [String:Any])["rows"] as! [[String:Any]],current=(image[name] as! [String:Any])["rows"] as! [[String:Any]]
   for old in original{guard let id=old["id"] as? String else{throw StorageFailure("legacy-schema","Original ID missing")};let matches=current.filter{$0["id"] as? String==id};guard matches.count==1 else{throw StorageFailure("legacy-preservation","Original row removed/duplicated")};let row=matches[0],mutable=Set(name=="folders" ? ["state","revision","dispatchedAt","completedAt","resultId","detail"]:["state","revision","dispatchEmailState","dispatchedAt","completedAt","verificationRequired","items"]);guard Set(row.keys).isSubset(of:Set(old.keys).union(mutable)),old.allSatisfy({mutable.contains($0.key)||storageEqual($0.value,row[$0.key] ?? NSNull())}) else{throw StorageFailure("legacy-preservation","Original row metadata changed")}
    if name=="transfers"{guard let previous=old["items"] as? [[String:Any]],let next=row["items"] as? [[String:Any]],previous.count==next.count else{throw StorageFailure("legacy-preservation","Original transfer selection changed")};for i in previous.indices{guard previous[i].allSatisfy({["state","reason","reportedAccepted"].contains($0.key)||storageEqual($0.value,next[i][$0.key] ?? NSNull())}) else{throw StorageFailure("legacy-preservation","Original transfer resource changed")}}}
   }
  }
 }
 func stage(_ request:[String:Any])throws->[String:Any]{guard var value=try intent(),request["transitionId"] as? String==value["transitionId"] as? String,["frozen","staged"].contains(value["phase"] as? String ?? "") else{throw StorageFailure("phase","Owned frozen transition required")};try frozen(value);let current=try sources();var image:[String:Any]=["version":3,"profileId":value["profileId"]!,"imageRevision":storageNonce(),"sequence":0,"legacySources":provenance(value),"treeEpochs":[String:Any]()]
  for row in current{let original=row["image"] as! [String:Any];image[row["role"] as! String]=["rows":original["rows"]!,"resources":original["resources"]!]}
  let target=value["targetName"] as! String;if exists(target){let prior=try storageObject(read(target).0);try validateImage(prior,value);guard storageInteger(prior["sequence"])==0,["folders","transfers","treeEpochs"].allSatisfy({storageEqual(prior[$0]!,image[$0]!)}) else{throw StorageFailure("stage-conflict","Existing successor differs from both originals")}}else{try atomic(target,storageJson(image))};failpoint(request,"after-target");value["phase"]="staged";try atomic(intentName,storageJson(value));var forward=value;forward.removeValue(forKey:"owner");try atomic(forwardName,storageJson(forward));failpoint(request,"after-staged-manifest");return ["phase":"staged","transitionId":value["transitionId"]!]
 }
 func active()throws->([String:Any],[String:Any],Data,stat){try authority();guard let value=try intent() else{throw StorageFailure("inactive","No transition")};try frozen(value);let file=try read(forwardName),manifest=try storageObject(file.0);var expected=value;expected.removeValue(forKey:"owner");expected["phase"]="active";guard storageEqual(manifest,expected) else{throw StorageFailure("inactive","Exact active full-source forward manifest required")};let mr=receipt(file.0,file.1);if let previous=manifestReceipt,!storageEqual(previous,mr){leaseLost=true;throw StorageFailure("lease-lost","Forward manifest changed")};manifestReceipt=mr
  let target=try read(value["targetName"] as! String),image=try storageObject(target.0);try validateImage(image,value);if targetFD<0{targetFD=openat(rootFD,value["targetName"] as! String,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard targetFD>=0 else{throw StorageFailure("image","Cannot pin successor")};try secure(targetFD)};guard storageEqual(storageIdentity(try storageStatFD(targetFD)),storageIdentity(target.1)) else{leaseLost=true;throw StorageFailure("lease-lost","Successor vnode changed")};return(value,image,target.0,target.1)
 }
 func receipt(_ data:Data,_ s:stat)->[String:Any]{["session":session,"file":storageIdentity(s),"digest":storageHash(data)]}
 func snapshot()throws->[String:Any]{let (_,image,data,s)=try active(),latest=receipt(data,s);if let old=currentReceipt,!storageEqual(old,latest){leaseLost=true;throw StorageFailure("lease-lost","Successor replaced outside native owner")};currentReceipt=latest;return ["image":image,"receipt":latest]}
 func activate(_ request:[String:Any])throws->[String:Any]{guard var value=try intent(),request["transitionId"] as? String==value["transitionId"] as? String else{throw StorageFailure("owner","Owned transition required")};try frozen(value)
  if exists(forwardName),let prior=try? storageObject(read(forwardName).0),prior["phase"] as? String=="active"{let result=try snapshot();value["phase"]="active";try atomic(intentName,storageJson(value));return result}
  let target=try storageObject(read(value["targetName"] as! String).0);try validateImage(target,value);guard storageInteger(target["sequence"])==0 else{throw StorageFailure("stage-conflict","Unmodified staged image required")};for row in try sources(){let original=row["image"] as! [String:Any];guard storageEqual(target[row["role"] as! String]!,["resources":original["resources"]!,"rows":original["rows"]!]) else{throw StorageFailure("legacy-preservation","Both original namespaces must remain literal")}}
  var manifest=try storageObject(read(forwardName).0);var expected=value;expected.removeValue(forKey:"owner");expected["phase"]="staged";guard storageEqual(manifest,expected) else{throw StorageFailure("manifest","Exact staged provenance required")};manifest["phase"]="active";try atomic(forwardName,storageJson(manifest));failpoint(request,"after-active-manifest");value["phase"]="active";try atomic(intentName,storageJson(value));return try snapshot()
 }
 func cas(_ request:[String:Any])throws->[String:Any]{let before=try snapshot();guard let expected=request["expected"] as? [String:Any],storageEqual(expected,before["receipt"]!),let payload=request["payload"] as? [String:Any],storageExact(payload,["folders","transfers","treeEpochs"]) else{throw StorageFailure("cas-stale","Exact shared native CAS required")};var image=before["image"] as! [String:Any];let previous=image
  for(k,v) in payload{image[k]=v};image["sequence"]=(storageInteger(previous["sequence"]) ?? 9007199254740991)+1;image["imageRevision"]=storageNonce();let value=try intent()!;try validateImage(image,value);guard storageInteger(image["sequence"]) != nil else{throw StorageFailure("epoch","Sequence exhausted")}
  for ns in ["folders","transfers","treeEpochs"]{let old=ns=="treeEpochs" ? previous[ns] as! [String:Any]:(previous[ns] as! [String:Any])["resources"] as! [String:Any],next=ns=="treeEpochs" ? image[ns] as! [String:Any]:(image[ns] as! [String:Any])["resources"] as! [String:Any];guard next.values.allSatisfy({(storageInteger($0) ?? -1)>=0}),old.allSatisfy({let b=storageInteger(next[$0.key]);return b != nil && b! >= (storageInteger($0.value) ?? Int.max)}) else{throw StorageFailure("epoch","Namespace epoch rollback/removal denied")}}
  try atomic(value["targetName"] as! String,storageJson(image));failpoint(request,"after-cas");let fd=openat(rootFD,value["targetName"] as! String,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else{throw StorageFailure("commit-unconfirmed","Cannot pin committed successor")};try secure(fd);if targetFD>=0{close(targetFD)};targetFD=fd;currentReceipt=nil;return try snapshot()
 }

 func prepareExpectedSources(_ request:[String:Any])throws->[String:Any]{
  try authority();guard !exists(intentName),let expected=request["expected"] as? [[String:Any]],expected.count==2 else{throw StorageFailure("source-stale","Fresh explicit expected source set required")}
  // Validate the complete old snapshot before creating any expected-absent file.
  for (i,role) in ["folders","transfers"].enumerated(){let row=expected[i];if row["presence"] as? String=="absent"{guard storageExact(row,["presence"]),!exists(sourceNames[role]!) else{throw StorageFailure("source-stale","Unexpected source appeared after preview")}}else{guard storageExact(row,["presence","file","hash","flags"]),row["presence"] as? String=="present" else{throw StorageFailure("request","Strict expected source required")};let current=try read(sourceNames[role]!,limit:500000);guard storageEqual(row["file"]!,storageIdentity(current.1)),row["hash"] as? String==storageHash(current.0),storageInteger(row["flags"])==Int(current.1.st_flags) else{throw StorageFailure("source-stale","Source changed after preview")}}}
  for (i,role) in ["folders","transfers"].enumerated(){if expected[i]["presence"] as? String=="absent"{try authority();let fd=openat(rootFD,sourceNames[role]!,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard fd>=0 else{throw StorageFailure("source-stale","Expected absence changed; source is never adopted")};sourceFDs[role]=fd;mutationTouched=true;let empty=try storageJson(["version":1,"resources":[String:Any](),"rows":[Any]()]);try empty.withUnsafeBytes{raw in var offset=0;while offset<empty.count{let n=Darwin.write(fd,raw.baseAddress!.advanced(by:offset),empty.count-offset);guard n>0 else{throw StorageFailure("materialize","Write failed")};offset+=n}};guard fsync(fd)==0,fsync(rootFD)==0 else{throw StorageFailure("materialize","Sync failed")}}}
  let current=try sources();for (i,_) in ["folders","transfers"].enumerated(){if expected[i]["presence"] as? String=="present"{guard storageEqual(expected[i]["file"]!,current[i]["file"]!),expected[i]["hash"] as? String==current[i]["hash"] as? String else{throw StorageFailure("source-stale","Source replaced before pin")}}};return ["sources":current]
 }

 private func inspectionRow(_ name:String,limit:Int)throws->[String:Any]{
  let fd=openat(rootFD,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
  guard fd>=0 else{if errno==ENOENT{return ["presence":"absent"]};throw StorageFailure("inspection-file","Cannot inspect configured file")};defer{close(fd)};try secure(fd)
  let before=try storageStatFD(fd);guard before.st_size>=0,before.st_size<=Int64(limit) else{throw StorageFailure("inspection-limit","Configured file exceeds inspection limit")}
  var data=Data(),buffer=[UInt8](repeating:0,count:65536);while true{let n=Darwin.read(fd,&buffer,buffer.count);if n==0{break};guard n>0,data.count+n<=limit else{throw StorageFailure("inspection-limit","Configured file exceeds inspection limit")};data.append(buffer,count:n)}
  var visible=stat();guard fstatat(rootFD,name,&visible,AT_SYMLINK_NOFOLLOW)==0,sameOwnerStat(before,try storageStatFD(fd)),sameOwnerStat(before,visible) else{throw StorageFailure("inspection-stale","Configured file changed during inspection")}
  func tagValue(_ name:String)throws->Any{var bytes=[UInt8](repeating:0,count:256);let count=fgetxattr(fd,name,&bytes,bytes.count,0,0);if count<0{if errno==ENOATTR{return NSNull()};throw StorageFailure("inspection-metadata","Cannot inspect configured metadata")};guard count<=256 else{throw StorageFailure("inspection-metadata","Configured metadata exceeds limit")};return String(bytes:bytes.prefix(count),encoding:.utf8) ?? "<binary>"}
  return ["presence":"present","file":storageIdentity(before),"hash":storageHash(data),"flags":before.st_flags,"image":try storageObject(data),"jointTag":try tagValue("com.outlook.joint-transition"),"oldTag":try tagValue("com.outlook.folder-transition")]
 }
 func inspect()throws->[String:Any]{
  try authority();var sources:[[String:Any]]=[]
  for role in ["folders","transfers"]{var row=try inspectionRow(sourceNames[role]!,limit:500000);row["role"]=role;row["parentChain"]=chain;sources.append(row)}
  if let first=sources[0]["file"],let second=sources[1]["file"],storageEqual(first,second){throw StorageFailure("source-alias","Configured sources share a vnode")}
  var markers=[String:Any]();for name in [intentName,forwardName,"folder-transition-intent.json","folder-forward-v2.json"]{markers[name]=try inspectionRow(name,limit:2_000_000)}
  try authority();let result:[String:Any]=["ok":true,"sources":sources,"markers":markers]
  guard try storageJson(result).count<=2_200_000 else{throw StorageFailure("inspection-limit","Configured inspection exceeds response limit")};return result
 }

 #if STORAGE_KERNEL_TEST
 func testPrivateDescriptors()throws->[[String:Any]]{let descriptors=Set([rootFD,lockFD,kq,ownerRecordFD,targetFD,sourceFD]+watchedFDs+Array(sourceFDs.values));return try descriptors.filter{$0>=0}.sorted().map{fd in ["fd":fd,"flags":fcntl(fd,F_GETFD),"file":storageIdentity(try storageStatFD(fd))]}}
 #endif
 func handle(_ request:[String:Any])throws->[String:Any]{mutationTouched=false;try authority();let command=request["command"] as? String ?? "";var allowed=Set(["id","command"]);if command=="prepare-sources"{allowed.insert("expected")};if command=="begin"{allowed.insert("expectedSources")};if ["recover","stage","activate"].contains(command){allowed.insert("transitionId")};if command=="cas"{allowed.formUnion(["expected","payload"])}
  #if STORAGE_KERNEL_TEST
  allowed.insert("crashAt")
  #endif
  guard Set(request.keys).isSubset(of:allowed),request["id"] is String else{throw StorageFailure("request","Strict private command envelope required")};do{switch command{case "inspect":return try inspect();case "owner-proof":return ["domain":"NJP1","epoch":session,"root":root,"sourceNames":sourceNames,"profileIdentity":profileIdentity,"configDigest":configurationDigest,"sourceSetDigest":storageHash(try storageJson(["root":root,"sourceNames":sourceNames]))];case "prepare-sources":return try prepareExpectedSources(request);case "legacy":let rows=try sources(materialize:false);return ["sources":rows];case "begin":return try begin(request,recover:false);case "recover":return try begin(request,recover:true);case "stage":return try stage(request);case "activate":return try activate(request);case "read","guard":return try snapshot();case "cas":return try cas(request);case "status":let value=try intent();return ["phase":value?["phase"] ?? "legacy","transitionId":value?["transitionId"] ?? NSNull()];default:throw StorageFailure("command","Unknown command")}}catch{if mutationTouched && ["prepare-sources","begin","recover","stage","activate","cas"].contains(command){throw StorageFailure("commit-unconfirmed","Local metadata may have committed; inspect the original state without replay")};throw error}
 }
}

