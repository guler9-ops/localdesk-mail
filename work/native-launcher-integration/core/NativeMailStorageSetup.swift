// Pure native setup controller. No Node/JSON/path authority and no GUI/host.
import Foundation
import Darwin

private func setupFailure(_ code:String)->StorageFailure{StorageFailure(code,"Die lokale Ablage konnte nicht sicher eingerichtet werden. Prüfe die ursprüngliche Einrichtung; einen unklaren Vorgang nicht automatisch wiederholen.")}
private func setupSame(_ a:stat,_ b:stat)->Bool{
 a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_gid==b.st_gid && a.st_nlink==b.st_nlink && a.st_flags==b.st_flags && a.st_size==b.st_size && a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec && a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec
}
private func setupPrivateFile(_ fd:Int32)throws->stat{let value=try storageStatFD(fd);guard value.st_mode & S_IFMT==S_IFREG,value.st_uid==getuid(),value.st_nlink==1,value.st_mode & 0o7777==0o600,value.st_flags==0 else{throw setupFailure("setup-file")};return value}
private func setupDirectory(_ fd:Int32)throws->stat{let value=try storageStatFD(fd);guard value.st_mode & S_IFMT==S_IFDIR,value.st_uid==getuid(),value.st_mode & 0o022==0,value.st_flags==0 else{throw setupFailure("setup-parent")};return value}
private func setupWrite(_ fd:Int32,_ bytes:Data)throws{try bytes.withUnsafeBytes{raw in var position=0;while position<bytes.count{let n=Darwin.write(fd,raw.baseAddress!.advanced(by:position),bytes.count-position);guard n>0 else{throw setupFailure("setup-write")};position+=n}};guard fsync(fd)==0 else{throw setupFailure("setup-write-unconfirmed")}}
private func setupRead(_ fd:Int32,_ limit:Int)throws->Data{var bytes=Data(),buffer=[UInt8](repeating:0,count:4096);while true{let n=Darwin.read(fd,&buffer,buffer.count);if n==0{break};guard n>0,bytes.count+n<=limit else{throw setupFailure("setup-record")};bytes.append(buffer,count:n)};return bytes}
private func setupBytes(_ value:[String:Any])throws->Data{try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.withoutEscapingSlashes])}
private func recoveryStat(_ value:stat)->[String:Any]{["identity":storageIdentity(value),"mode":Int(value.st_mode),"uid":Int(value.st_uid),"gid":Int(value.st_gid),"links":Int(value.st_nlink),"flags":Int(value.st_flags),"size":value.st_size,"mtime":[value.st_mtimespec.tv_sec,value.st_mtimespec.tv_nsec],"ctime":[value.st_ctimespec.tv_sec,value.st_ctimespec.tv_nsec]]}
private let setupAnchorName="storage-firstcontainer-v1.json"
private func setupAnchor(_ directory:Int32,_ port:Int,_ path:String,_ testOnly:Bool)throws->[String:Any]?{
 let fd=openat(directory,setupAnchorName,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);if fd<0{if errno==ENOENT{return nil};throw setupFailure("setup-anchor")};defer{close(fd)}
 let before=try setupPrivateFile(fd);guard before.st_size>0,before.st_size<=16384 else{throw setupFailure("setup-anchor")};let data=try setupRead(fd,16384),value=try storageObject(data)
 guard storageExact(value,["version","purpose","id","port","profilePath","ownerFile"]),storageInteger(value["version"])==1,storageInteger(value["port"])==port,value["profilePath"] as? String==path,value["purpose"] as? String==(testOnly ? "outlook-storage-firstcontainer-anchor-test":"outlook-local-storage-firstcontainer-anchor"),storageHex(value["id"]),storageEqual(value["ownerFile"] ?? NSNull(),storageIdentity(before)),try setupBytes(value)==data else{throw setupFailure("setup-anchor")}
 var visible=stat();guard fstatat(directory,setupAnchorName,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(before,visible),setupSame(before,try storageStatFD(fd)) else{throw setupFailure("setup-anchor-stale")};return value
}
private func setupPublishLeaf(_ parent:Int32,_ name:String,_ id:String,_ port:Int,_ path:String,_ testOnly:Bool,_ beforePublish:()throws->Void)throws{
 let staged=".outlook-storage-firstcontainer-"+id
 guard mkdirat(parent,staged,0o700)==0 else{throw setupFailure("setup-directory-race")};let directory=openat(parent,staged,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard directory>=0 else{throw setupFailure("setup-directory")};defer{close(directory)};let root=try setupDirectory(directory);guard root.st_mode & 0o7777==0o700 else{throw setupFailure("setup-directory")}
 let file=openat(directory,setupAnchorName,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard file>=0 else{throw setupFailure("setup-anchor")};defer{close(file)}
 let value:[String:Any]=["version":1,"purpose":testOnly ? "outlook-storage-firstcontainer-anchor-test":"outlook-local-storage-firstcontainer-anchor","id":id,"port":port,"profilePath":path,"ownerFile":storageIdentity(try setupPrivateFile(file))];try setupWrite(file,try setupBytes(value));guard fsync(directory)==0,fsync(parent)==0 else{throw setupFailure("setup-anchor-unconfirmed")}
 try beforePublish()
 guard renameatx_np(parent,staged,parent,name,UInt32(RENAME_EXCL))==0 else{throw setupFailure("setup-directory-race")};guard fsync(parent)==0 else{throw setupFailure("setup-directory-unconfirmed")}
}
private final class SetupSupport{
 let path:String,fd:Int32,chain:[[String:Any]]
 init(_ path:String)throws{
  guard path.hasPrefix("/"),!path.contains("\0"),!path.contains("\r"),!path.contains("\n"),path.utf8.count<=4096 else{throw setupFailure("setup-path")}
  var current=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),nodes:[[String:Any]]=[]
  guard current>=0 else{throw setupFailure("setup-path")}
  do{for part in path.split(separator:"/"){guard part != ".",part != ".." else{throw setupFailure("setup-path")};let next=openat(current,String(part),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard next>=0 else{throw setupFailure("setup-support-unavailable")};close(current);current=next;nodes.append(storageIdentity(try storageStatFD(current)))};_ = try setupDirectory(current)}catch{close(current);throw error}
  self.path=path;self.fd=current;self.chain=nodes
 }
 func current()throws{let other=try SetupSupport(path);guard storageEqual(chain,other.chain),storageEqual(storageIdentity(try storageStatFD(fd)),storageIdentity(try storageStatFD(other.fd))) else{throw setupFailure("setup-parent-stale")}}
 deinit{close(fd)}
}
private struct SetupScan{
 let existing:[[String:Any]],missing:Int
}
private func setupScan(_ support:SetupSupport,_ components:[String])throws->SetupScan{
 var fd=fcntl(support.fd,F_DUPFD_CLOEXEC,0);guard fd>=0 else{throw setupFailure("setup-fd")};defer{close(fd)};var existing:[[String:Any]]=[]
 for(index,name)in components.enumerated(){let next=openat(fd,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if next<0{if errno==ENOENT{return SetupScan(existing:existing,missing:index)};throw setupFailure("setup-alias")};close(fd);fd=next;existing.append(storageIdentity(try setupDirectory(fd)))}
 return SetupScan(existing:existing,missing:components.count)
}
private final class SetupRecord{
 let fd:Int32,name:String,value:[String:Any],bytes:Data,file:stat
 init(fd:Int32,name:String,value:[String:Any],bytes:Data)throws{self.fd=fd;self.name=name;self.value=value;self.bytes=bytes;self.file=try setupPrivateFile(fd)}
 func current(_ support:SetupSupport)throws{var visible=stat();guard fstatat(support.fd,name,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(file,visible),setupSame(file,try storageStatFD(fd)) else{throw setupFailure("setup-record-stale")}}
 deinit{close(fd)}
}
private func setupExistingRecord(_ support:SetupSupport,_ name:String)throws->SetupRecord?{
 let fd=openat(support.fd,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);if fd<0{if errno==ENOENT{return nil};throw setupFailure("setup-record")};var kept=false;defer{if !kept{close(fd)}}
 let before=try setupPrivateFile(fd);guard before.st_size>0,before.st_size<=65536 else{throw setupFailure("setup-record")};let data=try setupRead(fd,65536),value=try storageObject(data)
 guard try setupBytes(value)==data,storageEqual(value["ownerFile"] ?? NSNull(),storageIdentity(before)) else{throw setupFailure("setup-record")}
 let result=try SetupRecord(fd:fd,name:name,value:value,bytes:data);kept=true;try result.current(support);return result
}
private func setupStore(_ support:SetupSupport,_ name:String,_ body:[String:Any],previous:SetupRecord?)throws->SetupRecord{
 try support.current();try previous?.current(support)
 let temporary=previous == nil ? name:"."+name+"."+storageNonce()+".tmp"
 let fd=openat(support.fd,temporary,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard fd>=0 else{throw setupFailure("setup-record-race")};var kept=false;defer{if !kept{close(fd)}}
 var value=body;value["ownerFile"]=storageIdentity(try setupPrivateFile(fd));let bytes=try setupBytes(value);guard bytes.count<=65536 else{throw setupFailure("setup-record")};try setupWrite(fd,bytes)
 try support.current();try previous?.current(support)
 if previous != nil{guard renameat(support.fd,temporary,support.fd,name)==0 else{throw setupFailure("setup-record-unconfirmed")}}
 guard fsync(support.fd)==0 else{throw setupFailure("setup-record-unconfirmed")};let result=try SetupRecord(fd:fd,name:name,value:value,bytes:bytes);kept=true;try result.current(support);return result
}
private final class SetupLock{
 let fd:Int32,file:stat,name=".outlook-local-storage-setup.lock"
 init(_ support:SetupSupport,existingOnly:Bool=false)throws{
  let header=Data("OUTLOOK-STORAGE-FIRSTCONTAINER-LOCK1\n".utf8);var created=false
  var handle=existingOnly ? openat(support.fd,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC):openat(support.fd,name,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
  if existingOnly{guard handle>=0 else{throw setupFailure("setup-lock-missing")}}
  if handle>=0{created = !existingOnly}else{guard errno==EEXIST else{throw setupFailure("setup-lock")};handle=openat(support.fd,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)}
  guard handle>=0 else{throw setupFailure("setup-lock")};var kept=false;defer{if !kept{close(handle)}}
  _ = try setupPrivateFile(handle);guard flock(handle,LOCK_EX|LOCK_NB)==0 else{throw setupFailure("setup-busy")}
  if created{try setupWrite(handle,header);guard fsync(support.fd)==0 else{throw setupFailure("setup-lock-unconfirmed")}}else{guard try setupRead(handle,128)==header else{throw setupFailure("setup-lock")}}
  let observed=try setupPrivateFile(handle);var visible=stat();guard fstatat(support.fd,name,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(observed,visible),setupSame(observed,try storageStatFD(handle)) else{throw setupFailure("setup-lock-stale")}
  self.fd=handle;self.file=observed;kept=true
 }
 func current(_ support:SetupSupport)throws{var visible=stat();guard fstatat(support.fd,name,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(file,visible),setupSame(file,try storageStatFD(fd)) else{throw setupFailure("setup-lock-stale")}}
 deinit{close(fd)}
}

private let legacyAnchorName="storage-legacy-adoption-v1.json"
private let legacySourceNames=Set(["journal-v1.json","folder-intents-v1.json","transfer-intents-v1.json"])
private func legacyNames(_ fd:Int32)throws->Set<String>{
 let copy=fcntl(fd,F_DUPFD_CLOEXEC,0);guard copy>=0 else{throw setupFailure("legacy-source")}
 guard let directory=fdopendir(copy) else{close(copy);throw setupFailure("legacy-source")};defer{closedir(directory)}
 rewinddir(directory)
 var names=Set<String>();errno=0
 while let entry=readdir(directory){let name=withUnsafePointer(to:&entry.pointee.d_name){String(cString:UnsafeRawPointer($0).assumingMemoryBound(to:CChar.self))};if name != "." && name != ".."{names.insert(name)};errno=0}
 guard errno==0 else{throw setupFailure("legacy-source")};return names
}
private struct SetupLegacyPinned{
 let fd:Int32,file:stat,sha256:String,count:Int
}
private final class SetupLegacyPortfolio{
 let rootFD:Int32,root:stat,scan:SetupScan,files:[String:SetupLegacyPinned],testOnly:Bool
 init(_ path:String,_ support:SetupSupport,_ components:[String],_ testOnly:Bool)throws{
  self.testOnly=testOnly;scan=try setupScan(support,components);guard scan.missing==components.count else{throw setupFailure("legacy-source")}
  let fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard fd>=0 else{throw setupFailure("legacy-source")};var kept=false,pinned:[String:SetupLegacyPinned]=[:];defer{if !kept{for value in pinned.values{close(value.fd)};close(fd)}}
  root=try setupDirectory(fd);guard root.st_mode & 0o7777==0o700 else{throw setupFailure("legacy-source")}
  var names=try legacyNames(fd)
  #if STORAGE_FIRSTCONTAINER_TEST
  if testOnly{guard names.remove(".storage-kernel-test") != nil else{throw setupFailure("test-only")};let marker=openat(fd,".storage-kernel-test",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);guard marker>=0 else{throw setupFailure("test-only")};defer{close(marker)};guard try setupRead(marker,128)==Data("NJP1 KERNEL TEST ONLY\n".utf8) else{throw setupFailure("test-only")}}
  #endif
  guard names.isSubset(of:legacySourceNames) else{throw setupFailure("legacy-unknown-content")}
  for name in names.sorted(){
   let source=openat(fd,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);guard source>=0 else{throw setupFailure("legacy-source")};var retained=false;defer{if !retained{close(source)}}
   let before=try setupPrivateFile(source);guard before.st_size>0,before.st_size<=500000 else{throw setupFailure("legacy-source")}
   for tag in ["com.outlook.joint-transition","com.outlook.folder-transition"]{guard fgetxattr(source,tag,nil,0,0,0)<0,errno==ENOATTR else{throw setupFailure("legacy-unknown-owner")}}
   let bytes=try setupRead(source,500000),count=try NativeStorageLegacySchema.validate(bytes,name:name);var visible=stat()
   guard setupSame(before,try storageStatFD(source)),fstatat(fd,name,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(before,visible) else{throw setupFailure("legacy-source-stale")}
   pinned[name]=SetupLegacyPinned(fd:source,file:before,sha256:storageHash(bytes),count:count);retained=true
  }
  files=pinned;rootFD=fd;kept=true
  try current(path,support,components,additions:[])
 }
 var description:[NativeStorageLegacyFilePreview]{files.keys.sorted().map{NativeStorageLegacyFilePreview(name:$0,count:files[$0]!.count)}}
 var manifest:[[String:Any]]{files.keys.sorted().map{["name":$0,"file":recoveryStat(files[$0]!.file),"sha256":files[$0]!.sha256]}}
 var digest:String{storageHash(try! setupBytes(["files":manifest]))}
 func current(_ path:String,_ support:SetupSupport,_ components:[String],additions:Set<String>)throws{
  try support.current();let fresh=try setupScan(support,components)
  guard fresh.missing==scan.missing,storageEqual(fresh.existing,scan.existing),storageEqual(storageIdentity(root),storageIdentity(try storageStatFD(rootFD))) else{throw setupFailure("legacy-source-stale")}
  if additions.isEmpty{guard setupSame(root,try storageStatFD(rootFD)) else{throw setupFailure("legacy-source-stale")}}
  var permitted=Set(files.keys).union(additions)
  #if STORAGE_FIRSTCONTAINER_TEST
  if testOnly{permitted.insert(".storage-kernel-test")}
  #endif
  guard try legacyNames(rootFD)==permitted else{throw setupFailure("legacy-unknown-content")}
  for(name,value)in files{
   var visible=stat();guard fstatat(rootFD,name,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(value.file,visible),setupSame(value.file,try storageStatFD(value.fd)),lseek(value.fd,0,SEEK_SET)==0,storageHash(try setupRead(value.fd,500000))==value.sha256,setupSame(value.file,try storageStatFD(value.fd)) else{throw setupFailure("legacy-source-stale")}
  }
 }
 deinit{for value in files.values{close(value.fd)};close(rootFD)}
}
struct NativeStorageLegacyFilePreview{
 let name:String,count:Int
 var title:String{switch name{case "journal-v1.json":return "Versandverlauf";case "folder-intents-v1.json":return "Ordnerverlauf";default:return "Verlauf verschobener und kopierter Nachrichten"}}
}
final class NativeMailStorageLegacyTicket{
 let retirementBinding=storageNonce()
 fileprivate let epoch:String,created:UInt64
 fileprivate var support:SetupSupport?,portfolio:SetupLegacyPortfolio?
 let files:[NativeStorageLegacyFilePreview]
 let message="Vorhandene lokale Versand-, Ordner- und Nachrichtenverläufe übernehmen. Alle gespeicherten Einträge, auch ungeklärte Vorgänge, bleiben unverändert. Der bisherige Mailbetrieb wird dafür zuerst beendet."
 fileprivate init(epoch:String,created:UInt64,support:SetupSupport,portfolio:SetupLegacyPortfolio){self.epoch=epoch;self.created=created;self.support=support;self.portfolio=portfolio;files=portfolio.description}
}

final class NativeMailStorageSetupTicket{
 fileprivate let id=storageNonce(),epoch:String,created:UInt64,scan:SetupScan
 fileprivate var support:SetupSupport?
 fileprivate init(epoch:String,support:SetupSupport,scan:SetupScan,created:UInt64){self.epoch=epoch;self.support=support;self.scan=scan;self.created=created}
 // Intentionally not Codable: no JSON/Node/browser representation can restore it.
}

struct NativeMailStorageRecoveryDiagnosis{
 let state:String,message:String
}
private struct SetupRecoverySnapshot{
 let kind:String,digest:String,scan:SetupScan,record:SetupRecord,owner:NativeStorageInitialOwnerRestriction
}
final class NativeMailStorageRecoveryTicket{
 fileprivate let epoch:String,created:UInt64
 fileprivate var snapshot:SetupRecoverySnapshot?
 fileprivate var support:SetupSupport?
 let message="Diese eigene unterbrochene Einrichtung kann sicher fortgesetzt werden. Vorhandene Daten werden nicht zurückgesetzt."
 fileprivate init(epoch:String,created:UInt64,support:SetupSupport,snapshot:SetupRecoverySnapshot){self.epoch=epoch;self.created=created;self.support=support;self.snapshot=snapshot}
}

final class NativeMailStorageSetup{
 private let port:Int,supportPath:String,profilePath:String,components:[String],admitted:()->Bool,testOnly:Bool,epoch=storageNonce(),state=NSLock()
 private var retired=false,active=false,offered:NativeMailStorageSetupTicket?,recoveryOffered:NativeMailStorageRecoveryTicket?,legacyOffered:NativeMailStorageLegacyTicket?
 private var recordName:String{".outlook-local-storage-firstcontainer-"+String(port)+".json"}
 #if STORAGE_FIRSTCONTAINER_TEST
 var onCheckpoint:((String)->Void)?
 var testClock:(()->UInt64)?
 #endif
 convenience init(port:Int,admitted:@escaping()->Bool)throws{
  let profile=try NativeMailStorageCoordinator.defaultProfile(port:port),suffix="/Outlook Lokal/Fastmail Submission/"+String(port)
  guard profile.hasSuffix(suffix) else{throw setupFailure("setup-profile")}
  try self.init(port:port,supportPath:String(profile.dropLast(suffix.count)),testOnly:false,admitted:admitted)
 }
 #if STORAGE_FIRSTCONTAINER_TEST
 convenience init(testSupportRoot:String,port:Int,admitted:@escaping()->Bool)throws{try setupValidateTestSupport(testSupportRoot);try self.init(port:port,supportPath:testSupportRoot,testOnly:true,admitted:admitted)}
 #endif
 private init(port:Int,supportPath:String,testOnly:Bool,admitted:@escaping()->Bool)throws{
  guard !Thread.isMainThread,(1024...65535).contains(port),admitted() else{throw setupFailure("setup-admission")}
  self.port=port;self.supportPath=supportPath;self.components=["Outlook Lokal","Fastmail Submission",String(port)];self.profilePath=supportPath+"/"+components.joined(separator:"/");self.testOnly=testOnly;self.admitted=admitted
 }
 private func checkpoint(_ name:String){
  #if STORAGE_FIRSTCONTAINER_TEST
  onCheckpoint?(name)
  #endif
 }
 private func nowNs()->UInt64{
  #if STORAGE_FIRSTCONTAINER_TEST
  if let clock=testClock{return clock()}
  #endif
  return DispatchTime.now().uptimeNanoseconds
 }
 private func beginClaim()throws{guard !Thread.isMainThread,admitted() else{throw setupFailure("setup-admission")};state.lock();defer{state.unlock()};guard !retired,!active else{throw setupFailure("setup-retired")};active=true}
 private func endClaim(){state.lock();active=false;state.unlock()}
 private func current(_ support:SetupSupport,_ lock:SetupLock?=nil)throws{guard admitted() else{throw setupFailure("setup-admission")};try support.current();try lock?.current(support)}
 private func validateRecord(_ record:SetupRecord,_ support:SetupSupport)throws{
  let value=record.value;guard storageExact(value,["version","purpose","id","phase","port","supportChain","profilePath","expected","created","profileIdentity","rootFile","ownerFile"]),storageInteger(value["version"])==1,value["purpose"] as? String==(testOnly ? "outlook-storage-firstcontainer-test":"outlook-local-storage-firstcontainer"),storageHex(value["id"]),storageInteger(value["port"])==port,value["profilePath"] as? String==profilePath,storageEqual(value["supportChain"] ?? NSNull(),support.chain),["pending","completed"].contains(value["phase"] as? String ?? "") else{throw setupFailure("setup-record")}
  try record.current(support)
 }
 private func kernel(_ restriction:NativeStorageInitialOwnerRestriction?=nil)throws->NativeMailStorageCoordinator{
  #if STORAGE_FIRSTCONTAINER_TEST
  if testOnly{return try NativeMailStorageCoordinator(setupTestProfile:profilePath,admitted:admitted,initialOwner:restriction)}
  #endif
  if let restriction=restriction{return try NativeMailStorageCoordinator(port:port,admitted:admitted,initialOwner:restriction)}
  return try NativeMailStorageCoordinator(port:port,admitted:admitted)
 }
 func openExisting()throws->NativeMailStorageCoordinator{
  try beginClaim();defer{endClaim()};let support=try SetupSupport(supportPath);try current(support)
  let record=try setupExistingRecord(support,recordName)
  if let record=record{try validateRecord(record,support);guard record.value["phase"] as? String=="completed" else{throw setupFailure("setup-unconfirmed")}}
  let scan=try setupScan(support,components);guard scan.missing==components.count else{throw setupFailure(record == nil ? "first-container-required":"setup-restore")}
  guard let record=record else{return try openLegacyExisting(support,scan)}
  guard try setupExistingRecord(support,legacyRecordName)==nil else{throw setupFailure("legacy-adoption-conflict")}
  guard storageEqual(record.value["rootFile"] ?? NSNull(),scan.existing.last ?? [:]) else{throw setupFailure("setup-restore")}
  let lock=try SetupLock(support,existingOnly:true);let lockedScan=try setupScan(support,components);guard lockedScan.missing==scan.missing,storageEqual(lockedScan.existing,scan.existing) else{throw setupFailure("setup-source-stale")}
  let rootFD=open(profilePath,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard rootFD>=0 else{throw setupFailure("setup-source-stale")};defer{close(rootFD)};let anchor=try setupAnchor(rootFD,port,profilePath,testOnly)
  guard anchor?["id"] as? String==record.value["id"] as? String else{throw setupFailure("setup-anchor")}
  let fd=openat(rootFD,"storage-owner-v1.json",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else{throw setupFailure("setup-owner-stale")};defer{close(fd)}
  let before=try setupPrivateFile(fd);guard before.st_size>0,before.st_size<=16384 else{throw setupFailure("setup-owner-stale")};let bytes=try setupRead(fd,16384);var visible=stat()
  guard fstatat(rootFD,"storage-owner-v1.json",&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(before,visible),setupSame(before,try storageStatFD(fd)) else{throw setupFailure("setup-owner-stale")}
  checkpoint("open-existing-before-owner")
  try current(support,lock);try record.current(support)
  let owner=try kernel(.checkedExisting(file:before,sha256:storageHash(bytes))),proof=try owner.handle(["id":UUID().uuidString,"command":"owner-proof"])
  guard proof["profileIdentity"] as? String==record.value["profileIdentity"] as? String else{throw setupFailure("setup-owner-stale")};try record.current(support)
  try current(support,lock);state.lock();let stopped=retired;state.unlock();guard !stopped else{throw setupFailure("setup-retired")};return owner
 }
 func prepare()throws->NativeMailStorageSetupTicket{
  try beginClaim();defer{endClaim()};let support=try SetupSupport(supportPath);try current(support)
  guard try setupExistingRecord(support,legacyRecordName)==nil else{throw setupFailure("legacy-adoption-unconfirmed")}
  if let record=try setupExistingRecord(support,recordName){try validateRecord(record,support);throw setupFailure(record.value["phase"] as? String=="completed" ? "setup-already-completed":"setup-unconfirmed")}
  let scan=try setupScan(support,components);guard scan.missing<components.count else{throw setupFailure("setup-container-exists")};try current(support)
  let ticket=NativeMailStorageSetupTicket(epoch:epoch,support:support,scan:scan,created:nowNs());state.lock();defer{state.unlock()};guard !retired else{throw setupFailure("setup-retired")};offered?.support=nil;offered=ticket;return ticket
 }
 func cancel(_ ticket:NativeMailStorageSetupTicket){state.lock();defer{state.unlock()};if offered === ticket{offered=nil;ticket.support=nil}}
 private func recoverySnapshot(_ support:SetupSupport,_ lock:SetupLock)throws->SetupRecoverySnapshot{
  try current(support,lock)
  guard let record=try setupExistingRecord(support,recordName) else{throw setupFailure("setup-recovery-missing")};try validateRecord(record,support)
  let body=record.value
  guard body["phase"] as? String=="pending",body["profileIdentity"] is NSNull,let expected=body["expected"] as? [[String:Any]],expected.count<components.count,let created=body["created"] as? [[String:Any]],created.count<=components.count-expected.count else{throw setupFailure("setup-recovery-record")}
  var known=expected
  for (offset,row) in created.enumerated(){let index=expected.count+offset;guard storageExact(row,["component","file"]),row["component"] as? String==components.prefix(index+1).joined(separator:"/"),let file=row["file"] as? [String:Any] else{throw setupFailure("setup-recovery-record")};known.append(file)}
  let scan=try setupScan(support,components)
  guard scan.missing==known.count,storageEqual(scan.existing,known),known.count==components.count ? storageEqual(body["rootFile"] ?? NSNull(),known.last!):body["rootFile"] is NSNull else{throw setupFailure("setup-recovery-unproven")}
  var fingerprint:[String:Any]=["record":storageHash(record.bytes),"recordStat":recoveryStat(record.file),"lockStat":recoveryStat(lock.file),"chain":support.chain,"known":known]
  var restriction:NativeStorageInitialOwnerRestriction = .absent,kind="A"
  // Pin every existing directory's full metadata. Directory inode identity alone
  // must not hide a create/remove ABA while the native preview is open.
  var fd=fcntl(support.fd,F_DUPFD_CLOEXEC,0);guard fd>=0 else{throw setupFailure("setup-fd")};defer{close(fd)}
  var directories:[[String:Any]]=[]
  for index in 0..<known.count{let next=openat(fd,components[index],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard next>=0 else{throw setupFailure("setup-recovery-stale")};close(fd);fd=next;directories.append(recoveryStat(try setupDirectory(fd)))}
  fingerprint["directories"]=directories
  // A staged root has no persisted directory-inode receipt in V1. Never adopt it.
  if known.count==2{var staged=stat();let result=fstatat(fd,".outlook-storage-firstcontainer-"+(body["id"] as! String),&staged,AT_SYMLINK_NOFOLLOW);guard result<0,errno==ENOENT else{throw setupFailure("setup-recovery-unproven-stage")}}
  if known.count==components.count{
   guard let anchor=try setupAnchor(fd,port,profilePath,testOnly),anchor["id"] as? String==body["id"] as? String else{throw setupFailure("setup-recovery-anchor")}
   let names=try FileManager.default.contentsOfDirectory(atPath:profilePath).sorted();var allowed:Set<String>=[setupAnchorName,"joint-coordinator.lock","storage-owner-v1.json"]
   #if STORAGE_FIRSTCONTAINER_TEST
   if testOnly{allowed.insert(".storage-kernel-test")}
   #endif
   guard Set(names).isSubset(of:allowed),names.contains(setupAnchorName) else{throw setupFailure("setup-recovery-content")}
   var files:[String:Any]=[:]
   for name in names{
    let child=openat(fd,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);guard child>=0 else{throw setupFailure("setup-recovery-file")};defer{close(child)}
    let before=try setupPrivateFile(child);guard before.st_size>=0,before.st_size<=16384 else{throw setupFailure("setup-recovery-file")};let bytes=try setupRead(child,16384)
    var visible=stat();guard fstatat(fd,name,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(before,visible),setupSame(before,try storageStatFD(child)) else{throw setupFailure("setup-recovery-stale")}
    if name=="joint-coordinator.lock"{guard bytes.isEmpty else{throw setupFailure("setup-recovery-lock")}}
    if name==".storage-kernel-test"{guard testOnly,bytes==Data("NJP1 KERNEL TEST ONLY\n".utf8) else{throw setupFailure("setup-recovery-file")}}
    if name=="storage-owner-v1.json"{
     let value=try storageObject(bytes),chain=try SetupSupport(profilePath).chain
     guard storageExact(value,["version","purpose","profileId","secret","rootPath","rootChain","sourceNames","ownerFile"]),storageInteger(value["version"])==1,value["purpose"] as? String==(testOnly ? "outlook-storage-kernel-test":"outlook-local-storage-owner"),storageHex(value["profileId"]),storageHex(value["secret"]),value["rootPath"] as? String==profilePath,storageEqual(value["rootChain"] ?? NSNull(),chain),storageEqual(value["sourceNames"] ?? NSNull(),["folders":"folder-intents-v1.json","transfers":"transfer-intents-v1.json"]),storageEqual(value["ownerFile"] ?? NSNull(),storageIdentity(before)),try setupBytes(value)==bytes else{throw setupFailure("setup-recovery-owner")}
     restriction = .existing(file:before,sha256:storageHash(bytes));kind="C"
    }
    files[name]=["stat":recoveryStat(before),"hash":storageHash(bytes)]
   }
   if kind=="C"{guard names.contains("joint-coordinator.lock") else{throw setupFailure("setup-recovery-lock")}}
   fingerprint["files"]=files;if kind != "C"{kind="B"}
  }
  try current(support,lock);try record.current(support)
  let finalScan=try setupScan(support,components);guard storageEqual(finalScan.existing,known),finalScan.missing==known.count else{throw setupFailure("setup-recovery-stale")}
  return SetupRecoverySnapshot(kind:kind,digest:storageHash(try setupBytes(fingerprint)),scan:scan,record:record,owner:restriction)
 }
 func diagnoseRecovery()throws->NativeMailStorageRecoveryDiagnosis{
  try beginClaim();defer{endClaim()}
  do{let support=try SetupSupport(supportPath),lock=try SetupLock(support,existingOnly:true)
   if let record=try setupExistingRecord(support,recordName){try validateRecord(record,support);if record.value["phase"] as? String=="completed"{return NativeMailStorageRecoveryDiagnosis(state:"ready",message:"Die Ersteinrichtung wurde bereits abgeschlossen. Die Ablage wird beim Öffnen erneut geprüft.")}}
   _ = try recoverySnapshot(support,lock);return NativeMailStorageRecoveryDiagnosis(state:"recoverable",message:"Sicher fortsetzbar: Die eigene unterbrochene Einrichtung ist eindeutig belegt. Zum Fortsetzen ist eine neue Bestätigung nötig.")
  }catch{return NativeMailStorageRecoveryDiagnosis(state:"blocked",message:"Daten behalten, weitere Prüfung nötig. Die unterbrochene Einrichtung ist nicht eindeutig belegt und wird nicht verändert.")}
 }
 func prepareRecovery()throws->NativeMailStorageRecoveryTicket{
  try beginClaim();defer{endClaim()};let support=try SetupSupport(supportPath),lock=try SetupLock(support,existingOnly:true),snapshot=try recoverySnapshot(support,lock)
  let ticket=NativeMailStorageRecoveryTicket(epoch:epoch,created:nowNs(),support:support,snapshot:snapshot)
  state.lock();defer{state.unlock()};guard !retired else{throw setupFailure("setup-retired")};offered?.support=nil;offered=nil;recoveryOffered?.support=nil;recoveryOffered?.snapshot=nil;recoveryOffered=ticket;return ticket
 }
 func cancelRecovery(_ ticket:NativeMailStorageRecoveryTicket){state.lock();defer{state.unlock()};if recoveryOffered === ticket{recoveryOffered=nil;ticket.support=nil;ticket.snapshot=nil}}
 func continueRecovery(_ ticket:NativeMailStorageRecoveryTicket)throws->NativeMailStorageCoordinator{
  guard !Thread.isMainThread,admitted() else{throw setupFailure("setup-admission")}
  state.lock();let now=nowNs();guard !retired,!active,recoveryOffered === ticket,ticket.epoch==epoch,now>=ticket.created,now-ticket.created<=120_000_000_000,let support=ticket.support,let expected=ticket.snapshot else{state.unlock();throw setupFailure("setup-recovery-ticket")}
  recoveryOffered=nil;ticket.support=nil;ticket.snapshot=nil;active=true;state.unlock();defer{endClaim()}
  let lock=try SetupLock(support,existingOnly:true),fresh=try recoverySnapshot(support,lock);guard fresh.digest==expected.digest else{throw setupFailure("setup-recovery-stale")}
  var record=fresh.record,body=record.value,known=fresh.scan.existing,created=body["created"] as! [[String:Any]]
  let id=body["id"] as! String
  var fd=fcntl(support.fd,F_DUPFD_CLOEXEC,0);guard fd>=0 else{throw setupFailure("setup-fd")};defer{close(fd)}
  for(index,name)in components.enumerated(){
   try current(support,lock);try record.current(support)
   let before=try setupScan(support,components);guard before.missing==known.count,storageEqual(before.existing,known) else{throw setupFailure("setup-recovery-stale")}
   if index>=fresh.scan.missing{
    checkpoint("recovery-before-mkdir-"+String(index));try current(support,lock);try record.current(support)
    if index==components.count-1{try setupPublishLeaf(fd,name,id,port,profilePath,testOnly,{self.checkpoint("recovery-after-staged-root");try self.current(support,lock);try record.current(support);let scan=try setupScan(support,self.components);guard scan.missing==known.count,storageEqual(scan.existing,known) else{throw setupFailure("setup-recovery-stale")}});checkpoint("recovery-after-published-root")}
    else{guard mkdirat(fd,name,0o700)==0,fsync(fd)==0 else{throw setupFailure("setup-directory-unconfirmed")}}
   }
   let next=openat(fd,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard next>=0 else{throw setupFailure("setup-directory")};let value:stat;do{value=try setupDirectory(next)}catch{close(next);throw error}
   if index<fresh.scan.missing{guard storageEqual(known[index],storageIdentity(value)) else{close(next);throw setupFailure("setup-recovery-stale")}}
   else{guard value.st_mode & 0o7777==0o700 else{close(next);throw setupFailure("setup-directory")};known.append(storageIdentity(value));created.append(["component":components.prefix(index+1).joined(separator:"/"),"file":storageIdentity(value)])}
   close(fd);fd=next
   if index>=fresh.scan.missing{try current(support,lock);try record.current(support);let scan=try setupScan(support,components);guard scan.missing==known.count,storageEqual(scan.existing,known) else{throw setupFailure("setup-recovery-stale")};body["created"]=created;body["rootFile"]=index==components.count-1 ? storageIdentity(value):NSNull();record=try setupStore(support,recordName,body,previous:record);checkpoint("recovery-after-directory-"+String(index))}
  }
  // Re-read the entire restricted root and owner immediately before kernel open.
  // Test checkpoint deliberately sits after this read to exercise unlink/replace.
  var preOwner=try recoverySnapshot(support,lock)
  #if STORAGE_FIRSTCONTAINER_TEST
  if testOnly,access(profilePath+"/.storage-kernel-test",F_OK) != 0{let marker=openat(fd,".storage-kernel-test",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard marker>=0 else{throw setupFailure("setup-test-marker")};do{try setupWrite(marker,Data("NJP1 KERNEL TEST ONLY\n".utf8));guard fsync(fd)==0 else{throw setupFailure("setup-test-marker")}}catch{close(marker);throw error};close(marker);preOwner=try recoverySnapshot(support,lock)}
  #endif
  checkpoint("recovery-before-owner");try current(support,lock);try record.current(support)
  let owner=try kernel(preOwner.owner),proof=try owner.handle(["id":UUID().uuidString,"command":"owner-proof"]);checkpoint("recovery-after-owner")
  try current(support,lock);try record.current(support);let completed=try recoverySnapshot(support,lock);guard completed.kind=="C",storageEqual(completed.scan.existing,known),preOwner.kind != "C" || completed.digest==preOwner.digest else{throw setupFailure("setup-recovery-stale")}
  body["phase"]="completed";body["profileIdentity"]=proof["profileIdentity"];record=try setupStore(support,recordName,body,previous:record);checkpoint("recovery-after-completed");try current(support,lock);try record.current(support)
  state.lock();let stopped=retired;state.unlock();guard !stopped else{throw setupFailure("setup-completed-no-session")};return owner
 }
 func retire(){state.lock();defer{state.unlock()};retired=true;offered?.support=nil;offered=nil;recoveryOffered?.support=nil;recoveryOffered?.snapshot=nil;recoveryOffered=nil;legacyOffered?.support=nil;legacyOffered?.portfolio=nil;legacyOffered=nil}
 func commit(_ ticket:NativeMailStorageSetupTicket)throws->NativeMailStorageCoordinator{
  guard !Thread.isMainThread,admitted() else{throw setupFailure("setup-admission")}
  state.lock();let now=nowNs()
  guard !retired,!active,offered === ticket,ticket.epoch==epoch,now>=ticket.created,now-ticket.created<=120_000_000_000,let support=ticket.support else{state.unlock();throw setupFailure("setup-ticket")}
  offered=nil;ticket.support=nil;active=true;state.unlock();defer{endClaim()}
  try current(support);let lock=try SetupLock(support);try current(support,lock)
  guard try setupExistingRecord(support,recordName)==nil else{throw setupFailure("setup-record-race")}
  let fresh=try setupScan(support,components);guard fresh.missing==ticket.scan.missing,storageEqual(fresh.existing,ticket.scan.existing) else{throw setupFailure("setup-source-stale")}
  var body:[String:Any]=["version":1,"purpose":testOnly ? "outlook-storage-firstcontainer-test":"outlook-local-storage-firstcontainer","id":ticket.id,"phase":"pending","port":port,"supportChain":support.chain,"profilePath":profilePath,"expected":ticket.scan.existing,"created":[],"profileIdentity":NSNull(),"rootFile":NSNull()]
  var record=try setupStore(support,recordName,body,previous:nil);checkpoint("after-intent");try current(support,lock);try record.current(support)
  var fd=fcntl(support.fd,F_DUPFD_CLOEXEC,0);guard fd>=0 else{throw setupFailure("setup-fd")};defer{close(fd)};var created:[[String:Any]]=[],known=ticket.scan.existing
  for(index,name)in components.enumerated(){
   try current(support,lock);try record.current(support)
   let before=try setupScan(support,components);guard before.missing==known.count,storageEqual(before.existing,known) else{throw setupFailure("setup-source-stale")}
   if index>=ticket.scan.missing{checkpoint("before-mkdir-"+String(index));if index==components.count-1{try setupPublishLeaf(fd,name,ticket.id,port,profilePath,testOnly,{self.checkpoint("after-staged-root");try self.current(support,lock);try record.current(support);let visible=try setupScan(support,self.components);guard visible.missing==known.count,storageEqual(visible.existing,known) else{throw setupFailure("setup-source-stale")}});try current(support,lock);try record.current(support);checkpoint("after-published-root")}else{guard mkdirat(fd,name,0o700)==0 else{throw setupFailure("setup-directory-race")};guard fsync(fd)==0 else{throw setupFailure("setup-directory-unconfirmed")}}}
   let next=openat(fd,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard next>=0 else{throw setupFailure("setup-directory")};let value:stat;do{value=try setupDirectory(next)}catch{close(next);throw error}
   if index<ticket.scan.missing{guard storageEqual(ticket.scan.existing[index],storageIdentity(value)) else{close(next);throw setupFailure("setup-source-stale")}}else{guard value.st_mode & 0o7777==0o700 else{close(next);throw setupFailure("setup-directory")};created.append(["component":components.prefix(index+1).joined(separator:"/"),"file":storageIdentity(value)])}
   if index>=ticket.scan.missing{known.append(storageIdentity(value))}
   close(fd);fd=next;try current(support,lock);let after=try setupScan(support,components);guard after.missing==known.count,storageEqual(after.existing,known) else{throw setupFailure("setup-source-stale")}
   body["created"]=created;body["rootFile"]=index==components.count-1 ? storageIdentity(value):NSNull();record=try setupStore(support,recordName,body,previous:record);checkpoint("after-directory-"+String(index))
  }
  guard try Set(FileManager.default.contentsOfDirectory(atPath:profilePath))==Set([setupAnchorName]),let anchor=try setupAnchor(fd,port,profilePath,testOnly),anchor["id"] as? String==ticket.id else{throw setupFailure("setup-root-not-empty")}
  #if STORAGE_FIRSTCONTAINER_TEST
  if testOnly{let marker=openat(fd,".storage-kernel-test",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard marker>=0 else{throw setupFailure("setup-test-marker")};defer{close(marker)};try setupWrite(marker,Data("NJP1 KERNEL TEST ONLY\n".utf8));guard fsync(fd)==0 else{throw setupFailure("setup-test-marker")}}
  #endif
  try current(support,lock);try record.current(support);checkpoint("before-owner");try current(support,lock);try record.current(support);let owner=try kernel(),proof=try owner.handle(["id":UUID().uuidString,"command":"owner-proof"]);checkpoint("after-owner")
  try current(support,lock);try record.current(support);let completeScan=try setupScan(support,components);guard completeScan.missing==known.count,storageEqual(completeScan.existing,known) else{throw setupFailure("setup-source-stale")};body["phase"]="completed";body["profileIdentity"]=proof["profileIdentity"];record=try setupStore(support,recordName,body,previous:record);try current(support,lock);try record.current(support);checkpoint("after-completed");try current(support,lock);try record.current(support)
  state.lock();let stopped=retired;state.unlock();guard !stopped else{throw setupFailure("setup-completed-no-session")};return owner
 }
}

extension NativeMailStorageSetup{
 private var legacyRecordName:String{".outlook-local-storage-legacy-adoption-"+String(port)+".json"}
 private var legacyPurpose:String{testOnly ? "outlook-storage-legacy-adoption-test":"outlook-local-storage-legacy-adoption"}
 private func legacyRecord(_ support:SetupSupport)throws->SetupRecord?{
  guard let record=try setupExistingRecord(support,legacyRecordName) else{return nil};let v=record.value
  guard storageExact(v,["version","purpose","id","phase","port","supportChain","profilePath","rootFile","portfolio","portfolioDigest","profileIdentity","ownerFile"]),storageInteger(v["version"])==1,v["purpose"] as? String==legacyPurpose,storageHex(v["id"]),storageInteger(v["port"])==port,v["profilePath"] as? String==profilePath,storageEqual(v["supportChain"] ?? NSNull(),support.chain),["pending","completed"].contains(v["phase"] as? String ?? ""),let files=v["portfolio"] as? [[String:Any]],files.count<=3,storageHex(v["portfolioDigest"]),storageHash(try setupBytes(["files":files]))==v["portfolioDigest"] as? String else{throw setupFailure("legacy-adoption-record")}
  var names=Set<String>()
  for f in files{guard storageExact(f,["name","file","sha256"]),let name=f["name"] as? String,legacySourceNames.contains(name),names.insert(name).inserted,storageHex(f["sha256"]),let file=f["file"] as? [String:Any],storageExact(file,["identity","mode","uid","gid","links","flags","size","mtime","ctime"]),let identity=file["identity"] as? [String:Any],storageExact(identity,["device","inode","uid","mode"]),storageInteger(file["uid"])==Int(getuid()),storageInteger(file["links"])==1,storageInteger(file["flags"])==0 else{throw setupFailure("legacy-adoption-record")}}
  return record
 }
 private func legacyAnchor(_ root:Int32)throws->(value:[String:Any],file:NativeStorageLegacyFile){
  let fd=openat(root,legacyAnchorName,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);guard fd>=0 else{throw setupFailure("legacy-adoption-anchor")};defer{close(fd)}
  let before=try setupPrivateFile(fd);guard before.st_size>0,before.st_size<=16384 else{throw setupFailure("legacy-adoption-anchor")};let bytes=try setupRead(fd,16384),v=try storageObject(bytes)
  guard storageExact(v,["version","purpose","id","port","profilePath","portfolioDigest","ownerFile"]),storageInteger(v["version"])==1,v["purpose"] as? String==legacyPurpose+"-anchor",storageHex(v["id"]),storageInteger(v["port"])==port,v["profilePath"] as? String==profilePath,storageHex(v["portfolioDigest"]),storageEqual(v["ownerFile"] ?? NSNull(),storageIdentity(before)),try setupBytes(v)==bytes else{throw setupFailure("legacy-adoption-anchor")}
  var visible=stat();guard fstatat(root,legacyAnchorName,&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(before,visible),setupSame(before,try storageStatFD(fd)) else{throw setupFailure("legacy-adoption-stale")}
  return(v,NativeStorageLegacyFile(file:before,sha256:storageHash(bytes)))
 }
 private func storeLegacyAnchor(_ root:Int32,_ ticket:NativeMailStorageLegacyTicket,_ portfolio:SetupLegacyPortfolio)throws{
  let fd=openat(root,legacyAnchorName,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600);guard fd>=0 else{throw setupFailure("legacy-adoption-race")};defer{close(fd)}
  let value:[String:Any]=["version":1,"purpose":legacyPurpose+"-anchor","id":ticket.retirementBinding,"port":port,"profilePath":profilePath,"portfolioDigest":portfolio.digest,"ownerFile":storageIdentity(try setupPrivateFile(fd))]
  try setupWrite(fd,try setupBytes(value));guard fsync(root)==0 else{throw setupFailure("legacy-adoption-unconfirmed")}
 }
 func prepareLegacyAdoption()throws->NativeMailStorageLegacyTicket{
  try beginClaim();defer{endClaim()};let support=try SetupSupport(supportPath);try current(support)
  guard try setupExistingRecord(support,recordName)==nil,try setupExistingRecord(support,legacyRecordName)==nil else{throw setupFailure("legacy-adoption-existing")}
  let portfolio=try SetupLegacyPortfolio(profilePath,support,components,testOnly),ticket=NativeMailStorageLegacyTicket(epoch:epoch,created:nowNs(),support:support,portfolio:portfolio)
  state.lock();defer{state.unlock()};guard !retired else{throw setupFailure("setup-retired")};legacyOffered?.support=nil;legacyOffered?.portfolio=nil;legacyOffered=ticket;return ticket
 }
 func cancelLegacyAdoption(_ ticket:NativeMailStorageLegacyTicket){state.lock();defer{state.unlock()};if legacyOffered === ticket{legacyOffered=nil;ticket.support=nil;ticket.portfolio=nil}}
 func commitLegacyAdoption(_ ticket:NativeMailStorageLegacyTicket,drained:NativeStorageLegacyDrain)throws->NativeMailStorageCoordinator{
  try beginClaim();defer{endClaim()}
  state.lock();let now=nowNs();guard legacyOffered === ticket,ticket.epoch==epoch,now>=ticket.created,now-ticket.created<=120_000_000_000,let support=ticket.support,let portfolio=ticket.portfolio else{state.unlock();throw setupFailure("legacy-adoption-ticket")};legacyOffered=nil;ticket.support=nil;ticket.portfolio=nil;state.unlock()
  try drained.consume(offer:ticket.retirementBinding)
  try current(support);try portfolio.current(profilePath,support,components,additions:[])
  guard try setupExistingRecord(support,recordName)==nil,try setupExistingRecord(support,legacyRecordName)==nil else{throw setupFailure("legacy-adoption-race")}
  let lock=try SetupLock(support);try current(support,lock);try portfolio.current(profilePath,support,components,additions:[])
  checkpoint("legacy-before-intent");try current(support,lock)
  state.lock();let stopped=retired;state.unlock();guard !stopped else{throw setupFailure("setup-retired")}
  try portfolio.current(profilePath,support,components,additions:[])
  var body:[String:Any]=["version":1,"purpose":legacyPurpose,"id":ticket.retirementBinding,"phase":"pending","port":port,"supportChain":support.chain,"profilePath":profilePath,"rootFile":storageIdentity(portfolio.root),"portfolio":portfolio.manifest,"portfolioDigest":portfolio.digest,"profileIdentity":NSNull()]
  var record=try setupStore(support,legacyRecordName,body,previous:nil);checkpoint("legacy-after-intent");try current(support,lock);try record.current(support);try portfolio.current(profilePath,support,components,additions:[])
  try storeLegacyAnchor(portfolio.rootFD,ticket,portfolio);checkpoint("legacy-after-anchor");try current(support,lock);try record.current(support);try portfolio.current(profilePath,support,components,additions:[legacyAnchorName])
  let anchor=try legacyAnchor(portfolio.rootFD)
  var files=portfolio.files.mapValues{NativeStorageLegacyFile(file:$0.file,sha256:$0.sha256)};files[legacyAnchorName]=anchor.file
  checkpoint("legacy-before-owner");try current(support,lock);try record.current(support)
  let owner=try kernel(.legacyAdoption(files:files,root:storageIdentity(portfolio.root))),proof=try owner.handle(["id":UUID().uuidString,"command":"owner-proof"])
  checkpoint("legacy-after-owner");try current(support,lock);try record.current(support);try portfolio.current(profilePath,support,components,additions:[legacyAnchorName,"joint-coordinator.lock","storage-owner-v1.json"])
  body["phase"]="completed";body["profileIdentity"]=proof["profileIdentity"];record=try setupStore(support,legacyRecordName,body,previous:record)
  checkpoint("legacy-after-completed");try current(support,lock);try record.current(support);try portfolio.current(profilePath,support,components,additions:[legacyAnchorName,"joint-coordinator.lock","storage-owner-v1.json"])
  state.lock();let cancelled=retired;state.unlock();guard !cancelled else{throw setupFailure("setup-completed-no-session")};return owner
 }
 private func openLegacyExisting(_ support:SetupSupport,_ scan:SetupScan)throws->NativeMailStorageCoordinator{
  guard let record=try legacyRecord(support) else{throw setupFailure("legacy-adoption-required")}
  guard record.value["phase"] as? String=="completed",storageHex(record.value["profileIdentity"]),storageEqual(record.value["rootFile"] ?? NSNull(),scan.existing.last ?? [:]) else{throw setupFailure("legacy-adoption-unconfirmed")}
  let lock=try SetupLock(support,existingOnly:true);try current(support,lock)
  let latest=try setupScan(support,components);guard latest.missing==scan.missing,storageEqual(latest.existing,scan.existing) else{throw setupFailure("legacy-adoption-stale")}
  let root=open(profilePath,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard root>=0 else{throw setupFailure("legacy-adoption-stale")};defer{close(root)}
  let anchor=try legacyAnchor(root);guard anchor.value["id"] as? String==record.value["id"] as? String,anchor.value["portfolioDigest"] as? String==record.value["portfolioDigest"] as? String else{throw setupFailure("legacy-adoption-anchor")}
  guard try setupAnchor(root,port,profilePath,testOnly)==nil else{throw setupFailure("legacy-adoption-conflict")}
  let fd=openat(root,"storage-owner-v1.json",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);guard fd>=0 else{throw setupFailure("setup-owner-stale")};defer{close(fd)}
  let before=try setupPrivateFile(fd);guard before.st_size>0,before.st_size<=16384 else{throw setupFailure("setup-owner-stale")};let bytes=try setupRead(fd,16384);var visible=stat()
  guard fstatat(root,"storage-owner-v1.json",&visible,AT_SYMLINK_NOFOLLOW)==0,setupSame(before,visible),setupSame(before,try storageStatFD(fd)) else{throw setupFailure("setup-owner-stale")}
  checkpoint("legacy-open-before-owner");try current(support,lock);try record.current(support)
  let owner=try kernel(.checkedExisting(file:before,sha256:storageHash(bytes))),proof=try owner.handle(["id":UUID().uuidString,"command":"owner-proof"])
  guard proof["profileIdentity"] as? String==record.value["profileIdentity"] as? String else{throw setupFailure("setup-owner-stale")};try record.current(support);try current(support,lock)
  state.lock();let stopped=retired;state.unlock();guard !stopped else{throw setupFailure("setup-retired")};return owner
 }
}

#if STORAGE_FIRSTCONTAINER_TEST
func setupValidateTestSupport(_ support:String)throws{
 let suffix="/Library/Application Support";guard support.hasSuffix(suffix) else{throw setupFailure("test-only")};let anchor=String(support.dropLast(suffix.count)),physical=try storageCanonicalPath(anchor),temp=try storageCanonicalPath(NSTemporaryDirectory())
 guard physical==anchor,anchor.hasPrefix(temp+"/"),URL(fileURLWithPath:anchor).lastPathComponent.hasPrefix("mail-storage-firstcontainer-"),try Data(contentsOf:URL(fileURLWithPath:anchor+"/.storage-firstcontainer-test"))==Data("NJP1 FIRSTCONTAINER TEST ONLY\n".utf8) else{throw setupFailure("test-only")}
}
#endif
