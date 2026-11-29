// Read-only precondition only. No Owner class, secret read, mkdir or writes.
import Foundation
import CoreFoundation
import Darwin
private func inspectionAnchor(_ root:String,_ port:Int,_ testOnly:Bool)throws->[String:Any]?{
 let target:(Int32,[[String:Any]]);do{target=try parent(root)}catch let error as Failure where error.code=="parent-missing"{return nil};defer{close(target.0)}
 let row=try read(target.0,"storage-firstcontainer-v1.json",16384);if row["presence"] as? String=="absent"{return nil}
 guard let value=row["image"] as? [String:Any],let flags=row["flags"] as? NSNumber,flags.uint32Value==0,Set(value.keys)==Set(["version","purpose","id","port","profilePath","ownerFile"]),let version=value["version"] as? NSNumber,CFGetTypeID(version) != CFBooleanGetTypeID(),version.doubleValue==1,let number=value["port"] as? NSNumber,CFGetTypeID(number) != CFBooleanGetTypeID(),number.doubleValue==Double(port),value["profilePath"] as? String==root,value["purpose"] as? String==(testOnly ? "outlook-storage-firstcontainer-anchor-test":"outlook-local-storage-firstcontainer-anchor"),let id=value["id"] as? String,id.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil,equal(value["ownerFile"] ?? NSNull(),row["file"] ?? NSNull()),digest(try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.withoutEscapingSlashes]))==row["hash"] as? String else{throw Failure("setup-anchor")}
 return value
}
func inspectFirstContainer(_ root:String,_ port:Int,testOnly:Bool=false)throws{
 if try inspectLegacyAdoption(root,port,testOnly){return}
 let suffix="/Outlook Lokal/Fastmail Submission/"+String(port);guard (1024...65535).contains(port),root.hasSuffix(suffix) else{throw Failure("setup-profile")}
 let support=String(root.dropLast(suffix.count)),opened=try parent(support);defer{close(opened.0)}
 var supportStat=stat();guard fstat(opened.0,&supportStat)==0,supportStat.st_uid==getuid(),supportStat.st_mode & 0o022==0 else{throw Failure("setup-parent")}
 let name=".outlook-local-storage-firstcontainer-"+String(port)+".json",fd=openat(opened.0,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
 if fd<0{if errno==ENOENT{guard try inspectionAnchor(root,port,testOnly)==nil else{throw Failure("setup-record-missing")};return};throw Failure("setup-record")};defer{close(fd)}
 var before=stat();guard fstat(fd,&before)==0,before.st_mode & S_IFMT==S_IFREG,before.st_uid==getuid(),before.st_mode & 0o7777==0o600,before.st_nlink==1,before.st_flags==0,before.st_size>0,before.st_size<=65536 else{throw Failure("setup-record")}
 var data=Data(),buffer=[UInt8](repeating:0,count:4096);while true{let n=Darwin.read(fd,&buffer,buffer.count);if n==0{break};guard n>0,data.count+n<=65536 else{throw Failure("setup-record")};data.append(buffer,count:n)}
 guard let text=String(data:data,encoding:.utf8),!text.hasPrefix("\u{feff}"),let value=try JSONSerialization.jsonObject(with:data) as? [String:Any],try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys,.withoutEscapingSlashes])==data else{throw Failure("setup-record")}
 func integer(_ value:Any?)->Int?{guard let n=value as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID(),n.doubleValue.isFinite,n.doubleValue.rounded()==n.doubleValue,abs(n.doubleValue)<9007199254740991 else{return nil};return n.intValue}
 let keys=Set(["version","purpose","id","phase","port","supportChain","profilePath","expected","created","profileIdentity","rootFile","ownerFile"])
 guard Set(value.keys)==keys,integer(value["version"])==1,integer(value["port"])==port,value["purpose"] as? String==(testOnly ? "outlook-storage-firstcontainer-test":"outlook-local-storage-firstcontainer"),value["profilePath"] as? String==root,equal(value["ownerFile"] ?? NSNull(),info(before)),equal(value["supportChain"] ?? NSNull(),opened.1),let id=value["id"] as? String,id.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil else{throw Failure("setup-record")}
 guard value["phase"] as? String=="completed",let identity=value["profileIdentity"] as? String,identity.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil else{throw Failure("setup-unconfirmed")}
 guard let anchor=try inspectionAnchor(root,port,testOnly),anchor["id"] as? String==id else{throw Failure("setup-anchor")}
 let target=try parent(root);defer{close(target.0)};var targetStat=stat();guard fstat(target.0,&targetStat)==0,targetStat.st_uid==getuid(),targetStat.st_mode & 0o7777==0o700,equal(value["rootFile"] ?? NSNull(),info(targetStat)) else{throw Failure("setup-restore")}
 let owner=openat(target.0,"storage-owner-v1.json",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);guard owner>=0 else{throw Failure("setup-owner-stale")};defer{close(owner)};var ownerStat=stat();guard fstat(owner,&ownerStat)==0,ownerStat.st_mode & S_IFMT==S_IFREG,ownerStat.st_uid==getuid(),ownerStat.st_mode & 0o7777==0o600,ownerStat.st_nlink==1,ownerStat.st_flags==0,ownerStat.st_size>0,ownerStat.st_size<=16384 else{throw Failure("setup-owner-stale")}
 var after=stat(),visible=stat();guard fstat(fd,&after)==0,fstatat(opened.0,name,&visible,AT_SYMLINK_NOFOLLOW)==0,sameSnapshot(before,after),sameSnapshot(before,visible) else{throw Failure("setup-record-stale")}
 let again=try parent(support);defer{close(again.0)};let targetAgain=try parent(root);defer{close(targetAgain.0)};guard equal(opened.1,again.1),equal(target.1,targetAgain.1) else{throw Failure("setup-parent-stale")}
}

// Separate source-forward of the three-source readonly role. This recognizes
// adoption metadata before any legacy fallback; it never issues an owner grant.
private final class LegacyInspectionRecord{
 let fd:Int32,file:stat,row:[String:Any],name:String
 init?(_ directory:Int32,_ name:String,_ limit:Int)throws{
  let handle=openat(directory,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
  if handle<0{if errno==ENOENT{return nil};throw Failure("legacy-adoption-record")}
  var kept=false;defer{if !kept{close(handle)}};var before=stat()
  guard fstat(handle,&before)==0 else{throw Failure("legacy-adoption-record")}
  let value=try read(directory,name,limit)
  guard equal(value["file"] ?? NSNull(),info(before)) else{throw Failure("legacy-adoption-stale")}
  fd=handle;file=before;row=value;self.name=name;kept=true;try current(directory)
 }
 func current(_ directory:Int32)throws{var after=stat(),visible=stat();guard fstat(fd,&after)==0,fstatat(directory,name,&visible,AT_SYMLINK_NOFOLLOW)==0,sameSnapshot(file,after),sameSnapshot(file,visible) else{throw Failure("legacy-adoption-stale")}}
 deinit{close(fd)}
}
private func inspectLegacyAdoption(_ root:String,_ port:Int,_ testOnly:Bool)throws->Bool{
 let suffix="/Outlook Lokal/Fastmail Submission/"+String(port);guard (1024...65535).contains(port),root.hasSuffix(suffix) else{throw Failure("setup-profile")}
 let support=String(root.dropLast(suffix.count)),opened=try parent(support);defer{close(opened.0)}
 var supportStat=stat();guard fstat(opened.0,&supportStat)==0,supportStat.st_uid==getuid(),supportStat.st_mode & 0o022==0 else{throw Failure("setup-parent")}
 let name=".outlook-local-storage-legacy-adoption-"+String(port)+".json",receipt=try LegacyInspectionRecord(opened.0,name,65536),row=receipt?.row ?? ["presence":"absent"]
 let target:(Int32,[[String:Any]])?;do{target=try parent(root)}catch let error as Failure where error.code=="parent-missing"{target=nil}
 defer{if let target=target{close(target.0)}}
 let anchorPin=try target.flatMap{try LegacyInspectionRecord($0.0,"storage-legacy-adoption-v1.json",16384)},anchor=anchorPin?.row
 if row["presence"] as? String=="absent"{
  guard anchor?["presence"] as? String != "present" else{throw Failure("legacy-adoption-record-missing")}
  if let target=target{var owner=stat();if fstatat(target.0,"storage-owner-v1.json",&owner,AT_SYMLINK_NOFOLLOW)==0{var receipt=stat();if fstatat(opened.0,".outlook-local-storage-firstcontainer-"+String(port)+".json",&receipt,AT_SYMLINK_NOFOLLOW)<0{guard errno==ENOENT else{throw Failure("legacy-owner-unconfirmed")};var originalAnchor=stat();if fstatat(target.0,"storage-firstcontainer-v1.json",&originalAnchor,AT_SYMLINK_NOFOLLOW)==0{return false};throw Failure("legacy-owner-unconfirmed")}}else{guard errno==ENOENT else{throw Failure("legacy-owner-unconfirmed")}}}
  return false
 }
 func integer(_ x:Any?)->Int?{guard let n=x as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID(),n.doubleValue.isFinite,n.doubleValue.rounded()==n.doubleValue,abs(n.doubleValue)<=9007199254740991 else{return nil};return n.intValue}
 func hex(_ x:Any?)->Bool{guard let s=x as? String else{return false};return s.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil}
 func canonical(_ x:[String:Any])throws->String{digest(try JSONSerialization.data(withJSONObject:x,options:[.sortedKeys,.withoutEscapingSlashes]))}
 let purpose=testOnly ? "outlook-storage-legacy-adoption-test":"outlook-local-storage-legacy-adoption"
 guard let v=row["image"] as? [String:Any],integer(row["flags"])==0,Set(v.keys)==Set(["version","purpose","id","phase","port","supportChain","profilePath","rootFile","portfolio","portfolioDigest","profileIdentity","ownerFile"]),integer(v["version"])==1,v["purpose"] as? String==purpose,hex(v["id"]),integer(v["port"])==port,v["profilePath"] as? String==root,equal(v["supportChain"] ?? NSNull(),opened.1),equal(v["ownerFile"] ?? NSNull(),row["file"] ?? NSNull()),try canonical(v)==row["hash"] as? String,let files=v["portfolio"] as? [[String:Any]],files.count<=3,hex(v["portfolioDigest"]),try canonical(["files":files])==v["portfolioDigest"] as? String else{throw Failure("legacy-adoption-record")}
 var names=Set<String>()
 for f in files{guard Set(f.keys)==Set(["name","file","sha256"]),let n=f["name"] as? String,["journal-v1.json","folder-intents-v1.json","transfer-intents-v1.json"].contains(n),names.insert(n).inserted,hex(f["sha256"]),let file=f["file"] as? [String:Any],Set(file.keys)==Set(["identity","mode","uid","gid","links","flags","size","mtime","ctime"]),let identity=file["identity"] as? [String:Any],Set(identity.keys)==Set(["device","inode","uid","mode"]),integer(file["uid"])==Int(getuid()),integer(file["links"])==1,integer(file["flags"])==0 else{throw Failure("legacy-adoption-record")}}
 guard v["phase"] as? String=="completed",hex(v["profileIdentity"]) else{throw Failure("legacy-adoption-unconfirmed")}
 guard let target=target,let anchor=anchor,let a=anchor["image"] as? [String:Any],integer(anchor["flags"])==0,Set(a.keys)==Set(["version","purpose","id","port","profilePath","portfolioDigest","ownerFile"]),integer(a["version"])==1,a["purpose"] as? String==purpose+"-anchor",a["id"] as? String==v["id"] as? String,integer(a["port"])==port,a["profilePath"] as? String==root,a["portfolioDigest"] as? String==v["portfolioDigest"] as? String,equal(a["ownerFile"] ?? NSNull(),anchor["file"] ?? NSNull()),try canonical(a)==anchor["hash"] as? String else{throw Failure("legacy-adoption-anchor")}
 var conflict=stat();guard fstatat(opened.0,".outlook-local-storage-firstcontainer-"+String(port)+".json",&conflict,AT_SYMLINK_NOFOLLOW)<0,errno==ENOENT,fstatat(target.0,"storage-firstcontainer-v1.json",&conflict,AT_SYMLINK_NOFOLLOW)<0,errno==ENOENT else{throw Failure("legacy-adoption-conflict")}
 var rootStat=stat();guard fstat(target.0,&rootStat)==0,rootStat.st_uid==getuid(),rootStat.st_mode & 0o7777==0o700,equal(v["rootFile"] ?? NSNull(),info(rootStat)) else{throw Failure("legacy-adoption-restore")}
 let owner=openat(target.0,"storage-owner-v1.json",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);guard owner>=0 else{throw Failure("legacy-adoption-owner")};defer{close(owner)}
 var ownerStat=stat(),visible=stat();guard fstat(owner,&ownerStat)==0,ownerStat.st_mode & S_IFMT==S_IFREG,ownerStat.st_uid==getuid(),ownerStat.st_mode & 0o7777==0o600,ownerStat.st_nlink==1,ownerStat.st_flags==0,ownerStat.st_size>0,ownerStat.st_size<=16384,fstatat(target.0,"storage-owner-v1.json",&visible,AT_SYMLINK_NOFOLLOW)==0,sameSnapshot(ownerStat,visible) else{throw Failure("legacy-adoption-owner")}
 let again=try parent(support);defer{close(again.0)};let rootAgain=try parent(root);defer{close(rootAgain.0)}
 try receipt?.current(again.0);try anchorPin?.current(rootAgain.0)
 guard equal(opened.1,again.1),equal(target.1,rootAgain.1),fstatat(rootAgain.0,"storage-owner-v1.json",&visible,AT_SYMLINK_NOFOLLOW)==0,sameSnapshot(ownerStat,visible) else{throw Failure("legacy-adoption-stale")}
 return true
}
#if STORAGE_FIRSTCONTAINER_TEST
func inspectionTestSupport(_ support:String)throws{
 let suffix="/Library/Application Support";guard support.hasSuffix(suffix),let anchor=realpath(String(support.dropLast(suffix.count)),nil),let temp=realpath(NSTemporaryDirectory(),nil) else{throw Failure("test-only")};defer{free(anchor);free(temp)}
 let physical=String(cString:anchor),requested=String(support.dropLast(suffix.count));guard physical==requested,physical.hasPrefix(String(cString:temp)+"/"),URL(fileURLWithPath:physical).lastPathComponent.hasPrefix("mail-storage-firstcontainer-"),try Data(contentsOf:URL(fileURLWithPath:physical+"/.storage-firstcontainer-test"))==Data("NJP1 FIRSTCONTAINER TEST ONLY\n".utf8) else{throw Failure("test-only")}
}
#endif
