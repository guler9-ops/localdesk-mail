// Fixed read-only executable role. Never constructs a storage owner or writes.
import Foundation
import Darwin

func storageInspectionRoot(port:String)throws->String{
 guard let value=Int(port),(1024...65535).contains(value),String(value)==port else{throw Failure("port")}
 var record=passwd(),result:UnsafeMutablePointer<passwd>?;var buffer=[CChar](repeating:0,count:65536)
 guard getpwuid_r(getuid(),&record,&buffer,buffer.count,&result)==0,result != nil,record.pw_uid==getuid(),let dir=record.pw_dir,let home=String(validatingUTF8:dir),home.hasPrefix("/"),!home.contains("\0"),!home.contains("\r"),!home.contains("\n"),home.utf8.count<=4096 else{throw Failure("profile")}
 return home+"/Library/Application Support/Outlook Lokal/Fastmail Submission/"+port
}
func inspectFixedStorage(_ root:String,firstContainerPort:Int?=nil,firstContainerTest:Bool=false)throws->[String:Any]{
 if let port=firstContainerPort{try inspectFirstContainer(root,port,testOnly:firstContainerTest)}
 var rows:[[String:Any]]=[],markers=[String:Any]()
 do{
  let opened=try parent(root);defer{close(opened.0)};var rootStat=stat()
  guard fstat(opened.0,&rootStat)==0,rootStat.st_uid==getuid(),rootStat.st_mode & 0o777==0o700 else{throw Failure("unsafe-parent")}
  var forbidden=[".harness-owner",".writer",".writer.lock"]
  #if !STORAGE_INSPECTOR_TEST && !STORAGE_FIRSTCONTAINER_TEST
  forbidden.append(".storage-kernel-test")
  #endif
  for name in forbidden{var existing=stat();if fstatat(opened.0,name,&existing,AT_SYMLINK_NOFOLLOW)==0{throw Failure("legacy-owner")};guard errno==ENOENT else{throw Failure("metadata")}}
  for (role,name) in [("folders","folder-intents-v1.json"),("transfers","transfer-intents-v1.json")]{var row=try read(opened.0,name,500000);row["role"]=role;row["parentChain"]=opened.1;rows.append(row)}
  if let a=rows[0]["file"],let b=rows[1]["file"],equal(a,b){throw Failure("source-alias")}
  for name in ["joint-transition-intent-v3.json","joint-forward-v3.json","folder-transition-intent.json","folder-forward-v2.json"]{markers[name]=try read(opened.0,name,2000000)}
  let again=try parent(root);defer{close(again.0)};guard equal(opened.1,again.1) else{throw Failure("source-stale")}
 }catch let error as Failure where error.code=="parent-missing"{
  rows=["folders","transfers"].map{["role":$0,"presence":"parent-missing"]};markers=["parentMissing":true]
 }
 return ["ok":true,"root":root,"sourceNames":["folders":"folder-intents-v1.json","transfers":"transfer-intents-v1.json"],"sources":rows,"markers":markers]
}
@main struct StorageInspectorMain{
 static func main(){
  do{
   let args=Array(CommandLine.arguments.dropFirst());let root:String,firstPort:Int?,firstTest:Bool
   #if STORAGE_FIRSTCONTAINER_TEST
   guard args.count==3,args[0]=="--private-firstcontainer",let port=Int(args[2]),(1024...65535).contains(port),String(port)==args[2] else{throw Failure("test-only")};try inspectionTestSupport(args[1]);root=args[1]+"/Outlook Lokal/Fastmail Submission/"+String(port);firstPort=port;firstTest=true
   #else
   #if STORAGE_INSPECTOR_TEST
   if args.count==2,args[0]=="--private-root"{
    let requested=args[1];guard let physical=realpath(requested,nil),let temp=realpath(NSTemporaryDirectory(),nil) else{throw Failure("test-only")};defer{free(physical);free(temp)}
    root=String(cString:physical);guard root==requested,root.hasPrefix(String(cString:temp)+"/"),URL(fileURLWithPath:root).lastPathComponent.hasPrefix("mail-storage-kernel-"),try Data(contentsOf:URL(fileURLWithPath:root+"/.storage-kernel-test"))==Data("NJP1 KERNEL TEST ONLY\n".utf8) else{throw Failure("test-only")}
   }else{throw Failure("test-only")};firstPort=nil;firstTest=false
   #else
   guard args.count==1 else{throw Failure("request")};root=try storageInspectionRoot(port:args[0]);firstPort=Int(args[0]);firstTest=false
   #endif
   #endif
   let output=try bytes(inspectFixedStorage(root,firstContainerPort:firstPort,firstContainerTest:firstTest));guard output.count<=2200000 else{throw Failure("limit")};FileHandle.standardOutput.write(output)
  }catch let error as Failure{FileHandle.standardOutput.write((try? bytes(["ok":false,"error":error.code])) ?? Data());exit(2)}catch{FileHandle.standardOutput.write((try? bytes(["ok":false,"error":"inspection"])) ?? Data());exit(2)}
 }
}
