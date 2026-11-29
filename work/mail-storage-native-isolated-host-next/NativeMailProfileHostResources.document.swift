import Foundation
import CryptoKit
import Darwin

enum NativeMailProfileHostResources {
 static func complete(_ spec:NativeIdentityLaunchSpecification)->Bool{
  guard spec.mailProfile,spec.storage,spec.signing,spec.protection,let buildId=spec.mailProfileBuildId,hex(buildId),
        ["Outlook-Native-MailProfile.mjs","NativeMailProfileBuild.mjs","NativeMailProfileDocument.mjs","NativeMailApiOwnerFDs.mjs","NativeMailApiBootstrap.mjs","NativeMailApiOwner.mjs","NativeMailApiControl.mjs","MailApiOwnerJournal.mjs","MailStorageAssetRoute.mjs","Outlook-Web-Demo.html","native/\(spec.architecture)/mail-api-owner-fd-seal.node"].allSatisfy({spec.files[$0] != nil}),
        let htmlHash=spec.files["Outlook-Web-Demo.html"],
        let build=read(spec,"NativeMailProfileBuild.mjs",limit:4096),
        let route=read(spec,"MailStorageAssetRoute.mjs",limit:256*1024) else{return false}
  // Independent compiled pins must cover every frontend module served by this
  // exact route. Matching an editable passive runtime manifest is insufficient.
  guard build.components(separatedBy:"export const nativeMailMainBuildId='").count==2,build.contains("export const nativeMailMainBuildId='\(buildId)';"),build.contains("export const nativeMailHtmlSHA256='\(htmlHash)';") else{return false}
  let prefix="const manifest=",suffix=";\nconst keys="
  guard route.components(separatedBy:prefix).count==2,let begin=route.range(of:prefix),let end=route.range(of:suffix,range:begin.upperBound..<route.endIndex),let bytes=String(route[begin.upperBound..<end.lowerBound]).data(using:.utf8),let manifest=(try? JSONSerialization.jsonObject(with:bytes)) as? [String:[String:Any]],manifest.count>=37,manifest.count<=128,
        ["MailStorageFrontEntry.mjs","MailStorageNativeHost.mjs","MailStoragePagePrelude.mjs","BrowserMailStorageConnection.mjs","MailStorageBrowserBootstrap.mjs","mail-idb-repository/OriginSourceLease.mjs","mail-idb-repository/SourceLeaseJournal.mjs","mail-idb-repository/MailRepository.mjs","mail-normal-async-drafts/NormalDraftDriver.mjs"].allSatisfy({manifest[$0] != nil}) else{return false}
  for(name,row)in manifest{
   let parts=name.split(separator:"/",omittingEmptySubsequences:false)
   guard !parts.isEmpty,parts.allSatisfy({!$0.isEmpty && $0 != "." && $0 != ".." && $0.utf8.allSatisfy{(48...57).contains($0)||(65...90).contains($0)||(97...122).contains($0)||[45,46,95].contains($0)}}),name.hasSuffix(".mjs"),Set(row.keys)==Set(["sha256","bytes"]),let hash=row["sha256"] as? String,hex(hash),spec.files["MailStorageRuntime/"+name]==hash else{return false}
  }
  return true
 }
 private static func hex(_ value:String)->Bool{value.utf8.count==64 && value.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)})}
 private static func read(_ spec:NativeIdentityLaunchSpecification,_ name:String,limit:Int)->String?{
  guard let expected=spec.files[name],hex(expected) else{return nil}
  let fd=open(spec.resources.appendingPathComponent(name).path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else{return nil};defer{close(fd)}
  var info=stat();guard fstat(fd,&info)==0,info.st_mode&S_IFMT==S_IFREG,info.st_size>0,info.st_size<=limit else{return nil}
  var data=Data(),bytes=[UInt8](repeating:0,count:8192)
  while true{let n=Darwin.read(fd,&bytes,bytes.count);if n<0{if errno==EINTR{continue};return nil};if n==0{break};data.append(contentsOf:bytes.prefix(n));guard data.count<=limit else{return nil}}
  guard data.count==info.st_size,SHA256.hash(data:data).map({String(format:"%02x",$0)}).joined()==expected else{return nil};return String(data:data,encoding:.utf8)
 }
}
