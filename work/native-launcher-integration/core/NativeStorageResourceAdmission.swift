import Foundation
import Darwin

// Native-only resource identity earned by an actual compiled launch specification.
// Hash once between metadata snapshots; subsequent kernel checks compare that
// exact session's files/directories. No JSON/path/ENV boolean creates this value.
// This does not claim a global HostSeal or protection against a malicious peer
// with equivalent local privileges. Retire only after accepted storage drains.
final class NativeStorageResourceAdmission {
 private struct Identity {
  let path:String,value:stat,directory:Bool
 }
 private let lock=NSLock()
 private var revoked=false
 private let identities:[Identity]
 private init(_ identities:[Identity]){self.identities=identities}
 private static func same(_ a:stat,_ b:stat,directory:Bool)->Bool{
  guard a.st_dev==b.st_dev,a.st_ino==b.st_ino,a.st_mode==b.st_mode,
        a.st_uid==b.st_uid,a.st_gid==b.st_gid,a.st_flags==b.st_flags else{return false}
  if directory{return true}
  return a.st_nlink==b.st_nlink && a.st_size==b.st_size &&
   a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec &&
   a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec
 }
 private static func inspect(_ path:String,directory:Bool)->stat?{
  var result=stat()
  guard lstat(path,&result)==0,result.st_mode&S_IFMT==(directory ? S_IFDIR:S_IFREG),
        let resolved=realpath(path,nil) else{return nil}
  let actual=String(cString:resolved);free(resolved)
  return actual==path ? result:nil
 }
 static func prepare(specification:NativeIdentityLaunchSpecification,cancelled:()->Bool)throws->NativeStorageResourceAdmission{
  guard !Thread.isMainThread,!cancelled(),specification.storage else{throw NativeIdentityHostError.unavailable}
  var files=Set(specification.files.keys.map{specification.resources.appendingPathComponent($0).path})
  files.insert(specification.node)
  var paths=[String:Bool]()
  for file in files{
   paths[file]=false
   var parent=URL(fileURLWithPath:file).deletingLastPathComponent().path
   while true{
    guard paths[parent] != false else{throw NativeIdentityHostError.package}
    paths[parent]=true
    if parent=="/"{break}
    parent=URL(fileURLWithPath:parent).deletingLastPathComponent().path
   }
  }
  var snapshots=[Identity]()
  for (path,directory) in paths.sorted(by:{$0.key<$1.key}){
   guard !cancelled(),let value=inspect(path,directory:directory) else{throw NativeIdentityHostError.package}
   snapshots.append(Identity(path:path,value:value,directory:directory))
  }
  guard specification.admitted(current:{!cancelled()}) else{throw NativeIdentityHostError.package}
  let result=NativeStorageResourceAdmission(snapshots)
  guard !cancelled(),result.current else{throw NativeIdentityHostError.package}
  return result
 }
 var current:Bool{
  guard !Thread.isMainThread else{return false}
  lock.lock();let available = !revoked;lock.unlock()
  guard available else{return false}
  for row in identities{
   guard let actual=Self.inspect(row.path,directory:row.directory),Self.same(row.value,actual,directory:row.directory) else{retire();return false}
  }
  lock.lock();defer{lock.unlock()};return !revoked
 }
 func retire(){lock.lock();revoked=true;lock.unlock()}
}
