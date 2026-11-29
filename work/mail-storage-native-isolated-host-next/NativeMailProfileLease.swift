import Foundation
import Darwin

// A persistent isolated WK store requires an exclusive native lifetime. This
// lease is never inferred from a browser heartbeat, Web Lock or census.
// The caller supplies its already admitted fixed private directory, never page
// data. Creating an actual store/view remains the separate WK host's task.
enum NativeMailProfileFailure: Error { case unavailable, busy, corrupt }
final class NativeMailProfileLease {
 let identifier: UUID
 private let directoryFD: Int32
 private let lockFD: Int32
 private let path: String
 private let lockIdentity: stat
 private let directoryIdentity: stat
 private let profileIdentity: stat
 private let stateLock = NSLock()
 private var closed = false
 private var documentClaimed = false

 init(directory: URL) throws {
  guard directory.isFileURL, directory.path.hasPrefix("/"), !directory.path.utf8.contains(0) else {throw NativeMailProfileFailure.unavailable}
  path=directory.path
  guard let resolved=realpath(path,nil) else{throw NativeMailProfileFailure.unavailable}
  let canonical=String(cString:resolved);free(resolved)
  guard canonical==path else{throw NativeMailProfileFailure.unavailable}
  let d=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
  guard d>=0 else {throw NativeMailProfileFailure.unavailable}
  var ds=stat()
  guard fstat(d,&ds)==0,ds.st_mode&S_IFMT==S_IFDIR,ds.st_uid==getuid(),ds.st_mode&0o077==0 else{close(d);throw NativeMailProfileFailure.unavailable}
  let l=openat(d,"native-instance.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0o600)
  guard l>=0 else{close(d);throw NativeMailProfileFailure.unavailable}
  var ls=stat()
  guard fstat(l,&ls)==0,ls.st_mode&S_IFMT==S_IFREG,ls.st_uid==getuid(),ls.st_nlink==1,ls.st_mode&0o077==0 else{close(l);close(d);throw NativeMailProfileFailure.unavailable}
  guard flock(l,LOCK_EX|LOCK_NB)==0 else{close(l);close(d);throw NativeMailProfileFailure.busy}
  do{
   let file="isolated-wk-profile-v1.uuid"
   var f=openat(d,file,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
   if f<0 {
    guard errno==ENOENT else{throw NativeMailProfileFailure.unavailable}
    let created=openat(d,file,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
    guard created>=0 else{throw NativeMailProfileFailure.unavailable}
    // A failed or torn creation deliberately remains corrupt: never silently
    // replace a profile UUID, losing the old store or its persistent epochs.
    let bytes=Array((UUID().uuidString.lowercased()+"\n").utf8)
    var offset=0
    while offset<bytes.count {
     let n=bytes.withUnsafeBytes{Darwin.write(created,$0.baseAddress!.advanced(by:offset),bytes.count-offset)}
     if n<0 && errno==EINTR{continue}
     if n<=0{close(created);throw NativeMailProfileFailure.unavailable};offset+=n
    }
    let synced=fsync(created)==0;close(created)
    guard synced,fsync(d)==0 else{throw NativeMailProfileFailure.unavailable}
    f=openat(d,file,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
   }
   guard f>=0 else{throw NativeMailProfileFailure.unavailable}
   defer{close(f)}
   var before=stat(),after=stat(),named=stat()
   guard fstat(f,&before)==0,before.st_mode&S_IFMT==S_IFREG,before.st_uid==getuid(),before.st_nlink==1,before.st_mode&0o077==0,before.st_size==37 else{throw NativeMailProfileFailure.corrupt}
   var bytes=[UInt8](repeating:0,count:38),total=0
   while total<bytes.count{
    let remaining=bytes.count-total
    let n=bytes.withUnsafeMutableBytes{Darwin.read(f,$0.baseAddress!.advanced(by:total),remaining)}
    if n<0 && errno==EINTR{continue};if n<0{throw NativeMailProfileFailure.unavailable};if n==0{break};total+=n
   }
   guard total==37,bytes[36]==10,let text=String(bytes:bytes.prefix(36),encoding:.utf8),let id=UUID(uuidString:text),id.uuidString.lowercased()==text,
         fstat(f,&after)==0,fstatat(d,file,&named,AT_SYMLINK_NOFOLLOW)==0,
         Self.same(before,after),Self.same(before,named) else{throw NativeMailProfileFailure.corrupt}
   identifier=id;directoryFD=d;lockFD=l;directoryIdentity=ds;lockIdentity=ls;profileIdentity=after
  }catch{_ = flock(l,LOCK_UN);close(l);close(d);throw error}
  guard isLive else{retire();throw NativeMailProfileFailure.unavailable}
 }

 private static func same(_ a:stat,_ b:stat)->Bool{
  a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_nlink==b.st_nlink && a.st_size==b.st_size && a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec
 }
 var isLive:Bool{
  stateLock.lock();defer{stateLock.unlock()};guard !closed else{return false}
  var d=stat(),l=stat(),named=stat(),profile=stat()
  // No rewriting/unlinking the lock on close: other processes must contend on
  // the very same inode, never a newly created replacement lock file.
  return fstat(directoryFD,&d)==0 && lstat(path,&named)==0 && d.st_dev==directoryIdentity.st_dev && d.st_ino==directoryIdentity.st_ino && named.st_dev==d.st_dev && named.st_ino==d.st_ino && d.st_uid==getuid() && d.st_mode&0o077==0 &&
   fstat(lockFD,&l)==0 && fstatat(directoryFD,"native-instance.lock",&named,AT_SYMLINK_NOFOLLOW)==0 && Self.same(lockIdentity,l) && Self.same(l,named) && fstatat(directoryFD,"isolated-wk-profile-v1.uuid",&profile,AT_SYMLINK_NOFOLLOW)==0 && Self.same(profileIdentity,profile)
 }
 // The same lease object cannot create a second WK view. It is deliberately
 // single use, including a failed document start; recovery gets a fresh lease.
 func claimSingleDocument()->Bool{stateLock.lock();defer{stateLock.unlock()};guard !closed,!documentClaimed else{return false};documentClaimed=true;return true}
 func retire(){stateLock.lock();defer{stateLock.unlock()};if !closed{closed=true;_ = flock(lockFD,LOCK_UN);close(lockFD);close(directoryFD)}}
 deinit{retire()}
}
