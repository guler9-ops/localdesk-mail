import Foundation
import Darwin

// Native configured profile root only; no renderer/API pathname is accepted.
// The existing application-support base is canonicalized, and every new child
// is traversed through an owned nofollow directory descriptor.
enum NativePrivateIdentityDirectory {
 static func prepare(applicationSupport:URL,port:Int,current:()->Bool)throws->PrivateIdentityBlobStore{
  guard !Thread.isMainThread,applicationSupport.isFileURL,(1024...65535).contains(port),current() else{throw IdentityImportError.unavailable}
  let base=applicationSupport.resolvingSymlinksInPath()
  var directory=open(base.path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW)
  guard directory>=0 else{throw IdentityImportError.unavailable}
  defer{if directory>=0{close(directory)}}
  var support=stat()
  guard fstat(directory,&support)==0,support.st_mode&S_IFMT==S_IFDIR,
        support.st_uid==getuid()||support.st_uid==0,support.st_mode&0o022==0 else{throw IdentityImportError.unavailable}
  var path=base
  let components=["Outlook Lokal","Private Certificates",String(port)]
  for (index,name) in components.enumerated(){
   guard current() else{throw IdentityImportError.unavailable}
   if mkdirat(directory,name,0o700) != 0 && errno != EEXIST{throw IdentityImportError.unavailable}
   let next=openat(directory,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW)
   guard next>=0 else{throw IdentityImportError.unavailable}
   var info=stat()
   guard fstat(next,&info)==0,info.st_mode&S_IFMT==S_IFDIR,info.st_uid==getuid(),
         info.st_mode&0o022==0,index==0||info.st_mode&0o077==0 else{close(next);throw IdentityImportError.unavailable}
   close(directory);directory=next;path.appendPathComponent(name,isDirectory:true)
  }
  var owned=stat(),named=stat()
  guard current(),fstat(directory,&owned)==0,lstat(path.path,&named)==0,
        owned.st_dev==named.st_dev,owned.st_ino==named.st_ino,named.st_mode&S_IFMT==S_IFDIR else{throw IdentityImportError.unavailable}
  let store=try PrivateIdentityBlobStore(existingPrivateDirectory:path)
  guard try store.matchesDirectory(device:owned.st_dev,inode:owned.st_ino),current() else{throw IdentityImportError.unavailable}
  return store
 }
}
