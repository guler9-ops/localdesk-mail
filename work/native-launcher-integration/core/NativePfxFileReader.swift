import Foundation
import Darwin

enum NativePfxFileError: Error {case unavailable,invalid,tooLarge,changed,io}
struct NativeChosenEncryptedPfx {
 let bytes:Data
 let displayName:String
 fileprivate init(bytes:Data,displayName:String){self.bytes=bytes;self.displayName=displayName}
}
// Native picker input only, never a URL accepted from an HTTP/renderer request.
// Stable file reads are not a human-gesture or ancestor-history attestation;
// the actual PFX and visible certificate selection are checked independently.
enum NativePfxFileReader {
 static let maximumBytes=1_048_576
 private static func same(_ a:stat,_ b:stat)->Bool {
  a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_size==b.st_size &&
  a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_gid==b.st_gid && a.st_nlink==b.st_nlink &&
  a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec &&
  a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec
 }
 static func read(_ url:URL,current:()->Bool)throws->NativeChosenEncryptedPfx {
  guard current() else{throw NativePfxFileError.unavailable}
  guard url.isFileURL,(url.host ?? "").isEmpty || url.host=="localhost",
        !url.path.isEmpty,!url.path.utf8.contains(0) else{throw NativePfxFileError.invalid}
  let fd=open(url.path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK)
  guard fd>=0 else{throw NativePfxFileError.io};defer{close(fd)}
  var original=stat()
  guard fstat(fd,&original)==0,(original.st_mode&S_IFMT)==S_IFREG,original.st_size>0 else{throw NativePfxFileError.invalid}
  guard original.st_size<=maximumBytes else{throw NativePfxFileError.tooLarge}
  guard current() else{throw NativePfxFileError.unavailable}
  var bytes=Data(),chunk=[UInt8](repeating:0,count:65536)
  while true {
   guard current() else{throw NativePfxFileError.unavailable}
   let n=Darwin.read(fd,&chunk,min(chunk.count,maximumBytes+1-bytes.count))
   if n<0 {if errno==EINTR {continue};throw NativePfxFileError.io}
   if n==0 {break}
   bytes.append(contentsOf:chunk.prefix(n))
   guard bytes.count<=maximumBytes else{throw NativePfxFileError.tooLarge}
  }
  var after=stat(),named=stat()
  guard fstat(fd,&after)==0,lstat(url.path,&named)==0,same(original,after),same(after,named),
        bytes.count==Int(original.st_size) else{throw NativePfxFileError.changed}
  guard current() else{throw NativePfxFileError.unavailable}
  let label=String(String.UnicodeScalarView(url.lastPathComponent.unicodeScalars.filter{!CharacterSet.controlCharacters.contains($0)})).prefix(200)
  return NativeChosenEncryptedPfx(bytes:bytes,displayName:label.isEmpty ? "Zertifikatdatei":String(label))
 }
}
