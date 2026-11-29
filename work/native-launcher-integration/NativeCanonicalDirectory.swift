import Foundation
import Darwin

enum NativeCanonicalDirectory {
 static func resolve(_ url:URL)->URL?{
  guard url.isFileURL,let pointer=realpath(url.path,nil) else{return nil}
  let path=String(cString:pointer);free(pointer)
  let result=URL(fileURLWithPath:path,isDirectory:true)
  var info=stat()
  guard result.path==path,lstat(path,&info)==0,info.st_mode&S_IFMT==S_IFDIR else{return nil}
  return result
 }
}
