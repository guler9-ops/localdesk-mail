import Foundation

// Native-only permit for one serialized, already accepted transaction. Normal
// retirement rejects future work but does not invent a lost lease after rename.
// The resource admission closure must independently remain true; it must not be
// replaced with Node state or the ordinary Host !retired predicate.
final class NativeStorageWorkscope {
 private let lock=NSLock()
 private var retired=false,active=false
 private let admitted:()->Bool
 init(admitted:@escaping()->Bool){self.admitted=admitted}
 func begin()->Bool{
  lock.lock();guard !retired,!active else{lock.unlock();return false};active=true;lock.unlock()
  guard admitted() else{retire();end();return false};return true
 }
 var current:Bool{lock.lock();let accepted=active;lock.unlock();return accepted && admitted()}
 var isRetired:Bool{lock.lock();defer{lock.unlock()};return retired}
 var isDrained:Bool{lock.lock();defer{lock.unlock()};return retired && !active}
 func end(){lock.lock();active=false;lock.unlock()}
 func retire(){lock.lock();retired=true;lock.unlock()}
}
