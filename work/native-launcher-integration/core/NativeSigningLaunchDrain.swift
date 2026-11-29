import Foundation

// The main owner enters this before submitting a backend launch. A late/uninstalled
// host therefore cannot vanish from the application quit barrier. This tracks work,
// not permission: it neither approves a signature nor constructs a signing offer.
final class NativeSigningLaunchDrain:@unchecked Sendable {
 private let lock=NSLock(),group:DispatchGroup
 private var observed=false,launchComplete=false,childDrained=false,done=false,invalid=false
 init(group:DispatchGroup){self.group=group;group.enter()}
 func observe(_ registration:(@escaping @Sendable ()->Void)->Void){
  lock.lock();guard !observed,!launchComplete else{invalid=true;lock.unlock();return};observed=true;lock.unlock()
  registration{[self] in lock.lock();childDrained=true;let release=finishLocked();lock.unlock();if release{group.leave()}}
 }
 func completeLaunch(){lock.lock();launchComplete=true;let release=finishLocked();lock.unlock();if release{group.leave()}}
 private func finishLocked()->Bool{guard !done,!invalid,launchComplete,(!observed || childDrained) else{return false};done=true;return true}
}
