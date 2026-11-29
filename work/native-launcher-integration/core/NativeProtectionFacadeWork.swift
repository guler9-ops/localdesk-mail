import Foundation

// Work accounting only. These tickets never authorize storage, IPC, crypto or a
// provider operation, and carry no source/pin/key identity.
final class NativeProtectionFacadeWork:@unchecked Sendable {
 private let lock=NSLock(),group=DispatchGroup();private var retired=false
 func begin()->NativeProtectionFacadeWorkTicket?{lock.lock();defer{lock.unlock()};guard !retired else{return nil};group.enter();return NativeProtectionFacadeWorkTicket(group:group)}
 func retire(){lock.lock();retired=true;lock.unlock()}
 @discardableResult func whenDrained(_ callback:@escaping @Sendable ()->Void)->Bool{lock.lock();let allowed=retired;lock.unlock();guard allowed else{return false};group.notify(queue:.global(qos:.utility),execute:callback);return true}
}
final class NativeProtectionFacadeWorkTicket:@unchecked Sendable {
 private let lock=NSLock(),group:DispatchGroup;private var done=false
 fileprivate init(group:DispatchGroup){self.group=group}
 func finish(){lock.lock();let release = !done;done=true;lock.unlock();if release{group.leave()}}
 // No deinit release: losing a live ticket must fail closed, not certify drain.
}
final class NativeProtectionFacadeLifetime:@unchecked Sendable {
 private let lock=NSLock();private var alive=true
 var current:Bool{lock.lock();defer{lock.unlock()};return alive}
 func retire(){lock.lock();alive=false;lock.unlock()}
}
// The real facade uses this before invoking any reentrant controller.begin or
// legacy method. A synchronous completion/cancel cannot start drain until that
// exact call returns and all of its queue submissions have occurred.
@MainActor final class NativeProtectionFacadeCallBoundary {
 private var depth=0,ending=false,fired=false;private let settled:()->Void
 init(settled:@escaping()->Void){self.settled=settled}
 func enter()->Bool{guard !ending else{return false};depth+=1;return true}
 func leave(){precondition(depth>0);depth-=1;check()}
 func end(){ending=true;check()}
 var ready:Bool{ending && depth==0}
 private func check(){if ending && depth==0 && !fired{fired=true;settled()}}
}
