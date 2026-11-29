import Foundation

// Native UI generation only. Queries are local and never perform IPC; this
// lifetime can therefore cancel hash/launch work before a Host exists.
final class NativeLauncherOwnerLifetime:@unchecked Sendable {
 private let lock=NSLock()
 private var retired=false
 var current:Bool{lock.lock();defer{lock.unlock()};return !retired}
 func retire(){lock.lock();retired=true;lock.unlock()}
}
