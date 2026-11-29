import Foundation
import Dispatch

enum OwnSpawnError: Error { case mainThread, cancelled, admission, contentionTimeout }

// Cooperating project-owned native spawn paths, not a framework/HostSeal.
final class OwnSpawnCoordinator {
    static let shared = OwnSpawnCoordinator()
    private let lock = NSRecursiveLock()
    private init() {}

    // Only local FD syscalls, marking/duplication and error cleanup belong here.
    func withDescriptorPreparation<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock(); defer { lock.unlock() }
        return try body()
    }

    // Deadline bounds contention waiting, not an external FS/RPC validator.
    // Validation never owns this lock, and no validated result survives waiting.
    func withValidatedSpawn<T>(waitDeadline: DispatchTime,
        cancelled: () -> Bool, validate: () throws -> Bool,
        body: () throws -> T) throws -> T {
        guard !Thread.isMainThread else { throw OwnSpawnError.mainThread }
        while true {
            guard !cancelled() else { throw OwnSpawnError.cancelled }
            guard DispatchTime.now().uptimeNanoseconds < waitDeadline.uptimeNanoseconds else { throw OwnSpawnError.contentionTimeout }
            guard try validate() else { throw OwnSpawnError.admission }
            guard !cancelled() else { throw OwnSpawnError.cancelled }
            guard DispatchTime.now().uptimeNanoseconds < waitDeadline.uptimeNanoseconds else { throw OwnSpawnError.contentionTimeout }
            if lock.try() {
                defer { lock.unlock() }
                return try body()
            }
            // No shared/class lock is acquired here. Existing caller class lock
            // may remain held, but the global coordinator never waits for it.
            Thread.sleep(forTimeInterval: 0.002)
        }
    }
}
