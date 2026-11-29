import Foundation

enum PrivateCryptoSlotError: Error { case busy, unavailable }

// Shared by the native broker's SCM1 and SCM2 callers. Capacity is not consent
// or account authority. No queue retains passwords while other jobs run.
final class PrivateCryptoSlotGate {
 static let shared = PrivateCryptoSlotGate()
 private let mutex = NSLock()
 private var active = 0
 private init() {}
 func withSlot<T>(current: () -> Bool, cancelled: () -> Bool, body: () throws -> T) throws -> T {
  guard !cancelled(), current() else { throw PrivateCryptoSlotError.unavailable }
  mutex.lock()
  guard active < 2 else { mutex.unlock(); throw PrivateCryptoSlotError.busy }
  active += 1
  mutex.unlock()
  defer { mutex.lock(); active -= 1; mutex.unlock() }
  // Callbacks stay outside the mutex. Recheck authority after admission.
  guard !cancelled(), current() else { throw PrivateCryptoSlotError.unavailable }
  let result = try body()
  guard !cancelled(), current() else { throw PrivateCryptoSlotError.unavailable }
  return result
 }
}
