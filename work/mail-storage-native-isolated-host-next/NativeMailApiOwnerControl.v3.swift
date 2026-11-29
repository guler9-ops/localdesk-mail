import Foundation
import CoreFoundation
import Dispatch
import Darwin

// Private metadata transport from the admitted native parent to its exact child.
// This does not establish a WK profile, validate a SourceBinding ACK or grant an
// external API action. Those remain separate caller/consumer prerequisites.
enum NativeMailApiControlFailure: Error { case unavailable, invalidRequest, frame, timeout, remote(String) }

final class NativeMailApiOwnerControl: @unchecked Sendable {
 private let process: NativeIdentityServerProcess
 private let input: FileHandle
 private let output: FileHandle
 private let queue = DispatchQueue(label: "outlook.native.mail-api-owner.control")
 private let lock = NSLock()
 private let timeoutNanoseconds: UInt64
 private let frameLimit = 256 * 1024
 private var retired = false
 private var buffer = Data()

 init(process: NativeIdentityServerProcess, timeoutSeconds: Double = 15) throws {
  guard timeoutSeconds.isFinite, timeoutSeconds >= 0.1, timeoutSeconds <= 60,
        let input = process.mailApiOwnerOutput, let output = process.mailApiOwnerInput else { throw NativeMailApiControlFailure.unavailable }
  self.process = process; self.input = input; self.output = output
  timeoutNanoseconds = UInt64(timeoutSeconds * 1_000_000_000)
  for (handle, mode) in [(input, O_RDONLY), (output, O_WRONLY)] {
   var info = stat(); let fd = handle.fileDescriptor; let flags = fcntl(fd, F_GETFL)
   guard fd >= 16, fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFIFO,
         flags >= 0, flags & O_ACCMODE == mode,
         fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw NativeMailApiControlFailure.unavailable }
  }
 }

 // No heartbeat/TTL inference. HUP/error on the real private pipe revokes the
 // transport even if the process-exit notification has not yet been delivered.
 var isLive: Bool {
  lock.lock(); defer { lock.unlock() }
  guard !retired, process.isRunning else { return false }
  var descriptors = [pollfd(fd: input.fileDescriptor, events: Int16(POLLIN), revents: 0),
                     pollfd(fd: output.fileDescriptor, events: Int16(POLLOUT), revents: 0)]
  let n = descriptors.withUnsafeMutableBufferPointer { poll($0.baseAddress, nfds_t($0.count), 0) }
  return n >= 0 && descriptors.allSatisfy { $0.revents & Int16(POLLHUP | POLLERR | POLLNVAL) == 0 }
 }

 func request(_ operation: String, args: [String: Any], completion: @escaping @Sendable (Result<[String: Any], Error>) -> Void) {
  queue.async { [self] in
   do { completion(.success(try exchange(operation, args: args))) }
   catch {
    // A rejected operation leaves framing synchronized and the owner alive.
    // Invalid local arguments have not written a request at all.
    if let failure = error as? NativeMailApiControlFailure {
     switch failure { case .remote, .invalidRequest: break; default: retire() }
    } else { retire() }
    completion(.failure(error))
   }
  }
 }

 func retire() {
  lock.lock(); let first = !retired; retired = true; lock.unlock()
  if first {
   // Close behind queued I/O, so an in-flight poll cannot access a reused fd.
   // Capture only the handles/lock, including when invoked from deinit.
   let input = self.input, output = self.output, lock = self.lock
   queue.async { lock.lock(); defer { lock.unlock() }; try? output.close(); try? input.close() }
  }
 }

 private func validate(_ operation: String, _ args: [String: Any]) throws {
  let fields: Set<String>
  switch operation {
  case "bindDocument": fields = ["profileId", "documentId", "generation", "origin", "buildId"]
  case "commitHandoff": fields = ["profileId", "documentId", "generation", "bootstrapId", "sourceBindingId"]
  case "retireDocument": fields = ["profileId", "documentId", "generation"]
  case "cancelHandoff": fields = ["profileId", "documentId", "generation", "bootstrapId", "handoffId", "sourceCancelId"]
  case "beginHandoff", "abortHandoff", "status": fields = []
  default: throw NativeMailApiControlFailure.invalidRequest
  }
  guard Set(args.keys) == fields else { throw NativeMailApiControlFailure.invalidRequest }
  for key in fields {
   guard let text = args[key] as? String else { throw NativeMailApiControlFailure.invalidRequest }
   if key == "origin" {
    guard let parts = URLComponents(string: text), ["http", "https"].contains(parts.scheme ?? ""),
          ["localhost", "127.0.0.1", "[::1]", "::1"].contains(parts.host ?? ""),
          parts.user == nil, parts.password == nil, parts.path.isEmpty,
          parts.query == nil, parts.fragment == nil, text.utf8.count < 256 else { throw NativeMailApiControlFailure.invalidRequest }
   } else if key == "buildId" {
    guard text.utf8.count == 64, text.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw NativeMailApiControlFailure.invalidRequest }
   } else {
    guard let uuid = UUID(uuidString: text), uuid.uuidString.lowercased() == text else { throw NativeMailApiControlFailure.invalidRequest }
   }
  }
 }

 private func waitFor(_ fd: Int32, events: Int16, deadline: UInt64) throws {
  while true {
   guard isLive else { throw NativeMailApiControlFailure.unavailable }
   let now = DispatchTime.now().uptimeNanoseconds
   guard now < deadline else { throw NativeMailApiControlFailure.timeout }
   let milliseconds = Int32(min(250, max(1, (deadline - now) / 1_000_000)))
   var descriptor = pollfd(fd: fd, events: events, revents: 0)
   let n = poll(&descriptor, 1, milliseconds)
   if n < 0 { if errno == EINTR { continue }; throw NativeMailApiControlFailure.unavailable }
   if descriptor.revents & Int16(POLLHUP | POLLERR | POLLNVAL) != 0 { throw NativeMailApiControlFailure.unavailable }
   if n > 0 && descriptor.revents & events != 0 { return }
  }
 }

 private func writeFrame(_ data: Data, deadline: UInt64) throws {
  var offset = 0
  while offset < data.count {
   try waitFor(output.fileDescriptor, events: Int16(POLLOUT), deadline: deadline)
   let n = data.withUnsafeBytes { bytes in Darwin.write(output.fileDescriptor, bytes.baseAddress!.advanced(by: offset), data.count - offset) }
   if n < 0 { if errno == EINTR || errno == EAGAIN { continue }; throw NativeMailApiControlFailure.unavailable }
   guard n > 0 else { throw NativeMailApiControlFailure.unavailable }; offset += n
  }
 }

 private func readFrame(deadline: UInt64) throws -> Data {
  while true {
   if let end = buffer.firstIndex(of: 10) {
    let line = buffer[..<end]; guard !line.isEmpty, line.count <= frameLimit else { throw NativeMailApiControlFailure.frame }
    let result = Data(line); buffer.removeSubrange(...end); return result
   }
   guard buffer.count <= frameLimit else { throw NativeMailApiControlFailure.frame }
   try waitFor(input.fileDescriptor, events: Int16(POLLIN), deadline: deadline)
   var bytes = [UInt8](repeating: 0, count: 32768)
   let n = Darwin.read(input.fileDescriptor, &bytes, bytes.count)
   if n < 0 { if errno == EINTR || errno == EAGAIN { continue }; throw NativeMailApiControlFailure.unavailable }
   guard n > 0 else { throw NativeMailApiControlFailure.unavailable }
   buffer.append(contentsOf: bytes.prefix(n))
  }
 }

 private func exchange(_ operation: String, args: [String: Any]) throws -> [String: Any] {
  try validate(operation, args); guard isLive else { throw NativeMailApiControlFailure.unavailable }
  let id = UUID().uuidString.lowercased()
  let object: [String: Any] = ["version": 1, "id": id, "operation": operation, "args": args]
  var bytes = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
  guard bytes.count <= frameLimit else { throw NativeMailApiControlFailure.frame }; bytes.append(10)
  let deadline = DispatchTime.now().uptimeNanoseconds + timeoutNanoseconds
  try writeFrame(bytes, deadline: deadline)
  let data = try readFrame(deadline: deadline)
  guard let reply = try JSONSerialization.jsonObject(with: data) as? [String: Any],
        let version = reply["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 1,
        reply["id"] as? String == id, let flag = reply["ok"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID(),
        Set(reply.keys) == Set(["version", "id", "ok", flag.boolValue ? "result" : "error"]) else { throw NativeMailApiControlFailure.frame }
  if flag.boolValue {
   guard let value = reply["result"] as? [String: Any], isLive else { throw NativeMailApiControlFailure.frame }; return value
  }
  guard let error = reply["error"] as? [String: Any], let code = error["code"] as? String, code.utf8.count <= 128 else { throw NativeMailApiControlFailure.frame }
  throw NativeMailApiControlFailure.remote(code)
 }

 deinit { retire() }
}
