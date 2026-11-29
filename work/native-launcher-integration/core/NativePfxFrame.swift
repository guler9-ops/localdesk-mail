import Foundation
import CryptoKit

enum NativePfxFrameError: Error { case protocolViolation, limit }
enum NativePfxOperation: String { case inspect, select, sign, decrypt }
enum NativePfxProfile: String {
 case inspect = "pfx-inspect-rsa-v2", select = "pfx-select-rsa-v2"
 case detached = "pfx-rsa-sha256-detached-v2", opaque = "pfx-rsa-sha256-opaque-v2"
 case aes128 = "pfx-rsa-aes128gcm-v2", aes256 = "pfx-rsa-aes256gcm-v2"
}
enum NativePfxRole: String { case pfx, passwordUtf8, content, cmsDer }
struct NativePfxSegment { let role: NativePfxRole; let bytes: Data }

// Secret-bearing native IPC only. Construction is neither possession proof nor
// import/send authority. The worker must independently validate every byte.
struct NativePfxFrame {
 let jobID: String
 let operation: NativePfxOperation
 let profile: NativePfxProfile
 let mailbox: String
 let selectedFingerprint: String
 let pfxDigest: String
 let inputDigest: String
 private let storage: Data
 var frameBytes: Data { storage }
 private static func sha(_ bytes: Data) -> String { SHA256.hash(data: bytes).map { String(format:"%02x",$0) }.joined() }
 private static func hex(_ value: String) -> Bool { value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }
 init(jobID: String, operation: NativePfxOperation, profile: NativePfxProfile, mailbox: String, selectedFingerprint: String, segments: [NativePfxSegment]) throws {
  guard UUID(uuidString:jobID)?.uuidString.lowercased() == jobID,
        mailbox.utf8.count <= 254,
        mailbox.range(of: #"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$"#, options:.regularExpression) != nil,
        !mailbox.utf8.contains(10), !mailbox.utf8.contains(13),
        operation == .inspect ? selectedFingerprint.isEmpty : Self.hex(selectedFingerprint) else { throw NativePfxFrameError.protocolViolation }
  let expected: [NativePfxRole]
  switch operation {
  case .inspect: guard profile == .inspect else { throw NativePfxFrameError.protocolViolation }; expected = [.pfx,.passwordUtf8]
  case .select: guard profile == .select else { throw NativePfxFrameError.protocolViolation }; expected = [.pfx,.passwordUtf8]
  case .sign: guard profile == .detached || profile == .opaque else { throw NativePfxFrameError.protocolViolation }; expected = [.pfx,.passwordUtf8,.content]
  case .decrypt: guard profile == .aes128 || profile == .aes256 else { throw NativePfxFrameError.protocolViolation }; expected = [.pfx,.passwordUtf8,.cmsDer]
  }
  guard segments.map({$0.role}) == expected else { throw NativePfxFrameError.protocolViolation }
  var total = 0
  for segment in segments {
   let cap: Int
   switch segment.role {
   case .pfx: cap = 1_048_576
   case .passwordUtf8: cap = 1024
   case .content: cap = 20 * 1024 * 1024
   case .cmsDer: cap = 24 * 1024 * 1024
   }
   guard segment.bytes.count <= cap else { throw NativePfxFrameError.limit }
   guard segment.role == .content || !segment.bytes.isEmpty else { throw NativePfxFrameError.protocolViolation }
   if segment.role == .passwordUtf8 {
    guard !segment.bytes.contains(0), String(data:segment.bytes,encoding:.utf8) != nil else { throw NativePfxFrameError.protocolViolation }
   }
   total += segment.bytes.count
   guard total <= 32 * 1024 * 1024 else { throw NativePfxFrameError.limit }
  }
  let pfxDigest = Self.sha(segments[0].bytes)
  let descriptors = segments.map { (role:$0.role.rawValue, length:$0.bytes.count, digest:Self.sha($0.bytes)) }
  var binding = Data("SCM2\0\(operation.rawValue)\0\(profile.rawValue)\0\(jobID)\0\(mailbox)\0\(selectedFingerprint)\0\(pfxDigest)\0".utf8)
  for d in descriptors { binding.append(contentsOf:"\(d.role)\0\(d.length)\0\(d.digest)\n".utf8) }
  let inputDigest = Self.sha(binding)
  let list = descriptors.map { "{\"role\":\"\($0.role)\",\"length\":\($0.length),\"sha256\":\"\($0.digest)\"}" }.joined(separator:",")
  let header = Data("{\"v\":2,\"jobId\":\"\(jobID)\",\"operation\":\"\(operation.rawValue)\",\"profile\":\"\(profile.rawValue)\",\"mailbox\":\"\(mailbox)\",\"selectedFingerprint\":\"\(selectedFingerprint)\",\"pfxDigest\":\"\(pfxDigest)\",\"segments\":[\(list)],\"inputDigest\":\"\(inputDigest)\"}".utf8)
  guard header.count <= 32 * 1024 else { throw NativePfxFrameError.limit }
  var frame = Data("SCM2".utf8)
  for number in [header.count,total] { var value = UInt32(number).bigEndian; withUnsafeBytes(of:&value) { frame.append(contentsOf:$0) } }
  frame.append(header)
  for segment in segments { frame.append(segment.bytes) }
  self.jobID = jobID; self.operation = operation; self.profile = profile; self.mailbox = mailbox
  self.selectedFingerprint = selectedFingerprint; self.pfxDigest = pfxDigest; self.inputDigest = inputDigest; storage = frame
 }
}
