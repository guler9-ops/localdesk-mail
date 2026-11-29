import Foundation
import CryptoKit

enum NativeLegacyPfxFrameError: Error { case protocolViolation, limit }
enum NativeLegacyPfxOperation: String { case decrypt = "legacyDecrypt" }
enum NativeLegacyPfxProfile: String {
 case aes128 = "pfx-rsa-aes128cbc-read-v3", aes256 = "pfx-rsa-aes256cbc-read-v3"
}
enum NativeLegacyPfxRole: String { case pfx, passwordUtf8, cmsDer }
struct NativeLegacyPfxSegment { let role: NativeLegacyPfxRole; let bytes: Data }

// Secret-bearing native IPC only. Construction is neither possession proof nor
// import/send authority. The worker must independently validate every byte.
struct NativeLegacyPfxFrame {
 let jobID: String
 let operation: NativeLegacyPfxOperation
 let profile: NativeLegacyPfxProfile
 let mailbox: String
 let selectedFingerprint: String
 let pfxDigest: String
 let inputDigest: String
 private let storage: Data
 var frameBytes: Data { storage }
 private static func sha(_ bytes: Data) -> String { SHA256.hash(data: bytes).map { String(format:"%02x",$0) }.joined() }
 private static func hex(_ value: String) -> Bool { value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }
 init(jobID: String, operation: NativeLegacyPfxOperation, profile: NativeLegacyPfxProfile, mailbox: String, selectedFingerprint: String, segments: [NativeLegacyPfxSegment]) throws {
  guard UUID(uuidString:jobID)?.uuidString.lowercased() == jobID,
        mailbox.utf8.count <= 254,
        mailbox.range(of: #"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$"#, options:.regularExpression) != nil,
        !mailbox.utf8.contains(10), !mailbox.utf8.contains(13),
        Self.hex(selectedFingerprint) else { throw NativeLegacyPfxFrameError.protocolViolation }
  let expected:[NativeLegacyPfxRole] = [.pfx,.passwordUtf8,.cmsDer]
  guard segments.map({$0.role}) == expected else { throw NativeLegacyPfxFrameError.protocolViolation }
  var total = 0
  for segment in segments {
   let cap: Int
   switch segment.role {
   case .pfx: cap = 1_048_576
   case .passwordUtf8: cap = 1024
   case .cmsDer: cap = 24 * 1024 * 1024
   }
   guard segment.bytes.count <= cap else { throw NativeLegacyPfxFrameError.limit }
   guard !segment.bytes.isEmpty else { throw NativeLegacyPfxFrameError.protocolViolation }
   if segment.role == .passwordUtf8 {
    guard !segment.bytes.contains(0), String(data:segment.bytes,encoding:.utf8) != nil else { throw NativeLegacyPfxFrameError.protocolViolation }
   }
   total += segment.bytes.count
   guard total <= 32 * 1024 * 1024 else { throw NativeLegacyPfxFrameError.limit }
  }
  let pfxDigest = Self.sha(segments[0].bytes)
  let descriptors = segments.map { (role:$0.role.rawValue, length:$0.bytes.count, digest:Self.sha($0.bytes)) }
  var binding = Data("LDC1\0\(operation.rawValue)\0\(profile.rawValue)\0\(jobID)\0\(mailbox)\0\(selectedFingerprint)\0\(pfxDigest)\0".utf8)
  for d in descriptors { binding.append(contentsOf:"\(d.role)\0\(d.length)\0\(d.digest)\n".utf8) }
  let inputDigest = Self.sha(binding)
  let list = descriptors.map { "{\"role\":\"\($0.role)\",\"length\":\($0.length),\"sha256\":\"\($0.digest)\"}" }.joined(separator:",")
  let header = Data("{\"v\":3,\"jobId\":\"\(jobID)\",\"operation\":\"\(operation.rawValue)\",\"profile\":\"\(profile.rawValue)\",\"mailbox\":\"\(mailbox)\",\"selectedFingerprint\":\"\(selectedFingerprint)\",\"pfxDigest\":\"\(pfxDigest)\",\"segments\":[\(list)],\"inputDigest\":\"\(inputDigest)\"}".utf8)
  guard header.count <= 32 * 1024 else { throw NativeLegacyPfxFrameError.limit }
  var frame = Data("LDC1".utf8)
  for number in [header.count,total] { var value = UInt32(number).bigEndian; withUnsafeBytes(of:&value) { frame.append(contentsOf:$0) } }
  frame.append(header)
  for segment in segments { frame.append(segment.bytes) }
  self.jobID = jobID; self.operation = operation; self.profile = profile; self.mailbox = mailbox
  self.selectedFingerprint = selectedFingerprint; self.pfxDigest = pfxDigest; self.inputDigest = inputDigest; storage = frame
 }
}
