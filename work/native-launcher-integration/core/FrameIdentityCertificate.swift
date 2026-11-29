import Foundation
import CryptoKit

// Extract only the public certificate from a frame constructed by our immutable
// typed encoder. Not a general parser/authorization for caller-supplied bytes.
extension NativeCmsFrame {
 func identityCertificate() throws -> NativePublicCertificate {
  let wanted: String
  switch operation { case .sign: wanted = "signer"; case .decrypt: wanted = "recipient"; default: throw IdentityOperationError.unavailable }
  let bytes = frameBytes
  guard bytes.count >= 12, bytes.prefix(4) == Data("SCM1".utf8) else { throw IdentityOperationError.unavailable }
  let header = Array(bytes.prefix(12))
  let length = Int(header[4]) << 24 | Int(header[5]) << 16 | Int(header[6]) << 8 | Int(header[7])
  guard length > 0, length <= 16384, 12 + length <= bytes.count,
        let meta = try JSONSerialization.jsonObject(with: bytes.subdata(in: 12..<12+length)) as? [String:Any],
        let descriptors = meta["segments"] as? [[String:Any]] else { throw IdentityOperationError.unavailable }
  var offset = 12 + length, found: NativePublicCertificate?
  for item in descriptors {
   guard let count = item["length"] as? Int, count >= 0, count <= bytes.count - offset, let role = item["role"] as? String else { throw IdentityOperationError.unavailable }
   defer { offset += count }
   if role != wanted { continue }
   guard found == nil, count <= 65536 else { throw IdentityOperationError.unavailable }
   let publicBytes = bytes.subdata(in: offset..<offset+count)
   let sha = SHA256.hash(data: publicBytes).map { String(format: "%02x", $0) }.joined()
   guard item["sha256"] as? String == sha, let text = String(data: publicBytes, encoding: .ascii) else { throw IdentityOperationError.unavailable }
   let begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----"
   let normalized = text.trimmingCharacters(in: .whitespacesAndNewlines)
   guard normalized.hasPrefix(begin), normalized.hasSuffix(end) else { throw IdentityOperationError.unavailable }
   let body = normalized.dropFirst(begin.count).dropLast(end.count)
   guard body.unicodeScalars.allSatisfy({ scalar in
    let v = scalar.value
    return (65...90).contains(v) || (97...122).contains(v) || (48...57).contains(v) || [43,47,61,13,10].contains(v)
   }), let der = Data(base64Encoded: String(body).replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")) else { throw IdentityOperationError.unavailable }
   found = try NativePublicCertificate(der: der)
  }
  guard offset == bytes.count, let found else { throw IdentityOperationError.unavailable }
  return found
 }
}
