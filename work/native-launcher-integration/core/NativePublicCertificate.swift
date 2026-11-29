import Foundation
import CryptoKit
import Security

enum NativePublicCertificateError: Error { case invalid }
// Public material only. Construction grants no trust, private-key or send authority.
struct NativePublicCertificate {
 let der: Data
 let fingerprint: String
 let subject: String
 init(der input: Data) throws {
  let der = Data(input)
  guard der.count >= 4, der.count <= 65536, der[0] == 0x30 else { throw NativePublicCertificateError.invalid }
  var offset = 2, length = Int(der[1])
  if length >= 128 {
   let count = length & 127
   guard count > 0, count <= 4, der.count >= 2 + count, der[2] != 0 else { throw NativePublicCertificateError.invalid }
   length = 0
   for index in 0..<count { length = length * 256 + Int(der[2 + index]) }
   guard length >= 128 else { throw NativePublicCertificateError.invalid }
   offset += count
  }
  guard length > 0, offset + length == der.count,
        let certificate = SecCertificateCreateWithData(nil, der as CFData), SecCertificateCopyData(certificate) as Data == der else { throw NativePublicCertificateError.invalid }
  self.der = der
  fingerprint = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
  subject = (SecCertificateCopySubjectSummary(certificate) as String?) ?? ""
 }
}
