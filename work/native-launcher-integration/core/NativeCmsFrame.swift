import Foundation
import CryptoKit

enum NativeCmsFrameError: Error { case protocolViolation, limit }
enum NativeCmsOperation: String { case sign, verify, encrypt, decrypt }
enum NativeCmsProfile: String {
    case detached = "rsa-sha256-detached-v1", opaque = "rsa-sha256-opaque-v1"
    case aes128 = "rsa-aes128gcm-v1", aes256 = "rsa-aes256gcm-v1"
}
enum NativeCmsRole: String { case content, signer, privateKey, intermediate, der, detachedContent, anchor, recipient }
struct NativeCmsSegment { let role: NativeCmsRole; let bytes: Data }

// Native-only secret-bearing frame. It is not an API response or an authorization.
struct NativeCmsFrame {
    let jobID: String
    let operation: NativeCmsOperation
    let profile: NativeCmsProfile
    let inputDigest: String
    private let storage: Data
    var frameBytes: Data { storage }
    private static let contentMax = 20 * 1024 * 1024
    private static let payloadMax = 24 * 1024 * 1024
    private static func sha(_ bytes: Data) -> String { SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined() }
    init(jobID: String, operation: NativeCmsOperation, profile: NativeCmsProfile, segments: [NativeCmsSegment]) throws {
        guard let uuid = UUID(uuidString: jobID), uuid.uuidString.lowercased() == jobID, !segments.isEmpty, segments.count <= 36 else { throw NativeCmsFrameError.protocolViolation }
        let signature = profile == .detached || profile == .opaque
        guard signature == (operation == .sign || operation == .verify) else { throw NativeCmsFrameError.protocolViolation }
        var total = 0, certificates = 0
        for segment in segments {
            let cap: Int
            switch segment.role {
            case .content, .detachedContent: cap = Self.contentMax
            case .der: cap = Self.payloadMax
            case .privateKey: cap = 65536
            case .signer, .intermediate, .anchor, .recipient: cap = 65536; certificates += 1
            }
            guard segment.bytes.count <= cap else { throw NativeCmsFrameError.limit }
            if segment.role != .content && segment.role != .detachedContent && segment.bytes.isEmpty { throw NativeCmsFrameError.protocolViolation }
            total += segment.bytes.count
            guard total <= Self.payloadMax else { throw NativeCmsFrameError.limit }
        }
        guard certificates <= 32 else { throw NativeCmsFrameError.limit }
        let roles = segments.map { $0.role }
        switch operation {
        case .sign:
            guard roles.count >= 3, Array(roles.prefix(3)) == [.content, .signer, .privateKey], roles.dropFirst(3).allSatisfy({ $0 == .intermediate }) else { throw NativeCmsFrameError.protocolViolation }
        case .encrypt:
            guard roles.count >= 2, roles.first == .content, roles.dropFirst().allSatisfy({ $0 == .recipient }) else { throw NativeCmsFrameError.protocolViolation }
        case .decrypt:
            guard roles == [.der, .recipient, .privateKey] else { throw NativeCmsFrameError.protocolViolation }
        case .verify:
            let prefix: [NativeCmsRole] = profile == .detached ? [.der, .detachedContent] : [.der]
            guard Array(roles.prefix(prefix.count)) == prefix else { throw NativeCmsFrameError.protocolViolation }
            var sawAnchor = false
            for role in roles.dropFirst(prefix.count) {
                if role == .anchor { sawAnchor = true }
                else if role != .intermediate || sawAnchor { throw NativeCmsFrameError.protocolViolation }
            }
        }
        let descriptors = segments.map { (role: $0.role.rawValue, length: $0.bytes.count, digest: Self.sha($0.bytes)) }
        var binding = Data("SCM1\0\(operation.rawValue)\0\(profile.rawValue)\0\(jobID)\0".utf8)
        for descriptor in descriptors { binding.append(contentsOf: "\(descriptor.role)\0\(descriptor.length)\0\(descriptor.digest)\n".utf8) }
        let digest = Self.sha(binding)
        let list = descriptors.map { "{\"role\":\"\($0.role)\",\"length\":\($0.length),\"sha256\":\"\($0.digest)\"}" }.joined(separator: ",")
        let header = Data("{\"v\":1,\"jobId\":\"\(jobID)\",\"operation\":\"\(operation.rawValue)\",\"profile\":\"\(profile.rawValue)\",\"segments\":[\(list)],\"inputDigest\":\"\(digest)\"}".utf8)
        guard header.count <= 16384 else { throw NativeCmsFrameError.limit }
        var frame = Data("SCM1".utf8)
        for number in [header.count, total] {
            var encoded = UInt32(number).bigEndian
            withUnsafeBytes(of: &encoded) { frame.append(contentsOf: $0) }
        }
        frame.append(header)
        for segment in segments { frame.append(segment.bytes) }
        self.jobID = jobID; self.operation = operation; self.profile = profile; inputDigest = digest; storage = frame
    }
}
