import Foundation
import CryptoKit
import Darwin

enum NativeCmsBridgeError: Error, Equatable {
    case runtime, busy, cancelled, timeout, inputTimeout, io, protocolViolation, facts, childExit, spawn(Int32)
}

// Pins come only from the native host's own admitted package. Never from a browser request.
struct NativeCmsRuntime {
    let nodePath: String
    let nodeSHA256: String
    let entryPath: String
    let entrySHA256: String
    let addonPath: String
    let addonSHA256: String
    let architecture: String
    #if CMS_BRIDGE_TESTING
    let syntheticEntry: Bool
    #endif

    func preflight(ownerCurrent: () -> Bool, cancelled: () -> Bool) throws {
        guard architecture == "arm64" || architecture == "x86_64" else { throw NativeCmsBridgeError.runtime }
        guard !cancelled(), ownerCurrent() else { throw NativeCmsBridgeError.cancelled }
        #if CMS_BRIDGE_TESTING
        let checkLayout = !syntheticEntry
        #else
        let checkLayout = true
        #endif
        if checkLayout {
            guard let slash = entryPath.lastIndex(of: "/") else { throw NativeCmsBridgeError.runtime }
            let expected = String(entryPath[..<slash]) + "/build/\(architecture)/cms-worker.node"
            guard addonPath == expected else { throw NativeCmsBridgeError.runtime }
        }
        try checkFile(nodePath, sha: nodeSHA256, cap: 200 * 1024 * 1024, executable: true, ownerCurrent: ownerCurrent, cancelled: cancelled)
        try checkFile(entryPath, sha: entrySHA256, cap: 65536, executable: false, ownerCurrent: ownerCurrent, cancelled: cancelled)
        try checkFile(addonPath, sha: addonSHA256, cap: 4 * 1024 * 1024, executable: false, ownerCurrent: ownerCurrent, cancelled: cancelled)
        guard !cancelled(), ownerCurrent() else { throw NativeCmsBridgeError.cancelled }
    }
    private func checkFile(_ path: String, sha: String, cap: Int, executable: Bool, ownerCurrent: () -> Bool, cancelled: () -> Bool) throws {
        guard path.hasPrefix("/"), !path.utf8.contains(0),
              sha.utf8.count == 64, sha.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw NativeCmsBridgeError.runtime }
        let fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw NativeCmsBridgeError.runtime }
        defer { close(fd) }
        var before = stat(), after = stat(), named = stat()
        guard fstat(fd, &before) == 0, (before.st_mode & S_IFMT) == S_IFREG,
              before.st_nlink == 1, before.st_uid == getuid() || before.st_uid == 0,
              (before.st_mode & 0o022) == 0, before.st_size > 0, before.st_size <= Int64(cap),
              !executable || before.st_mode & 0o111 != 0,
              let resolved = realpath(path, nil) else { throw NativeCmsBridgeError.runtime }
        let real = String(cString: resolved); free(resolved)
        guard real == path else { throw NativeCmsBridgeError.runtime }
        var hash = SHA256(), total = 0
        var buffer = [UInt8](repeating: 0, count: 128 * 1024)
        defer { _ = buffer.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        while true {
            guard !cancelled(), ownerCurrent() else { throw NativeCmsBridgeError.cancelled }
            let got = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if got < 0 { if errno == EINTR { continue }; throw NativeCmsBridgeError.runtime }
            if got == 0 { break }
            total += got
            guard total <= cap else { throw NativeCmsBridgeError.runtime }
            hash.update(data: Data(buffer.prefix(got)))
        }
        guard fstat(fd, &after) == 0, lstat(path, &named) == 0,
              sameFile(before, after), sameFile(before, named), total == Int(before.st_size),
              hash.finalize().map({ String(format: "%02x", $0) }).joined() == sha else { throw NativeCmsBridgeError.runtime }
    }
    private func sameFile(_ a: stat, _ b: stat) -> Bool {
        a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_nlink == b.st_nlink && a.st_size == b.st_size &&
        a.st_mtimespec.tv_sec == b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec == b.st_mtimespec.tv_nsec &&
        a.st_ctimespec.tv_sec == b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec == b.st_ctimespec.tv_nsec
    }
}
