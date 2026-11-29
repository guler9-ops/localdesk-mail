import Foundation
import CryptoKit
import Darwin

enum IdentityBlobError: Error { case invalid, unsafe, unsafeEntry, unsafeRoot, unsafeFile, unsafeLock(Int32), unsafeFileStat, unsafeFileType, unsafeFileOwner, unsafeFileLinks, unsafeFileMode, unsafeBlob, unsafeEntryOpen, limit, io, corrupt }
struct IdentityBlobReference: Equatable { let digest: String; let size: Int }
// Internal syscall dependency, fixed to real filesystem operations in the app.
struct IdentityRegistryIO {
    let renameHead: (Int32, String, Int32, String) -> Int32
    let syncDirectory: (Int32) -> Int32
    static let system = IdentityRegistryIO(renameHead: { renameat($0, $1, $2, $3) }, syncDirectory: { fsync($0) })
}


// Internal native storage only. Input must already be validated encrypted PFX.
// A blob reference is not a private-identity or signing authorization.
final class PrivateIdentityBlobStore {
    private let root: URL
    private let directory: Int32
    private let device: dev_t
    private let inode: ino_t
    private let objectLimit: Int
    private let countLimit: Int
    private let totalLimit: Int
    private let registryIO: IdentityRegistryIO
    init(existingPrivateDirectory root: URL, objectLimit: Int = 1_048_576, countLimit: Int = 128, totalLimit: Int = 64_000_000, registryIO: IdentityRegistryIO = .system) throws {
        guard root.isFileURL, objectLimit > 0, objectLimit <= 1_048_576, countLimit > 0, countLimit <= 128, totalLimit > 0, totalLimit <= 64_000_000 else { throw IdentityBlobError.invalid }
        var info = stat()
        guard lstat(root.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid(), info.st_mode & 0o777 == 0o700 else { throw IdentityBlobError.unsafeRoot }
        let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw IdentityBlobError.unsafeRoot }
        var opened = stat()
        guard fstat(fd, &opened) == 0, opened.st_dev == info.st_dev, opened.st_ino == info.st_ino else { close(fd); throw IdentityBlobError.unsafeRoot }
        self.root = root; directory = fd; device = info.st_dev; inode = info.st_ino
        self.objectLimit = objectLimit; self.countLimit = countLimit; self.totalLimit = totalLimit; self.registryIO = registryIO
    }
    deinit { close(directory) }
    // Native composition check only: expose neither the private descriptor nor
    // a pathname. The Launcher must not adopt a replacement opened between its
    // held-directory check and this store's path-based initializer.
    func matchesDirectory(device expectedDevice: dev_t, inode expectedInode: ino_t) throws -> Bool {
        try checkRoot()
        var opened = stat()
        guard fstat(directory, &opened) == 0, opened.st_mode & S_IFMT == S_IFDIR,
              opened.st_uid == getuid(), opened.st_mode & 0o777 == 0o700 else { throw IdentityBlobError.unsafeRoot }
        return device == expectedDevice && inode == expectedInode && opened.st_dev == expectedDevice && opened.st_ino == expectedInode
    }
    private func checkRoot() throws {
        var info = stat()
        guard lstat(root.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_dev == device, info.st_ino == inode, info.st_uid == getuid(), info.st_mode & 0o777 == 0o700 else { throw IdentityBlobError.unsafeRoot }
    }
    private func regular(_ fd: Int32) throws -> stat {
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw IdentityBlobError.unsafeFileStat }
        guard info.st_mode & S_IFMT == S_IFREG else { throw IdentityBlobError.unsafeFileType }
        guard info.st_uid == getuid() else { throw IdentityBlobError.unsafeFileOwner }
        guard info.st_nlink == 1 else { throw IdentityBlobError.unsafeFileLinks }
        guard info.st_mode & 0o777 == 0o600 else { throw IdentityBlobError.unsafeFileMode }
        return info
    }
    private func locked<T>(createIfMissing: Bool = true, _ operation: () throws -> T) throws -> T {
        try checkRoot()
        var fd: Int32 = -1
        for _ in 0..<8 {
            fd = openat(directory, ".lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC)
            if fd >= 0 { break }
            if errno == EINTR { continue }
            guard errno == ENOENT else { throw IdentityBlobError.unsafeLock(errno) }
            guard createIfMissing else { throw IdentityBlobError.unsafeLock(ENOENT) }
            try checkRoot()
            fd = openat(directory, ".lock", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            if fd >= 0 { break }
            guard errno == EEXIST || errno == EINTR || errno == ENOENT else { throw IdentityBlobError.unsafeLock(errno) }
        }
        guard fd >= 0 else { throw IdentityBlobError.io }
        defer { close(fd) }
        _ = try regular(fd)
        while flock(fd, LOCK_EX) != 0 { if errno != EINTR { throw IdentityBlobError.io } }
        defer { _ = flock(fd, LOCK_UN) }
        try checkRoot()
        let result = try operation()
        try checkRoot()
        return result
    }
    private func name(_ reference: IdentityBlobReference) throws -> String {
        guard reference.digest.count == 64, reference.digest.allSatisfy({ "0123456789abcdef".contains($0) }), reference.size > 0, reference.size <= objectLimit else { throw IdentityBlobError.invalid }
        return reference.digest + ".p12"
    }
    private func readLocked(_ reference: IdentityBlobReference) throws -> Data {
        let fd = openat(directory, try name(reference), O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw IdentityBlobError.unsafeBlob }
        defer { close(fd) }
        let info = try regular(fd)
        guard info.st_size == reference.size else { throw IdentityBlobError.corrupt }
        var value = Data(count: reference.size)
        try value.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.read(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw IdentityBlobError.io }
                offset += count
            }
        }
        let after = try regular(fd)
        guard after.st_size == info.st_size, Self.digest(value) == reference.digest else { throw IdentityBlobError.corrupt }
        return value
    }
    static func digest(_ value: Data) -> String { SHA256.hash(data: value).map { String(format: "%02x", $0) }.joined() }
    func read(_ reference: IdentityBlobReference) throws -> Data {
        _ = try name(reference)
        return try locked(createIfMissing: false) { try readLocked(reference) }
    }
    func putConfirmedEncryptedBlob(_ value: Data) throws -> IdentityBlobReference {
        guard !value.isEmpty, value.count <= objectLimit else { throw IdentityBlobError.limit }
        let reference = IdentityBlobReference(digest: Self.digest(value), size: value.count)
        return try locked {
            let final = try name(reference)
            var existing = stat()
            if fstatat(directory, final, &existing, AT_SYMLINK_NOFOLLOW) == 0 {
                guard try readLocked(reference) == value else { throw IdentityBlobError.corrupt }
                return reference
            }
            guard errno == ENOENT else { throw IdentityBlobError.io }
            let scanFD = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard scanFD >= 0 else { throw IdentityBlobError.io }
            guard let stream = fdopendir(scanFD) else { close(scanFD); throw IdentityBlobError.io }
            defer { closedir(stream) }
            var count = 0, total = 0
            while true {
                errno = 0
                guard let entry = readdir(stream) else {
                    if errno != 0 { throw IdentityBlobError.io }
                    break
                }
                let file = withUnsafePointer(to: entry.pointee.d_name) {
                    $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
                }
                if [".", "..", ".lock"].contains(file) { continue }
                if file == ".identities-v1.json" { _ = try registryLocked(); continue }
                guard count < countLimit else { throw IdentityBlobError.limit }
                let stored = file.hasSuffix(".p12") && file.count == 68 && file.dropLast(4).allSatisfy { "0123456789abcdef".contains($0) }
                let pending = file.hasPrefix(".pending-") && UUID(uuidString: String(file.dropFirst(9))) != nil
                guard stored || pending else { throw IdentityBlobError.unsafeEntry }
                let existingFD = openat(directory, file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
                guard existingFD >= 0 else { throw IdentityBlobError.unsafeEntryOpen }
                defer { close(existingFD) }
                let info = try regular(existingFD)
                guard info.st_size >= 0, info.st_size <= objectLimit else { throw IdentityBlobError.limit }
                total += Int(info.st_size); count += 1
                guard total <= totalLimit - value.count else { throw IdentityBlobError.limit }
            }
            guard count < countLimit, total <= totalLimit - value.count else { throw IdentityBlobError.limit }
            let temporary = ".pending-" + UUID().uuidString
            let fd = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw IdentityBlobError.io }
            defer { close(fd); _ = unlinkat(directory, temporary, 0) }
            _ = try regular(fd)
            try value.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
                var offset = 0
                while offset < buffer.count {
                    let count = Darwin.write(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                    if count < 0 && errno == EINTR { continue }
                    guard count > 0 else { throw IdentityBlobError.io }
                    offset += count
                }
            }
            guard fsync(fd) == 0 else { throw IdentityBlobError.io }
            try checkRoot()
            guard renameatx_np(directory, temporary, directory, final, UInt32(RENAME_EXCL)) == 0 else { throw IdentityBlobError.io }
            guard fsync(directory) == 0 else { throw IdentityBlobError.io }
            guard try readLocked(reference) == value else { throw IdentityBlobError.corrupt }
            return reference
        }
    }
    private func registryLocked() throws -> Data? {
        let fd = openat(directory, ".identities-v1.json", O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 { if errno == ENOENT { return nil }; throw IdentityBlobError.unsafeBlob }
        defer { close(fd) }
        let info = try regular(fd)
        guard info.st_size > 0, info.st_size <= 524288 else { throw IdentityBlobError.limit }
        var data = Data(count: Int(info.st_size))
        try data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            var offset = 0
            while offset < buffer.count {
                let n = Darwin.read(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw IdentityBlobError.io }
                offset += n
            }
        }
        guard try regular(fd).st_size == info.st_size else { throw IdentityBlobError.corrupt }
        _ = try IdentityRegistryModel.decode(data)
        return data
    }
    func readRegistry() throws -> Data? {
        try checkRoot()
        var info = stat()
        if fstatat(directory, ".identities-v1.json", &info, AT_SYMLINK_NOFOLLOW) != 0 {
            guard errno == ENOENT else { throw IdentityBlobError.io }
            try checkRoot(); return nil
        }
        return try locked(createIfMissing: false) { try registryLocked() }
    }
    func commitRegistry(_ plan: NativeIdentityRegistryPlan, isCurrent: () -> Bool) throws {
        guard isCurrent(), Self.digest(plan.document) == plan.nextRevision else { throw IdentityRegistryError.invalid }
        let decoded = try IdentityRegistryModel.decode(plan.document)
        var renamed = false, durable = false
        do { try locked {
            let current = try registryLocked()
            guard current.map(Self.digest) == plan.expectedRevision else { throw IdentityRegistryError.stale }
            for entry in decoded.entries {
                _ = try readLocked(IdentityBlobReference(digest: entry.blobDigest, size: entry.blobSize))
            }
            guard isCurrent() else { throw IdentityRegistryError.invalid }
            let temporary = ".pending-" + UUID().uuidString
            let fd = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw IdentityBlobError.io }
            defer { close(fd); _ = unlinkat(directory, temporary, 0) }
            _ = try regular(fd)
            try plan.document.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
                var offset = 0
                while offset < buffer.count {
                    let n = Darwin.write(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                    if n < 0 && errno == EINTR { continue }
                    guard n > 0 else { throw IdentityBlobError.io }
                    offset += n
                }
            }
            guard fsync(fd) == 0 else { throw IdentityBlobError.io }
            try checkRoot()
            guard isCurrent() else { throw IdentityRegistryError.invalid }
            guard registryIO.renameHead(directory, temporary, directory, ".identities-v1.json") == 0 else { throw IdentityBlobError.io }
            renamed = true
            guard registryIO.syncDirectory(directory) == 0 else { throw IdentityRegistryCommitError.uncertain }
            durable = true
            guard isCurrent() else { throw IdentityRegistryCommitError.acceptedButUnavailable }
        } } catch {
            if durable { throw IdentityRegistryCommitError.acceptedButUnavailable }
            if renamed { throw IdentityRegistryCommitError.uncertain }
            throw error
        }
    }

}
