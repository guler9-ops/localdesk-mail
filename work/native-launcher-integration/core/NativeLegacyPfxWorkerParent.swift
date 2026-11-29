// Independent LDC1 transport copy; frozen SCM1 implementation is unchanged.
import Foundation
import Darwin

#if LEGACY_PFX_BRIDGE_TESTING
struct NativeLegacyPfxBridgeHooks {
    var createdFD: ((Int32) -> Void)? = nil
    var spawned: ((pid_t) -> Void)? = nil
    var cryptoStage: ((pid_t) -> Void)? = nil
    var privateOutput: ((Data) -> Void)? = nil
    var validated: (() -> Void)? = nil
    var inputChunkLimit: Int = 65536
    var stallInput: Bool = false
}
#endif

final class NativeLegacyPfxWorkerTransport {
    private static let activeLock = NSLock()
    private static let spawnLock = NSLock()
    private static var active = 0
    private let runtime: NativeCmsRuntime
    #if LEGACY_PFX_BRIDGE_TESTING
    private let hooks: NativeLegacyPfxBridgeHooks
    init(runtime: NativeCmsRuntime, hooks: NativeLegacyPfxBridgeHooks = NativeLegacyPfxBridgeHooks()) { self.runtime = runtime; self.hooks = hooks }
    #else
    init(runtime: NativeCmsRuntime) { self.runtime = runtime }
    #endif

    #if LEGACY_PFX_BRIDGE_TESTING
    // Explicit fixture convenience. The product method below has mandatory owner/cancel fences.
    func fixturePerform(frame: NativeLegacyPfxFrame, timeoutMilliseconds: Int = 45000,
                        inputTimeoutMilliseconds: Int = 5000,
                        ownerCurrent: () -> Bool = { true }, cancelled: () -> Bool = { false }) throws -> NativeLegacyPfxJobResult {
        try perform(frame: frame, timeoutMilliseconds: timeoutMilliseconds,
                    inputTimeoutMilliseconds: inputTimeoutMilliseconds,
                    ownerCurrent: ownerCurrent, cancelled: cancelled)
    }
    #endif

    func perform(frame: NativeLegacyPfxFrame, timeoutMilliseconds: Int = 45000,
                 inputTimeoutMilliseconds: Int = 5000,
                 ownerCurrent: () -> Bool, cancelled: () -> Bool
    ) throws -> NativeLegacyPfxJobResult {
        guard timeoutMilliseconds > 0, timeoutMilliseconds <= 45000,
              inputTimeoutMilliseconds > 0, inputTimeoutMilliseconds <= 5000 else { throw NativeCmsBridgeError.protocolViolation }
        guard !cancelled(), ownerCurrent() else { throw NativeCmsBridgeError.cancelled }
        Self.activeLock.lock()
        guard Self.active < 2 else { Self.activeLock.unlock(); throw NativeCmsBridgeError.busy }
        Self.active += 1; Self.activeLock.unlock()
        defer { Self.activeLock.lock(); Self.active -= 1; Self.activeLock.unlock() }
        try runtime.preflight(ownerCurrent: ownerCurrent, cancelled: cancelled)
        var input = frame.frameBytes
        defer { input.resetBytes(in: input.startIndex..<input.endIndex) }
        var owned = Set<Int32>()
        func adopt(_ fd: Int32) throws -> Int32 {
            guard fd >= 0 else { throw NativeCmsBridgeError.io }
            owned.insert(fd)
            #if LEGACY_PFX_BRIDGE_TESTING
            hooks.createdFD?(fd)
            #endif
            return fd
        }
        func drop(_ fd: Int32) { if owned.remove(fd) != nil { _ = Darwin.close(fd) } }
        defer { for fd in owned { _ = Darwin.close(fd) } }
        func high(_ fd: Int32) throws -> Int32 { try adopt(fcntl(fd, F_DUPFD_CLOEXEC, 16)) }
        func pipePair() throws -> (Int32, Int32) {
            try OwnSpawnCoordinator.shared.withDescriptorPreparation {
                var pair:[Int32]=[-1,-1]
                guard pair.withUnsafeMutableBufferPointer({Darwin.pipe($0.baseAddress!)})==0 else{throw NativeCmsBridgeError.io}
                var local=Set(pair)
                defer{for fd in local{Darwin.close(fd)}}
                for fd in pair {guard fcntl(fd,F_SETFD,FD_CLOEXEC)==0 else{throw NativeCmsBridgeError.io}}
                _=try adopt(pair[0]);_=try adopt(pair[1])
                local.removeAll()
                return(pair[0],pair[1])
            }
        }
        var inputWrite: Int32 = -1, outputRead: Int32 = -1, errorRead: Int32 = -1
        var pid: pid_t = 0, reaped = false, spawnedAt: UInt64 = 0
        var waitStatus: Int32 = 0
        defer {
            if pid > 0 && !reaped {
                _ = kill(-pid, SIGKILL)
                while waitpid(pid, &waitStatus, 0) < 0 && errno == EINTR {}
            }
        }
        Self.spawnLock.lock()
        do {
            defer { Self.spawnLock.unlock() }
            guard !cancelled(), ownerCurrent() else { throw NativeCmsBridgeError.cancelled }
            let inputPair = try pipePair(), outputPair = try pipePair(), errorPair = try pipePair()
            let nullFD = try adopt(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW))
            var nullStat = stat()
            guard fstat(nullFD, &nullStat) == 0, nullStat.st_mode & S_IFMT == S_IFCHR else { throw NativeCmsBridgeError.io }
            let childInput = try high(inputPair.0), parentInput = try high(inputPair.1)
            let parentOutput = try high(outputPair.0), childOutput = try high(outputPair.1)
            let parentError = try high(errorPair.0), childError = try high(errorPair.1), childNull = try high(nullFD)
            // All sources are now >=16 and distinct; low originals can no longer collide with targets3/4.
            for fd in [inputPair.0, inputPair.1, outputPair.0, outputPair.1, errorPair.0, errorPair.1, nullFD] { drop(fd) }
            for fd in [parentInput, parentOutput, parentError] {
                let flags = fcntl(fd, F_GETFL)
                guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw NativeCmsBridgeError.io }
            }
            guard fcntl(parentInput, F_SETNOSIGPIPE, 1) == 0 else { throw NativeCmsBridgeError.io }
            var actions: posix_spawn_file_actions_t? = nil
            var attributes: posix_spawnattr_t? = nil
            guard posix_spawn_file_actions_init(&actions) == 0 else { throw NativeCmsBridgeError.io }
            defer { posix_spawn_file_actions_destroy(&actions) }
            guard posix_spawnattr_init(&attributes) == 0 else { throw NativeCmsBridgeError.io }
            defer { posix_spawnattr_destroy(&attributes) }
            for (source, target) in [(childNull, Int32(0)), (childNull, 1), (childError, 2), (childInput, 3), (childOutput, 4)] {
                guard source >= 16, posix_spawn_file_actions_adddup2(&actions, source, target) == 0 else { throw NativeCmsBridgeError.io }
            }
            for fd in owned { guard posix_spawn_file_actions_addclose(&actions, fd) == 0 else { throw NativeCmsBridgeError.io } }
            var emptyMask = sigset_t(), defaults = sigset_t()
            sigemptyset(&emptyMask); sigemptyset(&defaults)
            for signal in [SIGTERM, SIGINT, SIGPIPE] { sigaddset(&defaults, signal) }
            let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
            guard posix_spawnattr_setflags(&attributes, flags) == 0,
                  posix_spawnattr_setpgroup(&attributes, 0) == 0,
                  posix_spawnattr_setsigmask(&attributes, &emptyMask) == 0,
                  posix_spawnattr_setsigdefault(&attributes, &defaults) == 0 else { throw NativeCmsBridgeError.io }
            var argv: [UnsafeMutablePointer<CChar>?] = [runtime.nodePath, runtime.entryPath].map { value in value.withCString { strdup($0) } }; argv.append(nil)
            var environment: [UnsafeMutablePointer<CChar>?] = ["PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"].map { value in value.withCString { strdup($0) } }; environment.append(nil)
            defer { for value in argv { free(value) }; for value in environment { free(value) } }
            guard argv.dropLast().allSatisfy({ $0 != nil }), environment.dropLast().allSatisfy({ $0 != nil }) else { throw NativeCmsBridgeError.cancelled }
            do {
            try OwnSpawnCoordinator.shared.withValidatedSpawn(waitDeadline:.now()+5,cancelled:cancelled,validate:ownerCurrent) {
            let status = argv.withUnsafeMutableBufferPointer { args in environment.withUnsafeMutableBufferPointer { env in
                posix_spawn(&pid, runtime.nodePath, &actions, &attributes, args.baseAddress!, env.baseAddress!)
            } }
            guard status == 0 else { pid = 0; throw NativeCmsBridgeError.spawn(status) }
            spawnedAt = DispatchTime.now().uptimeNanoseconds
            for fd in [childInput, childOutput, childError, childNull] { drop(fd) }
            inputWrite = parentInput; outputRead = parentOutput; errorRead = parentError
            }
            } catch OwnSpawnError.admission {throw NativeCmsBridgeError.cancelled}
              catch OwnSpawnError.cancelled {throw NativeCmsBridgeError.cancelled}
              catch OwnSpawnError.contentionTimeout {throw NativeCmsBridgeError.timeout}
              catch OwnSpawnError.mainThread {throw NativeCmsBridgeError.cancelled}

        }
        #if LEGACY_PFX_BRIDGE_TESTING
        hooks.spawned?(pid)
        #endif
        try runtime.preflight(ownerCurrent: ownerCurrent, cancelled: cancelled)
        let started = spawnedAt
        let deadline = started + UInt64(timeoutMilliseconds) * 1_000_000
        let inputDeadline = DispatchTime.now().uptimeNanoseconds + UInt64(inputTimeoutMilliseconds) * 1_000_000
        var terminalError: NativeCmsBridgeError? = nil, terminationAt: UInt64? = nil, sentKill = false
        var output = Data(), diagnostic = Data(), inputOffset = 0
        defer { output.resetBytes(in: output.startIndex..<output.endIndex); diagnostic.resetBytes(in: diagnostic.startIndex..<diagnostic.endIndex) }
        var outputEOF = false, errorEOF = false, stageReported = false
        func terminate(_ error: NativeCmsBridgeError, now: UInt64) {
            guard terminalError == nil else { return }
            terminalError = error; terminationAt = now
            drop(inputWrite); inputWrite = -1
            drop(outputRead); outputRead = -1; outputEOF = true
            output.resetBytes(in: output.startIndex..<output.endIndex); output.removeAll(keepingCapacity: false)
            if !reaped { _ = kill(-pid, SIGTERM) }
        }
        func collectStatus() throws {
            if reaped { return }
            // Keep the child PID reserved until all normal channels reach EOF. On cancellation,
            // retain that reservation through the group-KILL grace even if the leader exited.
            // This avoids a kill of a reused PID/group and cleans inherited-pipe descendants.
            if terminalError != nil { if !sentKill { return } }
            else if !outputEOF || !errorEOF { return }
            let result = waitpid(pid, &waitStatus, WNOHANG)
            if result == pid { reaped = true }
            else if result < 0 && errno != EINTR { throw NativeCmsBridgeError.childExit }
        }
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            if terminalError == nil {
                if cancelled() || !ownerCurrent() { terminate(.cancelled, now: now) }
                else if now >= deadline { terminate(.timeout, now: now) }
                else if inputWrite >= 0 && now >= inputDeadline { terminate(.inputTimeout, now: now) }
            }
            if let terminated = terminationAt, !reaped && !sentKill && now - terminated >= 250_000_000 { _ = kill(-pid, SIGKILL); sentKill = true }
            try collectStatus()
            if reaped && (terminalError != nil || outputEOF && errorEOF) { break }
            var descriptors = [pollfd]()
            if inputWrite >= 0 { descriptors.append(pollfd(fd: inputWrite, events: Int16(POLLOUT), revents: 0)) }
            if outputRead >= 0 { descriptors.append(pollfd(fd: outputRead, events: Int16(POLLIN), revents: 0)) }
            if errorRead >= 0 { descriptors.append(pollfd(fd: errorRead, events: Int16(POLLIN), revents: 0)) }
            let polled = descriptors.withUnsafeMutableBufferPointer { poll($0.baseAddress, nfds_t($0.count), 25) }
            if polled < 0 { if errno == EINTR { continue }; terminate(.io, now: now); continue }
            for descriptor in descriptors where descriptor.revents != 0 {
                if descriptor.fd == inputWrite {
                    if descriptor.revents & Int16(POLLERR | POLLHUP | POLLNVAL) != 0 { terminate(.io, now: now); continue }
                    #if LEGACY_PFX_BRIDGE_TESTING
                    if hooks.stallInput { continue }
                    let limit = max(1, min(hooks.inputChunkLimit, 65536))
                    #else
                    let limit = 65536
                    #endif
                    let size = min(limit, input.count - inputOffset)
                    let count = input.withUnsafeBytes { Darwin.write(inputWrite, $0.baseAddress!.advanced(by: inputOffset), size) }
                    if count > 0 { inputOffset += count }
                    else if count < 0 && errno != EAGAIN && errno != EINTR { terminate(.io, now: now) }
                    if inputOffset == input.count { drop(inputWrite); inputWrite = -1 }
                } else if descriptor.fd == outputRead || descriptor.fd == errorRead {
                    if descriptor.revents & Int16(POLLNVAL) != 0 { terminate(.io, now: now); continue }
                    let isOutput = descriptor.fd == outputRead
                    var buffer = [UInt8](repeating: 0, count: 65536)
                    let count = buffer.withUnsafeMutableBytes { Darwin.read(descriptor.fd, $0.baseAddress, $0.count) }
                    if count > 0 {
                        if isOutput {
                            guard output.count <= NativeLegacyPfxResultDecoder.frameMax - count else { terminate(.protocolViolation, now: now); continue }
                            output.append(contentsOf: buffer.prefix(count))
                            if output.count >= 12 { do {
                                let sizes = try NativeLegacyPfxResultDecoder.lengths(output)
                                if output.count > sizes.metadata + sizes.payload + 12 { terminate(.protocolViolation, now: now) }
                            } catch { terminate(.protocolViolation, now: now) } }
                        } else {
                            guard diagnostic.count <= 4096 - count else { terminate(.protocolViolation, now: now); continue }
                            diagnostic.append(contentsOf: buffer.prefix(count))
                            if !stageReported, diagnostic.range(of: Data("cms-crypto-start\n".utf8)) != nil {
                                stageReported = true
                                #if LEGACY_PFX_BRIDGE_TESTING
                                hooks.cryptoStage?(pid)
                                #endif
                            }
                        }
                    } else if count == 0 {
                        drop(descriptor.fd)
                        if isOutput { outputRead = -1; outputEOF = true } else { errorRead = -1; errorEOF = true }
                    } else if errno != EAGAIN && errno != EINTR { terminate(.io, now: now) }
                    _ = buffer.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
                }
            }
        }
        if let error = terminalError { throw error }
        guard !cancelled(), ownerCurrent() else { throw NativeCmsBridgeError.cancelled }
        guard inputOffset == input.count, outputEOF, errorEOF, reaped,
              waitStatus & 0x7f == 0 else { throw NativeCmsBridgeError.childExit }
        let exitCode = (waitStatus >> 8) & 0xff
        #if LEGACY_PFX_BRIDGE_TESTING
        hooks.privateOutput?(output)
        #endif
        let result = try NativeLegacyPfxResultDecoder.decode(output, expected: frame, exitCode: exitCode)
        #if LEGACY_PFX_BRIDGE_TESTING
        hooks.validated?()
        #endif
        guard !cancelled(), ownerCurrent() else { throw NativeCmsBridgeError.cancelled }
        return result
    }
}

// All LDC1 private operations require the shared process-local outer admission gate.
// A compound sign+verify caller must acquire that gate once around the entire workflow
// and use the internal transport there, never nest a second admission.
final class NativeLegacyPfxWorkerParent {
 private let transport: NativeLegacyPfxWorkerTransport
 init(runtime: NativeCmsRuntime) {transport=NativeLegacyPfxWorkerTransport(runtime:runtime)}
 func perform(frame:NativeLegacyPfxFrame,ownerCurrent:()->Bool,cancelled:()->Bool)throws->NativeLegacyPfxJobResult {
  try PrivateCryptoSlotGate.shared.withSlot(current:ownerCurrent,cancelled:cancelled){
   try transport.perform(frame:frame,ownerCurrent:ownerCurrent,cancelled:cancelled)
  }
 }
}
