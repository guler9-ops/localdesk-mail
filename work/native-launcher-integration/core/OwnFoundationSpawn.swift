import Foundation
import Darwin

enum OwnFoundationSpawn {
    enum Failure: Error { case descriptor }
    static func makeAndRun(waitDeadline:DispatchTime,cancelled:()->Bool,
        validate:() throws->Bool,_ factory:()->(Process,[Pipe])) throws -> (Process,[Pipe]) {
        guard !Thread.isMainThread else {throw OwnSpawnError.mainThread}
        let (process,pipes)=try OwnSpawnCoordinator.shared.withDescriptorPreparation {
            let (process,pipes)=factory()
            do {
                for pipe in pipes {for handle in [pipe.fileHandleForReading,pipe.fileHandleForWriting] {
                    let fd=handle.fileDescriptor,flags=fcntl(handle.fileDescriptor,F_GETFD)
                    guard flags>=0,fcntl(fd,F_SETFD,flags|FD_CLOEXEC)==0 else{throw Failure.descriptor}
                }}
                // A helper may close stdin before the parent writes. Suppress
                // SIGPIPE only on our own writer so FileHandle can throw EPIPE
                // and the caller can reap the helper; never change global signals.
                for pipe in pipes {
                    let writer=pipe.fileHandleForWriting.fileDescriptor
                    guard fcntl(writer,F_SETNOSIGPIPE,1)==0,fcntl(writer,F_GETNOSIGPIPE)==1 else{throw Failure.descriptor}
                }
                return(process,pipes)
            }catch{
                for pipe in pipes {try? pipe.fileHandleForReading.close();try? pipe.fileHandleForWriting.close()}
                throw error
            }
        }
        do {
            try OwnSpawnCoordinator.shared.withValidatedSpawn(waitDeadline:waitDeadline,cancelled:cancelled,validate:validate) {
                try process.run()
            }
            return(process,pipes)
        }catch{
            // Only already-CLOEXEC handles survive the preparation phase.
            for pipe in pipes {try? pipe.fileHandleForReading.close();try? pipe.fileHandleForWriting.close()}
            throw error
        }
    }
}
