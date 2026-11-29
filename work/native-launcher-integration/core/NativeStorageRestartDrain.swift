import Foundation

struct NativeStorageRestartOutcome {
 let backend:NativeBackendQuitResult
 let privateDone:Bool,configurationDone:Bool,signingDone:Bool,storageDone:Bool
 var complete:Bool{backend == .reaped && privateDone && configurationDone && signingDone && storageDone}
}
enum NativeStorageRestartDrain {
 // Only OLD session work belongs here. A newly prepared service is registered
 // in the application's separate global drain and is intentionally still live.
 static func wait(lifetime:NativeBackendLifetime,privateWork:DispatchGroup,configuration:DispatchGroup,
                  signing:DispatchGroup,storage:DispatchGroup,deadline:DispatchTime,grace:TimeInterval)->NativeStorageRestartOutcome{
  guard !Thread.isMainThread else{return NativeStorageRestartOutcome(backend:.mainThread,privateDone:false,configurationDone:false,signingDone:false,storageDone:false)}
  let backend=lifetime.waitForQuit(deadline:deadline,grace:grace)
  let privateDone=privateWork.wait(timeout:deadline) == .success
  let configurationDone=configuration.wait(timeout:deadline) == .success
  let signingDone=signing.wait(timeout:deadline) == .success
  let storageDone=storage.wait(timeout:deadline) == .success
  return NativeStorageRestartOutcome(backend:backend,privateDone:privateDone,configurationDone:configurationDone,signingDone:signingDone,storageDone:storageDone)
 }
}
