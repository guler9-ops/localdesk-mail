import Foundation

// Captured by the actual native launcher for its OLD backend instance and OLD
// work groups. No Codable initializer, path, caller outcome or Node authority.
final class NativeStorageLegacyBackend {
 private let lifetime:NativeBackendLifetime
 private let process:NativeIdentityServerProcess
 private let privateWork:DispatchGroup,configuration:DispatchGroup,signing:DispatchGroup,storage:DispatchGroup
 private let lock=NSLock()
 private var used=false
 init(lifetime:NativeBackendLifetime,process:NativeIdentityServerProcess,privateWork:DispatchGroup,configuration:DispatchGroup,signing:DispatchGroup,storage:DispatchGroup){
  self.lifetime=lifetime;self.process=process;self.privateWork=privateWork;self.configuration=configuration;self.signing=signing;self.storage=storage
 }
 func matches(_ process:NativeIdentityServerProcess)->Bool{self.process===process && lifetime.ownsInstalled(process)}
 func stopAndWait(offer:String,deadline:DispatchTime,grace:TimeInterval)throws->NativeStorageLegacyDrain{
  guard !Thread.isMainThread,lifetime.ownsInstalled(process) else{throw StorageFailure("legacy-backend-drain","Die bisherige Ablage muss zuerst sicher beendet werden.")}
  lock.lock();guard !used else{lock.unlock();throw StorageFailure("legacy-backend-drain","Dieser Abschluss wurde bereits verwendet.")};used=true;lock.unlock()
  lifetime.requestQuit()
  let outcome=NativeStorageRestartDrain.wait(lifetime:lifetime,privateWork:privateWork,configuration:configuration,signing:signing,storage:storage,deadline:deadline,grace:grace)
  guard outcome.complete,lifetime.ownsInstalled(process) else{throw StorageFailure("legacy-backend-drain","Der bisherige Mailbetrieb ist noch nicht sicher beendet. Die Ablage wurde nicht übernommen.")}
  return NativeStorageLegacyDrain(offer:offer)
 }
}

final class NativeStorageLegacyDrain {
 private let offer:String,created=DispatchTime.now().uptimeNanoseconds,lock=NSLock()
 private var used=false
 fileprivate init(offer:String){self.offer=offer}
 func consume(offer:String)throws{
  lock.lock();defer{lock.unlock()};let now=DispatchTime.now().uptimeNanoseconds
  guard !used,self.offer==offer,now>=created,now-created<=120_000_000_000 else{throw StorageFailure("legacy-backend-drain","Der sichere Abschluss passt nicht mehr zu dieser Vorschau.")};used=true
 }
}
