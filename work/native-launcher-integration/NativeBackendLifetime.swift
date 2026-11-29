import Foundation

// Native process ownership only, never account or storage authorization.
enum NativeBackendQuitResult:Equatable {case reaped,notRetired,timedOut,unconfirmed,mainThread,busy}
final class NativeBackendLaunch:@unchecked Sendable {
 fileprivate weak var owner:NativeBackendLifetime?
 fileprivate let id=UUID()
 fileprivate init(_ owner:NativeBackendLifetime){self.owner=owner}
 var current:Bool{owner?.current(self) ?? false}
 func observed(_ process:NativeIdentityServerProcess){
  guard let owner=owner else{return};owner.observe(self,process)
 }
 func exited(_ status:Int32){owner?.didExit(self,status)}
 func complete(){owner?.complete(self)}
}
final class NativeBackendLifetime:@unchecked Sendable {
 private final class Record {
  var complete=false,installed=false,status:Int32?,process:NativeIdentityServerProcess?
  var observed=false
 }
 private let lock=NSLock(),drainLock=NSLock(),launches=DispatchGroup(),exits=DispatchGroup()
 private var retired=false,protocolFailure=false,records=[UUID:Record]()
 private var quarantined=[ObjectIdentifier:NativeIdentityServerProcess]()
 func beginLaunch()->NativeBackendLaunch?{
  lock.lock();defer{lock.unlock()}
  guard !retired,!protocolFailure,records.count<16 else{return nil}
  let ticket=NativeBackendLaunch(self);records[ticket.id]=Record();launches.enter();return ticket
 }
 fileprivate func current(_ ticket:NativeBackendLaunch)->Bool{
  lock.lock();defer{lock.unlock()};return ticket.owner===self && !retired && !protocolFailure && records[ticket.id] != nil && records[ticket.id]?.status == nil
 }
 fileprivate func observe(_ ticket:NativeBackendLaunch,_ process:NativeIdentityServerProcess){
  lock.lock()
  guard ticket.owner===self,let record=records[ticket.id],!record.complete else{
   protocolFailure=true;quarantined[ObjectIdentifier(process)]=process;lock.unlock();return
  }
  if let previous=record.process {
   if previous !== process{protocolFailure=true;quarantined[ObjectIdentifier(process)]=process}
   lock.unlock();return
  }
  record.process=process;record.observed=true;exits.enter()
  lock.unlock()
 }
 fileprivate func didExit(_ ticket:NativeBackendLaunch,_ status:Int32){
  lock.lock()
  guard ticket.owner===self,let record=records[ticket.id],record.observed else{protocolFailure=true;lock.unlock();return}
  if let previous=record.status{if previous != status{protocolFailure=true};lock.unlock();return}
  record.status=status;lock.unlock();exits.leave()
 }
 fileprivate func complete(_ ticket:NativeBackendLaunch){
  lock.lock();guard ticket.owner===self,let record=records[ticket.id],!record.complete else{lock.unlock();return}
  record.complete=true;lock.unlock();launches.leave()
 }
 // Main installation claims only UI ownership. No process query/RPC under lock.
 func install(_ ticket:NativeBackendLaunch,process:NativeIdentityServerProcess)->Bool{
  lock.lock();defer{lock.unlock()}
  guard ticket.owner===self,!retired,!protocolFailure,let record=records[ticket.id],record.complete,
        !record.installed,record.status==nil,record.process===process else{return false}
  record.installed=true;return true
 }
 // Immediate local cancellation only. Process actions and waits are off-main.
 func ownsInstalled(_ process:NativeIdentityServerProcess)->Bool{
  lock.lock();defer{lock.unlock()}
  return !protocolFailure && records.values.contains{$0.complete && $0.installed && $0.observed && $0.process===process}
 }
 func requestQuit(){lock.lock();retired=true;lock.unlock()}
 private func snapshot()->(Bool,Bool,[NativeIdentityServerProcess],[Int32?]){
  lock.lock();defer{lock.unlock()}
  let rows=Array(records.values)
  return(retired,protocolFailure,rows.compactMap{$0.process}+Array(quarantined.values),rows.filter{$0.observed}.map{$0.status})
 }
 func waitForQuit(deadline:DispatchTime,grace:TimeInterval=0.3)->NativeBackendQuitResult{
  guard !Thread.isMainThread else{return .mainThread}
  guard drainLock.try() else{return .busy};defer{drainLock.unlock()}
  let initial=snapshot();guard initial.0 else{return .notRetired}
  for process in initial.2{try? process.standardInput.close()}
  if launches.wait(timeout:deadline) != .success{
   for process in snapshot().2{process.terminate()};return .timedOut
  }
  let captured=snapshot(),processes=captured.2
  if captured.1{
   for process in processes{process.terminate()}
   for process in processes{guard process.waitForExit(timeout:deadline) else{return .timedOut}}
   return .unconfirmed
  }
  for process in processes{try? process.standardInput.close()}
  let now=DispatchTime.now().uptimeNanoseconds,end=deadline.uptimeNanoseconds
  let seconds=grace.isFinite ? min(max(grace,0),2):0
  let graceEnd=DispatchTime(uptimeNanoseconds:min(end,now+UInt64(seconds*1_000_000_000)))
  if exits.wait(timeout:graceEnd) != .success{for process in processes{process.terminate()}}
  guard exits.wait(timeout:deadline) == .success else{return .timedOut}
  let final=snapshot()
  guard !final.1,final.3.allSatisfy({if let raw=$0{return raw>=0};return false}) else{return .unconfirmed}
  return .reaped
 }
}
