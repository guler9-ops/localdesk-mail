import Foundation
import CryptoKit
import CoreFoundation

enum NativeRecipientPolicyError: Error { case input, protocolViolation, cancelled, denied(String) }
enum NativeRecipientOperation: String { case policy }
enum NativeRecipientProfile: String { case encryption = "rsa-smime-encrypt-policy-v1" }
struct NativeRecipientInput { let mailbox: String; let certificateDER: Data }
struct NativeRecipientProof {
 let mailbox: String, fingerprint: String
 let certificateDER: Data
 let chainFingerprints: [String]
 let checkedAt: Date
 fileprivate init(input: NativeRecipientInput, fingerprint: String, chain: [String], seconds: Int) {
  mailbox=input.mailbox;certificateDER=input.certificateDER;self.fingerprint=fingerprint;chainFingerprints=chain;checkedAt=Date(timeIntervalSince1970:Double(seconds))
 }
}
private func recipientHash(_ bytes: Data) -> String { SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined() }
struct NativeRecipientFrame {
 let jobID:String, operation=NativeRecipientOperation.policy, profile=NativeRecipientProfile.encryption, inputDigest:String
 let inputs:[NativeRecipientInput], anchors:[Data], intermediates:[Data], seconds:Int
 private let bytes:Data
 var frameBytes:Data { bytes }
 init(inputs:[NativeRecipientInput],anchors:[Data],intermediates:[Data]=[],now:Date=Date()) throws {
  guard !inputs.isEmpty, inputs.count<=32, Set(inputs.map{$0.mailbox}).count==inputs.count, !anchors.isEmpty, anchors.count<=16, intermediates.count<=16, now.timeIntervalSince1970.isFinite, now.timeIntervalSince1970>=1577836800, now.timeIntervalSince1970<=4102444800 else {throw NativeRecipientPolicyError.input}
  for input in inputs {guard input.mailbox==input.mailbox.lowercased(), input.mailbox.utf8.count<=254, input.mailbox.range(of:#"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$"#,options:.regularExpression) != nil else{throw NativeRecipientPolicyError.input}}
  let certificates=inputs.map{$0.certificateDER}+anchors+intermediates
  guard certificates.allSatisfy({!$0.isEmpty && $0.count<=65536}) else{throw NativeRecipientPolicyError.input}
  self.inputs=inputs;self.anchors=anchors;self.intermediates=intermediates;seconds=Int(now.timeIntervalSince1970.rounded(.down));jobID=UUID().uuidString.lowercased()
  var segments:[(String,Data)]=[("time",Data(String(seconds).utf8))]
  for input in inputs {segments.append(("mailbox",Data(input.mailbox.utf8)));segments.append(("recipient",input.certificateDER))}
  segments += anchors.map{("anchor",$0)}+intermediates.map{("intermediate",$0)}
  let payload=segments.reduce(into:Data()){$0.append($1.1)};guard payload.count<=512*1024 else{throw NativeRecipientPolicyError.input}
  var binding=Data("RCP1\0policy\0rsa-smime-encrypt-policy-v1\0\(jobID)\0".utf8)
  for (role,data) in segments {binding.append(Data("\(role)\0\(data.count)\0\(recipientHash(data))\n".utf8))}
  inputDigest=recipientHash(binding)
  let descriptors=segments.map{"{\"role\":\"\($0.0)\",\"length\":\($0.1.count),\"sha256\":\"\(recipientHash($0.1))\"}"}.joined(separator:",")
  let metadata=Data("{\"v\":1,\"jobId\":\"\(jobID)\",\"operation\":\"policy\",\"profile\":\"rsa-smime-encrypt-policy-v1\",\"segments\":[\(descriptors)],\"inputDigest\":\"\(inputDigest)\"}".utf8)
  guard metadata.count<=16384 else{throw NativeRecipientPolicyError.input}
  var result=Data("RCP1".utf8)
  for length in [metadata.count,payload.count]{var big=UInt32(length).bigEndian;withUnsafeBytes(of:&big){result.append(contentsOf:$0)}}
  result.append(metadata);result.append(payload);bytes=result
 }
}
enum NativeRecipientWorkerResult {case verified([NativeRecipientProof]), failed(String)}
struct NativeRecipientResultDecoder {
 static let payloadMax=0,metadataMax=65536,frameMax=metadataMax+12
 static func lengths(_ bytes:Data)throws->(metadata:Int,payload:Int){
  guard bytes.count>=12,bytes.prefix(4)==Data("RCP1".utf8) else{throw NativeRecipientPolicyError.protocolViolation}
  let b=[UInt8](bytes.prefix(12));func value(_ p:Int)->Int{Int(b[p])<<24|Int(b[p+1])<<16|Int(b[p+2])<<8|Int(b[p+3])}
  let m=value(4),n=value(8);guard m>0,m<=metadataMax,n==0 else{throw NativeRecipientPolicyError.protocolViolation};return(m,n)
 }
 static func decode(_ bytes:Data,expected:NativeRecipientFrame,exitCode:Int32)throws->NativeRecipientWorkerResult{
  let length=try lengths(bytes);guard bytes.count==length.metadata+12 else{throw NativeRecipientPolicyError.protocolViolation}
  let row=try NativeRecipientJSON.object(bytes.subdata(in:12..<bytes.count))
  func exact(_ value:[String:Any],_ keys:[String])->Bool{value.count==keys.count && keys.allSatisfy{value[$0] != nil}}
  func integer(_ value:Any?)->Int?{guard let n=value as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID() else{return nil};return n.intValue}
  guard integer(row["v"])==1,row["jobId"] as? String==expected.jobID,row["operation"] as? String==expected.operation.rawValue,row["profile"] as? String==expected.profile.rawValue,row["inputDigest"] as? String==expected.inputDigest else{throw NativeRecipientPolicyError.protocolViolation}
  if row["state"] as? String=="failed"{
   guard exitCode==2,exact(row,["v","jobId","operation","profile","inputDigest","state","errorCode"]),let code=row["errorCode"] as? String,["protocol","limit","identity","mailbox","policy","chain","crypto","io"].contains(code) else{throw NativeRecipientPolicyError.protocolViolation};return .failed(code)
  }
  guard exitCode==0,row["state"] as? String=="complete",exact(row,["v","jobId","operation","profile","inputDigest","state","resultDigest","resultLength","facts"]),row["resultDigest"] as? String==recipientHash(Data()),integer(row["resultLength"])==0,let facts=row["facts"] as? [String:Any],exact(facts,["recipients"]),let recipients=facts["recipients"] as? [[String:Any]],recipients.count==expected.inputs.count else{throw NativeRecipientPolicyError.protocolViolation}
  let allowed=Set((expected.inputs.map{$0.certificateDER}+expected.anchors+expected.intermediates).map(recipientHash)),anchorIDs=Set(expected.anchors.map(recipientHash))
  var proofs=[NativeRecipientProof]()
  for (index,value) in recipients.enumerated(){
   let input=expected.inputs[index],fingerprint=recipientHash(input.certificateDER)
   guard exact(value,["chain","purpose","mailbox","fingerprint","checkedAt","revocation","chainFingerprints"]),value["chain"] as? String=="valid",value["purpose"] as? String=="smime-encrypt",value["mailbox"] as? String==input.mailbox,value["fingerprint"] as? String==fingerprint,integer(value["checkedAt"])==expected.seconds,value["revocation"] as? String=="not-checked",let chain=value["chainFingerprints"] as? [String],chain.count>=2,chain.count<=18,chain.first==fingerprint,chain.last.map({anchorIDs.contains($0)})==true,Set(chain).count==chain.count,chain.allSatisfy({allowed.contains($0)}) else{throw NativeRecipientPolicyError.protocolViolation}
   proofs.append(NativeRecipientProof(input:input,fingerprint:fingerprint,chain:chain,seconds:expected.seconds))
  };return .verified(proofs)
 }
}
enum NativeRecipientPolicy {
 static func check(inputs:[NativeRecipientInput],anchors:[Data],intermediates:[Data]=[],runtime:NativeCmsRuntime,now:Date=Date(),current:()->Bool,cancelled:()->Bool)throws->[NativeRecipientProof]{
  guard !Thread.isMainThread,current(),!cancelled() else{throw NativeRecipientPolicyError.cancelled}
  let frame=try NativeRecipientFrame(inputs:inputs,anchors:anchors,intermediates:intermediates,now:now)
  let result=try NativeRecipientWorkerParent(runtime:runtime).perform(frame:frame,ownerCurrent:current,cancelled:cancelled)
  guard current(),!cancelled() else{throw NativeRecipientPolicyError.cancelled}
  switch result {case .verified(let proofs):return proofs;case .failed(let code):throw NativeRecipientPolicyError.denied(code)}
 }
}
