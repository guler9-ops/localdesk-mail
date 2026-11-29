import Foundation
import Darwin
@main struct CheckRecipientPolicy {
 static func run()throws{
  let directory=URL(fileURLWithPath:CommandLine.arguments[1])
  let cases=try JSONSerialization.jsonObject(with:Data(contentsOf:directory.appendingPathComponent("cases.json"))) as! [[String:Any]]
  for row in cases {
   let leaf=try Data(contentsOf:directory.appendingPathComponent(row["leaf"] as! String)),anchor=try Data(contentsOf:directory.appendingPathComponent(row["anchor"] as! String))
   let intermediate=try (row["intermediates"] as? [String] ?? []).map{try Data(contentsOf:directory.appendingPathComponent($0))}
   let expected=row["expected"] as! String,now=Date().addingTimeInterval(row["offset"] as? Double ?? 0)
   do {
    let proofs=try NativeRecipientPolicy.check(inputs:[NativeRecipientInput(mailbox:"recipient@example.invalid",certificateDER:leaf)],anchors:[anchor],intermediates:intermediate,runtime:NativeRecipientFixturePins.actual,now:now,current:{true},cancelled:{false})
    precondition(expected=="pass","Unexpected recipient authorization: \(row["leaf"] as! String) offset \(row["offset"] ?? 0)")
    precondition(proofs.count==1 && proofs[0].certificateDER==leaf && proofs[0].mailbox=="recipient@example.invalid" && proofs[0].chainFingerprints.count==2+intermediate.count)
   }catch NativeRecipientPolicyError.denied(let code){precondition(code==expected,"Wrong recipient policy rejection")}
  }
  let leaf=try Data(contentsOf:directory.appendingPathComponent("valid.der")),root=try Data(contentsOf:directory.appendingPathComponent("root.der"))
  let batch=try NativeRecipientPolicy.check(inputs:[NativeRecipientInput(mailbox:"recipient@example.invalid",certificateDER:leaf),NativeRecipientInput(mailbox:"alias@example.invalid",certificateDER:leaf)],anchors:[root],runtime:NativeRecipientFixturePins.actual,current:{true},cancelled:{false})
  precondition(batch.count==2 && batch[0].fingerprint==batch[1].fingerprint && batch[1].mailbox=="alias@example.invalid")
  // Same cert may cover multiple explicit SAN aliases, but duplicate requested
  // mailbox identities must not silently change the visible recipient count.
  do{_=try NativeRecipientFrame(inputs:[NativeRecipientInput(mailbox:"recipient@example.invalid",certificateDER:leaf),NativeRecipientInput(mailbox:"recipient@example.invalid",certificateDER:leaf)],anchors:[root]);preconditionFailure("Duplicate recipient request accepted")}catch{}
  do{_=try NativeRecipientPolicy.check(inputs:[NativeRecipientInput(mailbox:"recipient@example.invalid",certificateDER:leaf)],anchors:[root],runtime:NativeRecipientFixturePins.actual,current:{false},cancelled:{false});preconditionFailure("Cancellation ignored")}catch NativeRecipientPolicyError.cancelled{}
  print("PASS actual native RCP1/OpenSSL X509_STORE_CTX: configured-only PKIX/purpose/SAN/RSA/KU/EKU/time/critical/nameConstraints; no keychain/network")
 }
 static func main(){let done=DispatchSemaphore(value:0);DispatchQueue.global().async{do{try run()}catch{fputs("Own native recipient-policy fixture failed: \(error)\n",stderr);exit(1)};done.signal()};precondition(done.wait(timeout:.now()+180) == .success)}
}
