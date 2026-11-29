import AppKit

// Shared native-window controls only. The original signing-only build remains
// usable without inventing a recipient-policy or historical-reader runtime.
@MainActor protocol NativeLauncherCertificateControls:AnyObject {
 func importCertificate()
 func manageCertificates()
 func presentComposeSignature(_ offer:NativeSigningOffer,complete:@escaping(NativeComposeSignedReceipt?)->Void)
 func presentProtection(_ offer:NativeProtectionOffer,complete:@escaping(NativeProtectionApproval?)->Void)
 func cancel()
 func retire()
 func whenWorkDrained(_ completion:@escaping @Sendable ()->Void)
}
extension NativeLauncherCertificates:NativeLauncherCertificateControls {
 func presentProtection(_ offer:NativeProtectionOffer,complete:@escaping(NativeProtectionApproval?)->Void){complete(nil)}
}
extension NativeLauncherProtectionFacade:NativeLauncherCertificateControls {}
