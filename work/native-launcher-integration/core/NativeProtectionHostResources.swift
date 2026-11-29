import Foundation

// Fixed native resource interpretation only. Values come from the launcher's
// compiled file map, never a renderer/ENV/loaded JSON runtime declaration.
enum NativeProtectionHostResources {
 enum Worker:String {case pfx="SMIMEPrivate",verification="SMIMEVerify",recipient="SMIMERecipientPolicy",legacy="SMIMELegacyRead"}
 static let modules=["NativeProtectionFDs.mjs","NativeProtectionClient.mjs","NativeProtectionBootstrap.mjs",
  "Outlook-Native-Protection.mjs","SmimeProtectedMime.mjs","SmimeProtectionService.mjs","SmimeProtectionRoutes.mjs","LegacyCbcMime.mjs"]
 static func runtime(_ specification:NativeIdentityLaunchSpecification,_ worker:Worker)->NativeCmsRuntime?{
  let node="runtime/\(specification.architecture)/node",entry=worker.rawValue+"/worker-entry.mjs",addon=worker.rawValue+"/build/\(specification.architecture)/cms-worker.node"
  guard specification.nodeSHA256==specification.files[node],let nodeSHA=specification.files[node],let entrySHA=specification.files[entry],let addonSHA=specification.files[addon] else{return nil}
  return NativeCmsRuntime(nodePath:specification.resources.appendingPathComponent(node).path,nodeSHA256:nodeSHA,
   entryPath:specification.resources.appendingPathComponent(entry).path,entrySHA256:entrySHA,
   addonPath:specification.resources.appendingPathComponent(addon).path,addonSHA256:addonSHA,architecture:specification.architecture)
 }
 static func complete(_ specification:NativeIdentityLaunchSpecification)->Bool{
  guard specification.protection,specification.signing,
   modules.allSatisfy({specification.files[$0] != nil}),
   specification.files["protection-native/\(specification.architecture)/private-protection-lanes.node"] != nil,
   runtime(specification,.pfx) != nil,runtime(specification,.verification) != nil,runtime(specification,.recipient) != nil else{return false}
  return !specification.legacyRead || runtime(specification,.legacy) != nil
 }
}
