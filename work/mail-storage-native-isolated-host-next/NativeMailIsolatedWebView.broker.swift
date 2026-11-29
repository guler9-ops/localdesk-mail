import Foundation
import AppKit
import WebKit

// Transport implementation is supplied only by the admitted native caller.
// No JavaScript name, environment variable or HTTP parameter selects a broker.
@available(macOS 14.0, *)
protocol NativeMailDocumentBroker: AnyObject {
 func receive(_ body:Any, document:NativeMailIsolatedWebView, completion:@escaping(Any?,String?)->Void)
 func synchronous(_ body:Any, document:NativeMailIsolatedWebView)->[String:Any]
 func lostDocument(_ document:NativeMailIsolatedWebView)
}

@available(macOS 14.0, *)
final class NativeMailIsolatedWebView: NSObject, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandlerWithReply {
 private(set) var view:WKWebView!
 let profileId:String
 let clientId=UUID().uuidString.lowercased()
 let generation=UUID().uuidString.lowercased()
 let contextHandle=UUID().uuidString.lowercased()
 let documentNonce=UUID().uuidString.lowercased()
 let origin:String
 let buildId:String
 private let entryURL:URL
 private let lease:NativeMailProfileLease
 private let control:NativeMailApiOwnerControl
 private let broker:NativeMailDocumentBroker
 private var loading=false, responseAccepted=false, committed=false, revoked=false
 private var observations:[NSObjectProtocol]=[]
 private var seal:String?,scopeKey:String?
 private var userDialogOpen=false

 init(lease:NativeMailProfileLease,control:NativeMailApiOwnerControl,entryURL:URL,buildId:String,pairingKey:String,broker:NativeMailDocumentBroker,admitted:()->Bool)throws{
  precondition(Thread.isMainThread)
  guard admitted(),lease.isLive,control.isLive,pairingKey.utf8.count==64,pairingKey.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),
        let parts=URLComponents(url:entryURL,resolvingAgainstBaseURL:false),parts.scheme=="http",parts.host=="127.0.0.1",let port=parts.port,(1024...65535).contains(port),parts.path=="/",parts.query==nil,parts.fragment==nil,parts.user==nil,parts.password==nil,
        buildId.utf8.count==64,buildId.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}) else{throw NativeMailProfileFailure.unavailable}
  guard lease.claimSingleDocument() else{throw NativeMailProfileFailure.busy}
  self.lease=lease;self.control=control;self.entryURL=entryURL;self.buildId=buildId;self.broker=broker
  profileId=lease.identifier.uuidString.lowercased();origin="http://127.0.0.1:\(port)"
  let configuration=WKWebViewConfiguration()
  // Never default(), nonPersistent(), a browser profile or an editable page ID.
  configuration.websiteDataStore=WKWebsiteDataStore(forIdentifier:lease.identifier)
  configuration.preferences.javaScriptCanOpenWindowsAutomatically=false
  configuration.defaultWebpagePreferences.allowsContentJavaScript=true
  let json=try JSONSerialization.data(withJSONObject:["version":1,"documentNonce":documentNonce],options:[.sortedKeys])
  // The original UI consumes this same sessionStorage key. Pairing alone
  // grants no source/profile/API-owner capability.
  let script="sessionStorage.setItem('outlook-bridge-key','"+pairingKey+"');Object.defineProperty(window,'__outlookNativeMailStorageConfig',{value:Object.freeze("+String(decoding:json,as:UTF8.self)+"),writable:false,configurable:false});"
  configuration.userContentController.addUserScript(WKUserScript(source:script,injectionTime:.atDocumentStart,forMainFrameOnly:true))
  view=WKWebView(frame:.zero,configuration:configuration)
  super.init()
  configuration.userContentController.addScriptMessageHandler(self,contentWorld:.page,name:"outlookMailStorageSource")
  view.navigationDelegate=self;view.uiDelegate=self;view.allowsBackForwardNavigationGestures=false
  // Suspended generations cannot silently become live again after waking.
  observations.append(NSWorkspace.shared.notificationCenter.addObserver(forName:NSWorkspace.willSleepNotification,object:nil,queue:.main){[weak self]_ in self?.revoke()})
 }

 var identity:[String:String]{["clientId":clientId,"generation":generation,"origin":origin,"profileId":profileId,"buildId":buildId]}
 var isLive:Bool{precondition(Thread.isMainThread);return !revoked && committed && responseAccepted && lease.isLive && view.url==entryURL}
 func load()throws{precondition(Thread.isMainThread);guard !loading,!revoked,lease.isLive,control.isLive else{throw NativeMailProfileFailure.unavailable};loading=true;view.load(URLRequest(url:entryURL,cachePolicy:.reloadIgnoringLocalCacheData))}

 // A single owned view is the entire possible document population. Navigation,
 // child frames/popups and workers are disallowed, not merely omitted in census.
 func acquireSeal(scope:String)throws->String{precondition(Thread.isMainThread);guard isLive,!userDialogOpen,seal==nil,!scope.isEmpty,scope.utf8.count<=1024 else{throw NativeMailProfileFailure.unavailable};let value=UUID().uuidString.lowercased();seal=value;scopeKey=scope;return value}
 func assertSeal(_ handle:String,scope:String)->Bool{isLive && seal==handle && scopeKey==scope}
 func holdsSeal(_ handle:String)->Bool{isLive && seal==handle}
 func releaseSeal(_ handle:String)throws{guard isLive,seal==handle else{throw NativeMailProfileFailure.unavailable};seal=nil;scopeKey=nil}
 func ownsFrame(_ frame:WKFrameInfo)->Bool{frame.isMainFrame && frame.request.url==entryURL && frame.securityOrigin.protocol=="http" && frame.securityOrigin.host=="127.0.0.1" && frame.securityOrigin.port==entryURL.port}

 func userContentController(_ userContentController:WKUserContentController,didReceive message:WKScriptMessage,replyHandler:@escaping(Any?,String?)->Void){
  guard isLive,message.webView===view,ownsFrame(message.frameInfo),message.name=="outlookMailStorageSource" else{replyHandler(nil,"Native document unavailable");return}
  broker.receive(message.body,document:self,completion:replyHandler)
 }
 func webView(_ webView:WKWebView,runJavaScriptTextInputPanelWithPrompt prompt:String,defaultText:String?,initiatedByFrame frame:WKFrameInfo,completionHandler:@escaping(String?)->Void){
  let prefix="outlookMailStorageSource/v1:"
  guard webView===view,isLive,ownsFrame(frame) else{completionHandler(nil);return}
  if !prompt.hasPrefix(prefix){
   let field=NSTextField(string:defaultText ?? "");field.frame=NSRect(x:0,y:0,width:360,height:24)
   presentDialog(prompt,confirm:true,accessory:field){[weak self] accepted in completionHandler(accepted && self?.isLive==true ? field.stringValue:nil)};return
  }
  guard prompt.utf8.count<=256*1024,let body=String(prompt.dropFirst(prefix.count)).data(using:.utf8),let value=try? JSONSerialization.jsonObject(with:body) else{completionHandler(nil);return}
  let result=broker.synchronous(value,document:self)
  guard let bytes=try? JSONSerialization.data(withJSONObject:result,options:[.sortedKeys]) else{completionHandler(nil);return}
  completionHandler(String(decoding:bytes,as:UTF8.self))
 }
 private func externalUserLink(_ action:WKNavigationAction)->Bool{
  guard isLive,seal==nil,action.navigationType == .linkActivated,ownsFrame(action.sourceFrame),let url=action.request.url,let parts=URLComponents(url:url,resolvingAgainstBaseURL:false),["http","https"].contains(parts.scheme ?? ""),parts.user==nil,parts.password==nil,url != entryURL else{return false}
  _ = NSWorkspace.shared.open(url);return true
 }
 func webView(_ webView:WKWebView,decidePolicyFor navigationAction:WKNavigationAction,decisionHandler:@escaping(WKNavigationActionPolicy)->Void){
  if externalUserLink(navigationAction){decisionHandler(.cancel);return}
  guard !revoked,!committed,loading,navigationAction.targetFrame?.isMainFrame==true,navigationAction.request.url==entryURL,navigationAction.navigationType == .other else{decisionHandler(.cancel);if navigationAction.targetFrame?.isMainFrame==true{revoke()};return}
  decisionHandler(.allow)
 }
 func webView(_ webView:WKWebView,decidePolicyFor navigationResponse:WKNavigationResponse,decisionHandler:@escaping(WKNavigationResponsePolicy)->Void){
  guard !revoked,!responseAccepted,navigationResponse.isForMainFrame,navigationResponse.response.url==entryURL,
        let response=navigationResponse.response as? HTTPURLResponse,response.statusCode==200,response.mimeType=="text/html",
        let csp=response.value(forHTTPHeaderField:"Content-Security-Policy") else{decisionHandler(.cancel);revoke();return}
  let directives=csp.split(separator:";").map{$0.trimmingCharacters(in:.whitespacesAndNewlines).split(whereSeparator:{$0.isWhitespace}).map(String.init)}
  // Require exact denial directives, not substring matches such as noneX.
  guard directives.filter({$0.first=="worker-src"})==[["worker-src","'none'"]],directives.filter({$0.first=="frame-src"})==[["frame-src","'none'"]],directives.filter({$0.first=="object-src"})==[["object-src","'none'"]] else{decisionHandler(.cancel);revoke();return}
  responseAccepted=true;decisionHandler(.allow)
 }
 func webView(_ webView:WKWebView,didCommit navigation:WKNavigation!){guard !revoked,responseAccepted,!committed,view.url==entryURL else{revoke();return};committed=true}
 func webView(_ webView:WKWebView,didFail navigation:WKNavigation!,withError error:Error){revoke()}
 func webView(_ webView:WKWebView,didFailProvisionalNavigation navigation:WKNavigation!,withError error:Error){revoke()}
 func webViewWebContentProcessDidTerminate(_ webView:WKWebView){revoke()}
 func webView(_ webView:WKWebView,createWebViewWith configuration:WKWebViewConfiguration,for navigationAction:WKNavigationAction,windowFeatures:WKWindowFeatures)->WKWebView?{_ = externalUserLink(navigationAction);return nil}
 private func presentDialog(_ message:String,confirm:Bool,accessory:NSView?=nil,completion:@escaping(Bool)->Void){
  precondition(Thread.isMainThread)
  guard isLive,!userDialogOpen,seal==nil,let window=view.window else{completion(false);return}
  userDialogOpen=true
  let alert=NSAlert();alert.alertStyle = .informational;alert.messageText=String(message.prefix(8192));alert.accessoryView=accessory
  alert.addButton(withTitle:"OK");if confirm{alert.addButton(withTitle:Locale.preferredLanguages.first?.hasPrefix("de")==true ? "Abbrechen":"Cancel")}
  alert.beginSheetModal(for:window){[weak self] response in
   guard let self else{completion(false);return};self.userDialogOpen=false;completion(response == .alertFirstButtonReturn && self.isLive)
  }
 }
 func webView(_ webView:WKWebView,runJavaScriptAlertPanelWithMessage message:String,initiatedByFrame frame:WKFrameInfo,completionHandler:@escaping()->Void){
  guard webView===view,isLive,ownsFrame(frame) else{completionHandler();return};presentDialog(message,confirm:false){_ in completionHandler()}
 }
 func webView(_ webView:WKWebView,runJavaScriptConfirmPanelWithMessage message:String,initiatedByFrame frame:WKFrameInfo,completionHandler:@escaping(Bool)->Void){
  guard webView===view,isLive,ownsFrame(frame) else{completionHandler(false);return};presentDialog(message,confirm:true,completion:completionHandler)
 }

 // Called after the actual Prelude cleanup on graceful shutdown. Involuntary
 // loss revokes immediately; it never asserts that pending source work rolled back.
 func revoke(){precondition(Thread.isMainThread);guard !revoked else{return};revoked=true;seal=nil;scopeKey=nil;broker.lostDocument(self);view.stopLoading()}
 func destroyAfterRevocation(){precondition(Thread.isMainThread);revoke();view.configuration.userContentController.removeScriptMessageHandler(forName:"outlookMailStorageSource",contentWorld:.page);view.navigationDelegate=nil;view.uiDelegate=nil;view.removeFromSuperview();view=nil;lease.retire()}
 deinit{for token in observations{NSWorkspace.shared.notificationCenter.removeObserver(token)}}
}
