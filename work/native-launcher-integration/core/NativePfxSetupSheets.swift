import AppKit
import UniformTypeIdentifiers

enum NativePfxPasswordEntryError: LocalizedError {
 case empty,tooLong,invalid
 var errorDescription:String? {
  switch self {
  case .empty:return "Gib das Passwort der Zertifikatdatei ein."
  case .tooLong:return "Dieses Passwort ist für den Zertifikatimport zu lang."
  case .invalid:return "Das Passwort enthält ein nicht unterstütztes Zeichen."
  }
 }
}

@MainActor private final class NativePfxSheetReply<Value> {
 private var handler:((Value?)->Void)?
 init(_ handler:@escaping(Value?)->Void){self.handler=handler}
 func finish(_ value:Value?){let callback=handler;handler=nil;callback?(value)}
}

// Main-thread presentation only. uiCurrent is a local cancellation/generation
// predicate, never blocking server IPC. Authoritative account/PFX checks run
// off the UI thread in the broker before any identity is granted or persisted.
@MainActor final class NativePfxSetupSheets {
 private weak var parent:NSWindow?
 private var generation:UInt64=0
 private var panel:NSOpenPanel?
 private var alert:NSAlert?
 private var fileReply:NativePfxSheetReply<URL>?
 private var passwordReply:NativePfxSheetReply<Result<Data,NativePfxPasswordEntryError>>?
 private weak var passwordField:NSSecureTextField?
 init(parent:NSWindow){self.parent=parent}
 func chooseFile(uiCurrent:@escaping()->Bool,complete:@escaping(URL?)->Void) {
  guard let parent=parent,parent.isVisible,parent.attachedSheet==nil,panel==nil,alert==nil,uiCurrent() else{complete(nil);return}
  generation &+= 1;let serial=generation
  let picker=NSOpenPanel();picker.canChooseFiles=true;picker.canChooseDirectories=false
  picker.allowsMultipleSelection=false;picker.resolvesAliases=true
  let types=[UTType(filenameExtension:"p12"),UTType(filenameExtension:"pfx")].compactMap{$0}
  if !types.isEmpty {picker.allowedContentTypes=types}
  picker.message="Wähle deine passwortgeschützte Zertifikatdatei (.p12 oder .pfx)."
  let reply=NativePfxSheetReply(complete)
  picker.prompt="Datei auswählen";panel=picker;fileReply=reply
  guard generation==serial,panel===picker,parent.isVisible,parent.attachedSheet==nil,uiCurrent() else{cancel();return}
  picker.beginSheetModal(for:parent){[weak self] result in
   picker.orderOut(nil)
   guard let self=self else{reply.finish(nil);return}
   guard self.generation==serial,self.panel===picker else{reply.finish(nil);return}
   self.panel=nil;self.fileReply=nil
   reply.finish(result == .OK && uiCurrent() ? picker.url:nil)
  }
 }
 func password(mailbox:String,fileName:String,uiCurrent:@escaping()->Bool,complete:@escaping(Result<Data,NativePfxPasswordEntryError>?)->Void) {
  guard let parent=parent,parent.isVisible,parent.attachedSheet==nil,panel==nil,alert==nil,uiCurrent() else{complete(nil);return}
  generation &+= 1;let serial=generation
  let prompt=NSAlert();prompt.messageText="Zertifikatdatei entsperren"
  prompt.informativeText="Konto: \(mailbox)\nDatei: \(fileName)\nGib das Passwort dieser Datei ein. Es wird nicht gespeichert."
  prompt.addButton(withTitle:"Prüfen");prompt.addButton(withTitle:"Abbrechen")
  let input=NSSecureTextField(frame:NSRect(x:0,y:0,width:330,height:26))
  input.placeholderString="Passwort der Zertifikatdatei";input.setAccessibilityLabel("Passwort der Zertifikatdatei")
  let reply=NativePfxSheetReply(complete)
  prompt.accessoryView=input;alert=prompt;passwordReply=reply;passwordField=input
  prompt.window.initialFirstResponder=input
  guard generation==serial,alert===prompt,parent.isVisible,parent.attachedSheet==nil,uiCurrent() else{cancel();return}
  prompt.beginSheetModal(for:parent){[weak self] result in
   defer{input.stringValue=""}
   guard let self=self,self.generation==serial,self.alert===prompt else{reply.finish(nil);return}
   self.alert=nil;self.passwordReply=nil;self.passwordField=nil
   guard result == .alertFirstButtonReturn,uiCurrent() else{reply.finish(nil);return}
   let bytes=Data(input.stringValue.utf8)
   guard !bytes.isEmpty else{reply.finish(.failure(.empty));return}
   guard bytes.count<=1024 else{reply.finish(.failure(.tooLong));return}
   guard !bytes.contains(0) else{reply.finish(.failure(.invalid));return}
   input.stringValue="";reply.finish(.success(bytes))
  }
 }
 func cancel() {
  generation &+= 1
  let picker=panel,prompt=alert,file=fileReply,password=passwordReply
  panel=nil;alert=nil;fileReply=nil;passwordReply=nil
  passwordField?.stringValue="";passwordField=nil
  picker?.cancel(nil)
  if let prompt=prompt,let parent=parent,prompt.window.sheetParent===parent {parent.endSheet(prompt.window,returnCode:.alertSecondButtonReturn);prompt.window.orderOut(nil)}
  file?.finish(nil);password?.finish(nil)
 }
}
