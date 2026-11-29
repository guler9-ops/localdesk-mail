import Foundation
import CoreFoundation
import WebKit

// Generated from NativeMailSourceWitness.mjs. This source is compiled into the
// native binary; no page code, HTTP body or mutable sidecar selects the program.
@available(macOS 14.0, *)
enum NativeMailSourceWitness {
 static let program = #"""
return await (async function readNativeMailSourceWitness(expected){
 const fail=()=>{throw Error('Native mail source metadata is not current')};
 const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===[...keys].sort().join(',');
 const integer=v=>Number.isSafeInteger(v)&&v>=0;
 const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v);
 const sha=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
 const common=['kind','origin','profileId','clientId','generation','buildId'];
 if(!expected||!['binding','cancel'].includes(expected.kind)||!exact(expected,[...common,...(expected.kind==='binding'?['fence']:['head','journalEpoch'])])||!['profileId','clientId','generation'].every(k=>uuid(expected[k]))||!sha(expected.buildId)||globalThis.location?.origin!==expected.origin)fail();
 const origin=new URL(expected.origin);if(origin.origin!==expected.origin||origin.protocol!=='http:'||origin.hostname!=='127.0.0.1'||!origin.port)fail();
 if(expected.kind==='binding'){
  const f=expected.fence;
  if(!exact(f,['head','journalEpoch','registryRevision','activationId'])||!['head','journalEpoch','registryRevision'].every(k=>integer(f[k])&&f[k]>0)||typeof f.activationId!=='string'||!f.activationId||f.activationId.length>600)fail();
 }else if(!integer(expected.head)||!integer(expected.journalEpoch))fail();
 const keys=['outlook-demo-mail','outlook-demo-compose-recovery','outlook-demo-folders','outlook-demo-favorites','outlook-demo-mail-folder-parents'].sort();
 const scopeBytes=new TextEncoder().encode(JSON.stringify({origin:expected.origin,profileId:expected.profileId,keys}));
 const scopeKey=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',scopeBytes)),n=>n.toString(16).padStart(2,'0')).join('');
 const name='outlook-local-unified-mail-v1',databases=await indexedDB.databases();
 const matches=databases.filter(d=>d.name===name);if(matches.length!==1||matches[0].version!==11)fail();
 const db=await new Promise((resolve,reject)=>{
  const request=indexedDB.open(name,11);let rejected=false;
  request.onupgradeneeded=()=>{rejected=true;request.transaction.abort();reject(Error('Native source database must already exist'))};
  request.onblocked=()=>{rejected=true;reject(Error('Native source database blocked'))};
  request.onerror=()=>reject(request.error);
  request.onsuccess=()=>{if(rejected){request.result.close();return}resolve(request.result)};
 });
 try{
  if(db.version!==11||!['meta','unifiedAuthority','folderRegistry'].every(n=>db.objectStoreNames.contains(n)))fail();
  const rows=await new Promise((resolve,reject)=>{
   const tx=db.transaction(['meta','unifiedAuthority','folderRegistry'],'readonly'),rows={};
   tx.onabort=()=>reject(tx.error||Error('Native source read aborted'));tx.onerror=()=>{};tx.oncomplete=()=>resolve(rows);
   for(const [field,store,key]of [['source','meta','origin-source-lease'],['head','meta','head'],['journal','meta','journalEpoch'],['authority','unifiedAuthority','active'],['registry','folderRegistry','active']]){
    const request=tx.objectStore(store).get(key);request.onsuccess=()=>{rows[field]=request.result};
   }
  });
  const source=rows.source,mode=expected.kind==='binding'?'idb':'legacy';
  if(!exact(source,['id','version','scopeKey','buildId','epoch','mode','members','exclusive'])||source.id!=='origin-source-lease'||source.version!==1||source.scopeKey!==scopeKey||source.buildId!==expected.buildId||!integer(source.epoch)||source.epoch<1||source.mode!==mode||source.exclusive!==null||!Array.isArray(source.members)||source.members.length!==1)fail();
  const member=source.members[0];
  if(!exact(member,['clientId','generation','buildId','instance','kind','epoch','phase'])||!['clientId','generation','buildId'].every(k=>member[k]===expected[k])||!uuid(member.instance)||member.kind!==mode||member.epoch!==source.epoch||member.phase!=='writer')fail();
  const head=rows.head?.revision??0,journalEpoch=rows.journal?.epoch??0,registryRevision=rows.registry?.revision??0;
  if(!integer(head)||!integer(journalEpoch)||!integer(registryRevision))fail();
  let activationId=null;
  if(expected.kind==='binding'){
   const a=rows.authority,f=expected.fence;
   if(!a||a.id!=='active'||a.version!==1||a.state!=='active'||!sha(a.sourceHash)||a.stageId!==f.activationId||!integer(a.activatedHead)||a.activatedHead<1||a.activatedHead>head||!integer(a.activatedJournalEpoch)||a.activatedJournalEpoch<1||a.activatedJournalEpoch>journalEpoch||!integer(a.registryRevision)||a.registryRevision<1||a.registryRevision>registryRevision||head!==f.head||journalEpoch!==f.journalEpoch||registryRevision!==f.registryRevision||rows.registry?.id!=='active')fail();
   activationId=a.stageId;
  }else if(rows.authority!=null||head!==expected.head||journalEpoch!==expected.journalEpoch)fail();
  return {version:1,kind:expected.kind,scopeKey,sourceEpoch:source.epoch,instance:member.instance,head,journalEpoch,registryRevision,activationId};
 }finally{db.close()}
})(expected);
"""#
 static func read(_ document:NativeMailIsolatedWebView,kind:String,proof:[String:Any],completion:@escaping(Result<[String:Any],Error>)->Void){
  precondition(Thread.isMainThread)
  guard document.isLive,["binding","cancel"].contains(kind),Set(proof.keys)==Set(kind=="binding" ? ["fence"] : ["head","journalEpoch"]) else{completion(.failure(NativeMailProfileFailure.unavailable));return}
  var expected:[String:Any]=["kind":kind,"origin":document.origin,"profileId":document.profileId,"clientId":document.clientId,"generation":document.generation,"buildId":document.buildId]
  proof.forEach{expected[$0.key]=$0.value}
  document.view.callAsyncJavaScript(program,arguments:["expected":expected],in:nil,in:WKContentWorld.world(name:"OutlookMailSourceWitness.v1")){result in
   guard document.isLive else{completion(.failure(NativeMailProfileFailure.unavailable));return}
   switch result{
   case .failure(let error):completion(.failure(error))
   case .success(let object):
    guard let row=object as? [String:Any],Set(row.keys)==Set(["version","kind","scopeKey","sourceEpoch","instance","head","journalEpoch","registryRevision","activationId"]),
          integer(row["version"])==1,row["kind"] as? String==kind,
          let scope=row["scopeKey"] as? String,scope.utf8.count==64,scope.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),
          let instance=row["instance"] as? String,let uuid=UUID(uuidString:instance),uuid.uuidString.lowercased()==instance,
          let epoch=integer(row["sourceEpoch"]),epoch>0,
          ["head","journalEpoch","registryRevision"].allSatisfy({integer(row[$0]) != nil}),
          kind=="binding" ? (row["activationId"] is String) : (row["activationId"] is NSNull) else{completion(.failure(NativeMailProfileFailure.unavailable));return}
    completion(.success(row))
   }
  }
 }
 private static func integer(_ value:Any?)->Double?{guard let n=value as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID(),n.doubleValue.isFinite,n.doubleValue>=0,n.doubleValue<=9007199254740991,n.doubleValue.rounded(.towardZero)==n.doubleValue else{return nil};return n.doubleValue}
}
