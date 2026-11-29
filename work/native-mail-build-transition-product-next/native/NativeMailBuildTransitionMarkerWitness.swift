import Foundation

// Fixed readonly metadata-only witness; real isolated WK caller is Root-owned.
enum NativeMailBuildTransitionMarkerWitness {
 static let program = #"""
return await (async function readNativeMailBuildTransitionMarkerWitness(input){
const validateSourceLease=(()=>{
const sourceLeaseKey='origin-source-lease';
const fail=(code,message)=>Object.assign(new Error(message),{code});
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,160}$/.test(value);
const scope=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const epoch=value=>Number.isSafeInteger(value)&&value>=1;
const copy=value=>JSON.parse(JSON.stringify(value));
const identity=value=>value&&id(value.clientId)&&id(value.generation)&&id(value.instance)&&id(value.buildId);
const sameIdentity=(a,b)=>a.clientId===b.clientId&&a.generation===b.generation&&a.instance===b.instance&&a.buildId===b.buildId;
function validateSourceLease(row){
 if(!row||row.id!==sourceLeaseKey||row.version!==1||!scope(row.scopeKey)||!id(row.buildId)||!epoch(row.epoch)||!['legacy','idb','blocked'].includes(row.mode)||!Array.isArray(row.members)||row.members.length>128)throw fail('corrupt','Invalid persistent source lease');
 const seen=new Set();for(const member of row.members){if(!identity(member)||member.buildId!==row.buildId||!epoch(member.epoch)||member.epoch>row.epoch||!['legacy','idb'].includes(member.kind)||!['writer','paused'].includes(member.phase)||member.phase==='paused'&&!id(member.challenge)||seen.has(member.clientId))throw fail('corrupt','Invalid persistent source participant');seen.add(member.clientId);}
 if(row.exclusive&&(!identity(row.exclusive)||row.exclusive.buildId!==row.buildId||!id(row.exclusive.nonce)||row.exclusive.epoch!==row.epoch||!['legacy-writers','all-mail-writers'].includes(row.exclusive.scope)||!['migration','bind','rollback'].includes(row.exclusive.purpose)))throw fail('corrupt','Invalid exclusive source owner');
 return row;
}
return validateSourceLease;})();
function canonicalJSON(value){return JSON.stringify(value,(_,item)=>item&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.entries(item).sort(([a],[b])=>a<b?-1:a>b?1:0)):item);}

 const fail=(code,message)=>Object.assign(new Error(message),{code});
 const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');
 const stable=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,160}$/.test(value);
 const hash=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
 const markerKeys=['transitionId','policyId','scopeKey','fromBuildId','toBuildId','expectedEpoch','sourceDigest','metadataDigest'];
 const receiptKeys=['id','version','transitionId','policyId','scopeKey','fromBuildId','toBuildId','priorEpoch','newEpoch','sourceDigest','metadataDigest','state'];
 const keys=['version','origin','scopeKey','currentBuildId','mode',...(input?.mode==='absence'?[]:['expected']),...(input?.mode==='committed'?['receiptDigest']:[])];
 if(!exact(input,keys)||input.version!==1||!['committed','abort','absence'].includes(input.mode)||!hash(input.scopeKey)||!hash(input.currentBuildId)||input.mode!=='absence'&&!exact(input.expected,markerKeys))throw fail('marker-witness-policy','Exact private Native marker policy required');
 const expected=input.expected;
 if(input.mode!=='absence'&&(!stable(expected.transitionId)||!stable(expected.policyId)||expected.scopeKey!==input.scopeKey||!hash(expected.fromBuildId)||expected.toBuildId!==input.currentBuildId||expected.fromBuildId===expected.toBuildId||!Number.isSafeInteger(expected.expectedEpoch)||expected.expectedEpoch<1||!Number.isSafeInteger(expected.expectedEpoch+1)||!hash(expected.sourceDigest)||!hash(expected.metadataDigest)||input.mode==='committed'&&!hash(input.receiptDigest)))throw fail('marker-witness-policy','Native expected transition differs');
 let origin;try{origin=new URL(input.origin);}catch{throw fail('marker-witness-origin','Invalid Native isolated origin');}
 if(origin.origin!==input.origin||origin.protocol!=='http:'||origin.hostname!=='127.0.0.1'||!origin.port||globalThis.location?.origin!==input.origin)throw fail('marker-witness-origin','Native isolated origin differs');
 const idb=globalThis.indexedDB;if(typeof idb?.databases!=='function')throw fail('marker-witness-unavailable','Readonly database census required');
 const census=await idb.databases();if(!Array.isArray(census))throw fail('marker-witness-schema','Invalid database census');const matches=census.filter(row=>row?.name==='outlook-local-unified-mail-v1');if(matches.length!==1||matches[0].version!==11)throw fail('marker-witness-schema','Exactly one existing schema11 mail store required');
 const db=await new Promise((resolve,reject)=>{let refused=false;const r=idb.open('outlook-local-unified-mail-v1');r.onupgradeneeded=()=>{refused=true;r.transaction.abort();reject(fail('marker-witness-schema','Readonly existing schema11 required'));};r.onerror=()=>reject(fail('marker-witness-storage','Cannot read existing mail metadata'));r.onsuccess=()=>{if(refused||r.result.version!==11||!r.result.objectStoreNames.contains('meta')){r.result.close();reject(fail('marker-witness-schema','Existing schema11 metadata required'));}else resolve(r.result);};});
 let observed;
 try{observed=await new Promise((resolve,reject)=>{let source,receipt,failure;const tx=db.transaction(['meta'],'readonly');tx.oncomplete=()=>resolve({source,receipt});tx.onabort=()=>reject(failure||fail('marker-witness-storage','Metadata snapshot failed'));try{for(const key of ['origin-source-lease','source-build-transition-last']){const r=tx.objectStore('meta').get(key);r.onsuccess=()=>{if(key==='origin-source-lease')source=r.result;else receipt=r.result;};}}catch(error){failure=error;tx.abort();}});}finally{db.close();}
 const source=validateSourceLease(observed.source),receipt=observed.receipt,encoder=new TextEncoder();
 if(source.scopeKey!==input.scopeKey)throw fail('marker-witness-scope','Source scope differs from Native policy');
 const sha=async value=>{const text=canonicalJSON(value);if(encoder.encode(text).length>2000000)throw fail('marker-witness-limit','Source metadata exceeds budget');return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(text))),b=>b.toString(16).padStart(2,'0')).join('');};
 function validReceipt(row){return exact(row,receiptKeys)&&row.id==='source-build-transition-last'&&row.version===1&&row.state==='source-committed'&&stable(row.transitionId)&&stable(row.policyId)&&row.scopeKey===input.scopeKey&&hash(row.fromBuildId)&&hash(row.toBuildId)&&row.fromBuildId!==row.toBuildId&&Number.isSafeInteger(row.priorEpoch)&&row.priorEpoch>=1&&Number.isSafeInteger(row.newEpoch)&&row.newEpoch===row.priorEpoch+1&&hash(row.sourceDigest)&&hash(row.metadataDigest);}
 const result={version:1,mode:input.mode,scopeKey:input.scopeKey,sourceBuildId:source.buildId,sourceEpoch:source.epoch,sourceDigest:await sha(source),receiptState:''};
 if(input.mode==='absence'){
  if(source.buildId!==input.currentBuildId)throw fail('marker-witness-source','Source does not match current Native build');result.receiptState=receipt===undefined?'absent':'present';
 }else if(input.mode==='committed'){
  if(source.buildId!==input.currentBuildId||!validReceipt(receipt)||receipt.transitionId!==expected.transitionId||receipt.policyId!==expected.policyId||receipt.fromBuildId!==expected.fromBuildId||receipt.toBuildId!==expected.toBuildId||receipt.priorEpoch!==expected.expectedEpoch||receipt.sourceDigest!==expected.sourceDigest||receipt.metadataDigest!==expected.metadataDigest||source.epoch<receipt.newEpoch)throw fail('marker-witness-receipt','Committed Source receipt does not match Native marker');
  const digest=await sha(receipt);if(digest!==input.receiptDigest)throw fail('marker-witness-receipt','Stored receipt hash differs from Native marker');result.receiptState='matching';result.receiptDigest=digest;
 }else{
  if(source.buildId!==expected.fromBuildId||source.epoch!==expected.expectedEpoch||source.members.length!==0||source.exclusive!==null||result.sourceDigest!==expected.sourceDigest)throw fail('marker-witness-source','Original Source is not unchanged and closed');
  if(receipt===undefined){result.receiptState='absent';}
  else{if(receipt?.transitionId===expected.transitionId||!validReceipt(receipt))throw fail('marker-witness-receipt','Target or malformed receipt prevents abort');result.receiptState='foreign';result.receiptDigest=await sha(receipt);}
 }
 const serialized=JSON.stringify(result);if(encoder.encode(serialized).length>256*1024)throw fail('marker-witness-limit','Readonly marker proof exceeds 256 KiB');return Object.freeze(result);
})(expected);
"""#
}
