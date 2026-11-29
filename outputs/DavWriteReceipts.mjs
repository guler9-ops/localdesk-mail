import {typedEdit,validateEditProof,matchEditProof,editObservationDigest,editMissingDigest} from './CalDavSingleEditProof.mjs';
import {closeRequest} from './CalDavSingleEditProtocol.mjs';
import {open,mkdir,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {resolve,isAbsolute,dirname,basename,join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {validDavWriteContext,davWriteContextDigest,davUnconfirmedCreates,davMatchingCreateIntents,validDavNewCreateAuthorization,davWriteTargetDigest} from './DavWriteContext.mjs';
const chains=new Map(),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
const fail=()=>Object.assign(new Error('Der private DAV-Änderungsverlauf ist nicht sicher verfügbar. Es wurde kein neuer Sendeversuch begonnen.'),{code:'dav-receipts'});
const keys=['recoveryId','owner','accountId','sourceIdentityDigest','kind','operation','targetDigest','createdAt','state','providerAccepted','sourceChanged'];
function row(r,{legacy=false}={}){
 if(!r||typeof r!=='object')throw fail();
 if(typedEdit(r)){if(legacy||Object.keys(r).sort().join()!==[...keys,'details','intentDigest','editProof','serverProofDigest'].sort().join())throw fail();validateEditProof(r);const {editProof,serverProofDigest,...ordinary}=r;row(ordinary);return r;}
 const shape=Object.keys(r).sort().join(),old=keys.slice().sort().join(),current=[...keys,'details','intentDigest'].sort().join();
 if(legacy||shape===old){if(shape!==old||r.state==='reviewed')throw fail();r.details=null;r.intentDigest=null}else if(shape!==current)throw fail();
 if(!hex(r.recoveryId)||!hex(r.owner)||!uuid(r.accountId)||!hex(r.sourceIdentityDigest)||!['caldav','carddav'].includes(r.kind)||!['edit','create','delete'].includes(r.operation)||!hex(r.targetDigest)||!Number.isSafeInteger(r.createdAt)||r.createdAt<0||!['dispatching','confirmed','rejected','reviewed'].includes(r.state)||![null,true,false].includes(r.providerAccepted)||typeof r.sourceChanged!=='boolean'||r.state==='confirmed'&&r.providerAccepted!==true||r.state==='rejected'&&r.providerAccepted!==false||r.state==='reviewed'&&r.providerAccepted!==null)throw fail();
 if(r.details!==null&&!validDavWriteContext(r.details,r)||r.intentDigest!==null&&(!hex(r.intentDigest)||r.operation!=='create')||r.details?.provenance==='prepared'&&r.operation==='create'&&!hex(r.intentDigest))throw fail();
 return r;
}
export function openDavWriteReceipts(input,{now=Date.now}={}){
 if(typeof input!=='string'||!isAbsolute(input)||!basename(input)||['.','..'].includes(basename(input)))throw fail();
 const path=resolve(input),directory=dirname(path),uid=process.getuid?.();
 async function read(){
  await mkdir(directory,{recursive:true,mode:0o700});const info=await lstat(directory);if(!info.isDirectory()||info.isSymbolicLink()||(info.mode&0o777)!==0o700||uid!==undefined&&info.uid!==uid)throw fail();
  let file;try{file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)}catch(e){if(e.code==='ENOENT')return [];throw fail()}
  try{
   const stat=await file.stat();if(!stat.isFile()||stat.nlink!==1||(stat.mode&0o777)!==0o600||stat.size>1000000||uid!==undefined&&stat.uid!==uid)throw fail();
   const chunks=[];let total=0;while(total<=1000000){const b=Buffer.alloc(Math.min(32768,1000001-total)),{bytesRead}=await file.read(b,0,b.length,null);if(!bytesRead)break;chunks.push(b.subarray(0,bytesRead));total+=bytesRead}if(total>1000000)throw fail();
   const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));if(!value||Object.keys(value).sort().join()!=='rows,version'||![1,2,3].includes(value.version)||!Array.isArray(value.rows)||value.rows.length>160)throw fail();
   const ids=new Set();for(const r of value.rows){if(value.version<3&&typedEdit(r))throw fail();row(r,{legacy:value.version===1});if(ids.has(r.recoveryId))throw fail();ids.add(r.recoveryId)}return value.rows;
  }finally{await file.close()}
 }
 async function write(rows,current){
  rows.forEach(row);const bytes=Buffer.from(JSON.stringify({version:rows.some(typedEdit)?3:2,rows}));if(bytes.length>1000000)throw fail();const temp=join(directory,'.'+basename(path)+'.'+randomBytes(16).toString('hex')+'.tmp');let file;
  try{file=await open(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);await file.writeFile(bytes);await file.sync();await file.close();file=null;current?.();await rename(temp,path);const parent=await open(directory,constants.O_RDONLY);try{await parent.sync()}finally{await parent.close()}}
  finally{if(file)await file.close();await unlink(temp).catch(()=>{})}
 }
 function transaction(action,current){const previous=chains.get(path)||Promise.resolve(),result=previous.then(async()=>{current?.();const rows=await read();current?.();const next=action(rows);current?.();if(next.write)await write(rows,current);current?.();return structuredClone(next.result)}),tail=result.catch(()=>{});chains.set(path,tail);tail.finally(()=>{if(chains.get(path)===tail)chains.delete(path)});return result}
 const sameTarget=(a,b)=>a.owner===b.owner&&a.accountId===b.accountId&&a.sourceIdentityDigest===b.sourceIdentityDigest&&a.targetDigest===b.targetDigest;
 return Object.freeze({
  // current is a private closure over the original accounts.withAccount binding.
  // These methods are never direct HTTP callbacks or new authorization grants.
  beginSingleEdit(input,current){const value=row(structuredClone(input));if(!typedEdit(value)||typeof current!=='function'||value.state!=='dispatching'||value.providerAccepted!==null||value.sourceChanged||value.createdAt>now())return Promise.reject(fail());return transaction(rows=>{if(rows.some(r=>r.recoveryId===value.recoveryId||r.state==='dispatching'&&sameTarget(r,value)))throw fail();while(rows.length>=160){const index=rows.findIndex(r=>r.state!=='dispatching'&&!(r.state==='reviewed'&&(typedEdit(r)||r.kind==='caldav'&&r.operation==='create')));if(index<0)throw fail();rows.splice(index,1)}rows.push(value);return{write:true,result:value}},current)},
  observeSingleEdit(input,owner,current){if(typeof current!=='function')return Promise.reject(fail());return transaction(rows=>{const found=rows.find(r=>r.recoveryId===input.binding?.recoveryId);if(found&&found.owner!==owner)throw fail();matchEditProof(found,input);return{result:found||null}},current)},
  finishSingleEdit(input,owner,receipt,current){if(typeof current!=='function')return Promise.reject(fail());return transaction(rows=>{const found=rows.find(r=>r.recoveryId===input.binding?.recoveryId&&r.owner===owner);matchEditProof(found,input);if(!found||found.state!=='dispatching'||Object.keys(receipt).sort().join()!=='providerAccepted,sourceChanged,state'||!['dispatching','confirmed','rejected'].includes(receipt.state))throw fail();Object.assign(found,receipt);row(found);return{write:true,result:found}},current)},
  reviewSingleEdit(input,owner,missingDetails,current){const v=closeRequest(input);if(typeof current!=='function')return Promise.reject(fail());return transaction(rows=>{const found=rows.find(r=>r.recoveryId===v.binding.recoveryId);if(found&&found.owner!==owner)throw fail();matchEditProof(found,{binding:v.binding,editProof:v.editProof,serverProofDigest:v.serverProofDigest});if(found){if(v.observation!=='present'||found.state!=='dispatching'||found.providerAccepted!==null||editObservationDigest(found)!==v.observationDigest)throw fail();found.state='reviewed';row(found);return{write:true,result:found}}if(v.observation!=='missing'||editMissingDigest(v,v.knownProviderAccepted)!==v.observationDigest)throw fail();const note={...v.binding,owner,createdAt:now(),state:'reviewed',providerAccepted:null,sourceChanged:false,details:structuredClone(missingDetails),intentDigest:null,editProof:v.editProof,serverProofDigest:v.serverProofDigest};row(note);if(note.details.provenance!=='association')throw fail();while(rows.length>=160){const index=rows.findIndex(r=>r.state!=='dispatching'&&!(r.state==='reviewed'&&(typedEdit(r)||r.kind==='caldav'&&r.operation==='create')));if(index<0)throw fail();rows.splice(index,1)}rows.push(note);return{write:true,result:note}},current)},
  get:(id,owner)=>transaction(rows=>({result:rows.find(r=>r.recoveryId===id&&r.owner===owner)||null})),
  history:owner=>transaction(rows=>({result:rows.filter(r=>r.owner===owner)})),
  pending:owner=>transaction(rows=>({result:rows.filter(r=>r.owner===owner&&r.state==='dispatching')})),
  blocked:source=>transaction(rows=>({result:rows.some(r=>r.state==='dispatching'&&sameTarget(r,source))})),
  begin(input,authorization){if(typedEdit(input))return Promise.reject(fail());const value=row(structuredClone(input));if(value.state!=='dispatching'||value.providerAccepted!==null||value.sourceChanged||value.createdAt>now())return Promise.reject(fail());return transaction(rows=>{
   if(rows.some(r=>r.recoveryId===value.recoveryId||r.state==='dispatching'&&sameTarget(r,value)))throw fail();
   if(value.operation==='create'){const uid=value.details?.reference.value,earlier=rows.filter(row=>row.owner===value.owner&&row.sourceIdentityDigest===value.sourceIdentityDigest&&row.kind===value.kind&&row.operation==='create'&&row.providerAccepted!==false),matching=davMatchingCreateIntents(rows,value,value.intentDigest);if(earlier.some(row=>uid&&davWriteTargetDigest(row,{type:'uid',value:uid})===row.targetDigest)||matching.length&&!validDavNewCreateAuthorization(value,uid,value.intentDigest,matching,authorization)||!matching.length&&authorization?.acknowledgeNewIntent!==undefined)throw Object.assign(fail(),{code:'dav-new-intent-changed'})}
   while(rows.length>=160){const index=rows.findIndex(r=>r.state!=='dispatching'&&!(r.state==='reviewed'&&(typedEdit(r)||r.kind==='caldav'&&r.operation==='create')));if(index<0)throw fail();rows.splice(index,1)}rows.push(value);return {write:true,result:value};
  })},
  noteUnconfirmedCreate(input){const value=row(structuredClone(input));if(value.kind!=='caldav'||value.operation!=='create'||value.state!=='reviewed'||value.providerAccepted!==null||value.sourceChanged!==false||value.details?.provenance!=='association'||value.intentDigest!==null||value.createdAt>now())return Promise.reject(fail());return transaction(rows=>{if(rows.some(r=>r.recoveryId===value.recoveryId))throw fail();while(rows.length>=160){const index=rows.findIndex(r=>r.state!=='dispatching'&&!(r.state==='reviewed'&&(typedEdit(r)||r.kind==='caldav'&&r.operation==='create')));if(index<0)throw fail();rows.splice(index,1)}rows.push(value);return{write:true,result:value}})},
  review(id,owner,expectedContext,details){return transaction(rows=>{
   const found=rows.find(r=>r.recoveryId===id&&r.owner===owner);
   if(!found||typedEdit(found)||found.state!=='dispatching'||found.providerAccepted!==null||davWriteContextDigest(found)!==expectedContext)throw fail();
   if(!found.details){if(!details||details.provenance!=='association'||!validDavWriteContext(details,found))throw fail();found.details=structuredClone(details)}
   Object.assign(found,{state:'reviewed'});row(found);return {write:true,result:found};
  })},
  finish(id,owner,{state,providerAccepted,sourceChanged}){return transaction(rows=>{const found=rows.find(r=>r.recoveryId===id&&r.owner===owner);if(!found||typedEdit(found)||found.state!=='dispatching')throw fail();Object.assign(found,{state,providerAccepted,sourceChanged});row(found);return {write:true,result:found}})}
 });
}
