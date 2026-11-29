import {createHash} from 'node:crypto';
import {mailUid,decodeMailUid} from './FastmailJmap.mjs';
const fail=(code,message)=>Object.assign(new Error(message),{code,...(code==='stale'?{mailSearchStale:true}:{})});
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const object=x=>x&&typeof x==='object'&&!Array.isArray(x);
const id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(x);
const fields={all:'text',from:'from',to:'to',cc:'cc',bcc:'bcc',subject:'subject',body:'body'};
const state=x=>typeof x==='string'&&/^[\x21-\x7e]{1,256}$/.test(x);
export function fastmailSearch(jmap){
 function filter(input,box){
  const supported=new Set(['mailbox','field','term','extraTerms','subjectContains','readState','flagState','minSizeBytes','includeRecipients','before','binding']);
  for(const key of Object.keys(input))if(!supported.has(key))throw fail('unsupported','Dieser Suchfilter ist für Fastmail noch nicht verfügbar. Entfernen Sie ihn oder verwenden Sie die lokale Suche.');
  const terms=[];
  function text(field,term){
   if(typeof term!=='string'||term.length>200||/[\x00-\x1f\x7f]/.test(term))throw fail('input','Ungültiger Suchbegriff.');
   if(!Object.hasOwn(fields,field)&&field!=='recipients')throw fail('unsupported','Dieses Suchfeld wird von Fastmail noch nicht unterstützt.');
   if(!term)return;
   terms.push(field==='recipients'?{operator:'OR',conditions:['to','cc','bcc'].map(key=>({[key]:term}))}:{[fields[field]]:term});
  }
  text(input.field,input.term);
  if(input.extraTerms!==undefined&&(!Array.isArray(input.extraTerms)||input.extraTerms.length>8))throw fail('input','Ungültige weitere Suchbegriffe.');
  for(const term of input.extraTerms||[]){if(!object(term)||Object.keys(term).some(key=>!['field','term'].includes(key)))throw fail('input','Ungültige weitere Suchbegriffe.');text(term.field,term.term)}
  if(input.subjectContains!==undefined)text('subject',input.subjectContains);
  for(const [key,values,keyword] of [['readState',['read','unread'],'$seen'],['flagState',['flagged','unflagged'],'$flagged']])if(input[key]!==undefined){if(!values.includes(input[key]))throw fail('input','Ungültiger Statusfilter.');terms.push({[input[key]===values[0]?'hasKeyword':'notKeyword']:keyword})}
  if(input.minSizeBytes!==undefined){if(!Number.isSafeInteger(input.minSizeBytes)||input.minSizeBytes<1||input.minSizeBytes>0xffffffff)throw fail('input','Ungültige Mindestgröße.');terms.push({minSize:input.minSizeBytes})}
  if(input.includeRecipients!==undefined&&typeof input.includeRecipients!=='boolean')throw fail('input','Ungültige Trefferoption.');
  if(!terms.length)throw fail('input','Geben Sie einen Suchbegriff oder Statusfilter ein.');
  return {operator:'AND',conditions:[{inMailbox:box.id},...terms]};
 }
 async function search(context,input,{signal}={}){
  // Validate before any provider request, including folder discovery.
  filter(input,{id:'validation'});
  const box=await jmap.folder(context,input.mailbox||'INBOX',{signal}),query=filter(input,box),binding=hash([context.accountId,context.identity,input.binding,box.id,query,input.includeRecipients===true]);
  let position=0,previous=null;
  if(input.before!==undefined){try{
   if(typeof input.before!=='string'||!/^jsearch:v1:[A-Za-z0-9_-]{1,1100}$/.test(input.before))throw Error();
   const raw=input.before.slice(11),value=JSON.parse(Buffer.from(raw,'base64url').toString('utf8'));
   if(Buffer.from(JSON.stringify(value)).toString('base64url')!==raw||!Array.isArray(value)||value.length!==3||value[0]!==binding||!state(value[1])||!Number.isSafeInteger(value[2])||value[2]<1||value[2]>1_000_000)throw Error();
   previous=value[1];position=value[2];
  }catch{throw fail('stale','Diese Suchseite gehört nicht mehr zur aktuellen Suche. Starten Sie die Suche neu.')}}
  const limit=Math.min(context.limits?.get||25,25),result=await jmap.call(context,'Email/query',{filter:query,sort:[{property:'receivedAt',isAscending:false}],collapseThreads:false,position,limit,calculateTotal:true},{signal});
  if(previous&&state(result.queryState)&&result.queryState!==previous)throw fail('stale','Die Servernachrichten haben sich geändert. Starten Sie die Suche neu.');
  if(!state(result.queryState)||!Number.isSafeInteger(result.total)||result.total<0||result.total>1_000_000||result.position!==position||!Array.isArray(result.ids)||result.ids.length>limit||result.ids.some(x=>!id(x))||new Set(result.ids).size!==result.ids.length||position+result.ids.length>result.total)throw fail('response','Fastmail hat keine gültige Suchseite geliefert.');
  if(!result.ids.length&&position<result.total)throw fail('response','Fastmail hat eine unvollständige Suchseite geliefert.');
  const props=['id','mailboxIds','keywords','size','subject','from','sentAt',...(input.includeRecipients?['to','cc','bcc']:[])];
  const details=result.ids.length?await jmap.call(context,'Email/get',{ids:result.ids,properties:props},{signal}):{list:[],notFound:[]};
  if(!Array.isArray(details.list)||!Array.isArray(details.notFound||[])||details.list.some(row=>!object(row)||!result.ids.includes(row.id)||row.mailboxIds?.[box.id]!==true||!object(row.keywords)||!Number.isSafeInteger(row.size)||row.size<0)||new Set(details.list.map(x=>x.id)).size!==details.list.length||(details.notFound||[]).length||details.list.length!==result.ids.length)throw fail('stale','Die Suchtreffer haben sich geändert. Starten Sie die Suche neu.');
  const addresses=value=>{if(!Array.isArray(value)||value.length>1000)throw fail('response','Ungültige Adressmetadaten.');return value.map(row=>{if(!object(row)||typeof row.email!=='string'||/[\r\n]/.test(row.email)||row.email.length>254||row.name!=null&&typeof row.name!=='string')throw fail('response','Ungültige Adressmetadaten.');return row.name?row.name+' <'+row.email+'>':row.email}).join(', ').slice(0,320)};
  const matches=result.ids.map(emailId=>{const row=details.list.find(x=>x.id===emailId);if(typeof row.subject!=='string'||row.subject.length>100_000)throw fail('response','Ungültige Betreffmetadaten.');const sentDate=typeof row.sentAt==='string'&&/^\d{4}-\d{2}-\d{2}T/.test(row.sentAt)&&Number.isFinite(Date.parse(row.sentAt))?row.sentAt.slice(0,10):null;return {uid:mailUid(context.accountId,emailId),subject:row.subject.slice(0,998),from:row.from===null?'':addresses(row.from),size:row.size,unread:row.keywords.$seen!==true,flagged:row.keywords.$flagged===true,...(sentDate?{sentDate}:{}),...(input.includeRecipients?Object.fromEntries(['to','cc','bcc'].map(key=>[key,row[key]===null?'':addresses(row[key])])):{})}});
  // A filter/order change during Email/get must not publish a mixed page.
  const verified=await jmap.call(context,'Email/query',{filter:query,sort:[{property:'receivedAt',isAscending:false}],collapseThreads:false,position,limit,calculateTotal:true},{signal});
  if(verified.queryState!==result.queryState||verified.position!==position||verified.total!==result.total||JSON.stringify(verified.ids)!==JSON.stringify(result.ids))throw fail('stale','Die Suchtreffer haben sich beim Laden geändert. Starten Sie die Suche neu.');
  await context.assertCurrent();signal?.throwIfAborted();
  return {ok:true,count:result.total,matches,nextCursor:position+result.ids.length<result.total?'jsearch:v1:'+Buffer.from(JSON.stringify([binding,result.queryState,position+result.ids.length])).toString('base64url'):null};
 }
 async function metadata(context,{uid,mailbox='INBOX',signal}){
  const emailId=decodeMailUid(uid,context.accountId),box=await jmap.folder(context,mailbox,{signal}),result=await jmap.call(context,'Email/get',{ids:[emailId],properties:['id','mailboxIds','keywords','size']},{signal});
  if(!Array.isArray(result.list)||result.list.length!==1||!Array.isArray(result.notFound||[])||(result.notFound||[]).length)throw fail('source-stale','Die Nachricht ist nicht mehr verfügbar.');
  const row=result.list[0];if(row.id!==emailId||row.mailboxIds?.[box.id]!==true||!object(row.keywords)||!Number.isSafeInteger(row.size)||row.size<0)throw fail('source-stale','Diese Nachricht gehört nicht mehr zum gewählten Ordner.');
  await context.assertCurrent();signal?.throwIfAborted();return {ok:true,messages:[{uid,size:row.size,unread:row.keywords.$seen!==true,flagged:row.keywords.$flagged===true}],skipped:0};
 }
 return Object.freeze({search,metadata});
}
