import {canonicalMailAddress,mailAddressRequiresUtf8} from './MailMimeEnvelope.mjs';
import {randomUUID} from 'node:crypto';
const sinks=new WeakSet(),authorities=new WeakSet();
export const isNativeAccountAuthority=value=>authorities.has(value);
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
const owner=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function nativeMailbox(c){
 if(!mailAddressRequiresUtf8(c.email))return {mailbox:c.email.toLowerCase()};
 if(canonicalMailAddress(c.email)!==c.email||c.fastmailSource||c.yahooSource||c.googleKey||c.googleGrant)throw Error('Unsupported native EAI metadata profile');
 return {mailboxProfile:'eai-utf8-v1',mailboxUtf8Base64:Buffer.from(c.email,'utf8').toString('base64')};
}
const nativeMailboxKey=c=>JSON.stringify(nativeMailbox(c));

// Passive known-shape admission only: never creates an authority, handle or grant.
export function nativeAccountMetadataBudget(entries,identity){
 if(!entries.some(([,c])=>mailAddressRequiresUtf8(c.email)))return null;
 const accounts=entries.map(([id,c])=>{
  const host=c.fastmailSource?'Fastmail':c.yahooSource?'Yahoo':c.googleKey||c.googleGrant?'Google':c[c.incomingProtocol==='pop3'?'pop3Host':'imapHost'];
  if(typeof host!=='string'||!host||host.length>253||!/^[A-Za-z0-9.-]+$/.test(host))throw Error('Diese Kombination kann nicht als native Kontometadaten dargestellt werden. Es wurde nichts gespeichert.');
  return {accountId:id,accountSource:identity(c),...nativeMailbox(c),auth:c.fastmailSource?'fastmail':c.yahooSource?'yahoo':c.googleKey||c.googleGrant?'google':'password',connectionHint:c.fastmailSource||c.yahooSource||c.googleKey||c.googleGrant?host:host.toLowerCase(),needsReconnect:false};
 });
 const uuid='00000000-0000-0000-0000-000000000000';
 const frame={v:1,channel:uuid,process:uuid,requestId:uuid,nonce:'0'.repeat(64),seq:Number.MAX_SAFE_INTEGER,method:'list',result:{accounts}};
 return {bytes:Buffer.byteLength(JSON.stringify(frame),'utf8'),frame,accountCount:accounts.length};
}
export function assertNativeAccountMetadataBudget(entries,identity){
 const budget=nativeAccountMetadataBudget(entries,identity);
 if(budget&&(budget.accountCount>20||budget.bytes>16384))throw Error('Die internationalen Kontometadaten überschreiten die sichere native Grenze. Die bisherige Kontenliste bleibt erhalten; es wurde nichts gespeichert.');
}
export function createNativeAccountState(enabled){
 let clock=0n,closed=false;const epochs=new Map(),poison=new WeakSet(),wrapped=new WeakSet();
 const bump=id=>{epochs.set(id,++clock)};
 let accounts;
 function wrap(config){if(!enabled||wrapped.has(config))return;wrapped.add(config);
  for(const key of ['googleNeedsReconnect','yahooNeedsReconnect','fastmailNeedsReconnect']){
   let value=config[key];if(value===true)poison.add(config);
   Object.defineProperty(config,key,{enumerable:true,configurable:false,get:()=>value,set:next=>{if(next!==value){if(next===true)poison.add(config);for(const[id,item]of accounts)if(item===config)bump(id);value=next;}}});
  }
 }
 accounts=enabled?new class extends Map{
  set(id,config){wrap(config);bump(id);return super.set(id,config)}
  delete(id){bump(id);const removed=super.delete(id);epochs.delete(id);return removed}
  clear(){for(const id of this.keys())bump(id);super.clear();epochs.clear()}
 }:new Map();
 return {accounts,invalidate:enabled?bump:()=>{},epoch:id=>epochs.get(id),poisoned:config=>poison.has(config),closed:()=>closed,close:()=>{closed=true}};
}
export function bindNativeAccountAuthority(sink,{state,identity,revision,now=()=>performance.now()}){
 if(typeof sink!=='function'||sinks.has(sink))throw new Error('Private native account sink unavailable');sinks.add(sink);const weakSink=new WeakRef(sink);
 let closed=false;const handles=new Set();
 const healthy=(id,c)=>!closed&&!state.closed()&&state.accounts.get(id)===c&&!state.poisoned(c)&&!c.googleNeedsReconnect&&!c.yahooNeedsReconnect&&!c.fastmailNeedsReconnect&&!(c.googleGrant&&!c.googleKey);
 const hint=c=>{if(c.fastmailSource)return 'Fastmail';if(c.yahooSource)return 'Yahoo';if(c.googleKey||c.googleGrant)return 'Google';const host=c[c.incomingProtocol==='pop3'?'pop3Host':'imapHost'];if(typeof host!=='string'||!host||host.length>253||!/^[A-Za-z0-9.-]+$/.test(host))throw Error('Native account hostname unavailable');return host.toLowerCase()};
 const projection=(id,c)=>({accountId:id,accountSource:identity(c),...nativeMailbox(c),auth:c.fastmailSource?'fastmail':c.yahooSource?'yahoo':c.googleKey||c.googleGrant?'google':'password',connectionHint:hint(c),needsReconnect:!healthy(id,c)});
 const api=Object.freeze({
  list(){if(closed)return [];return [...state.accounts].map(([id,c])=>projection(id,c))},
  capture({accountId,owner:who,channel,process}){
   const c=state.accounts.get(accountId);if(!owner(who)||!uuid(channel)||!uuid(process)||!c||!healthy(accountId,c)||handles.size>=32)return null;
   const epoch=state.epoch(accountId),rev=revision(c),source=identity(c),mailbox=nativeMailbox(c),mailboxKey=JSON.stringify(mailbox),issued=now(),generation=randomUUID();let retired=false;
   if(!Number.isFinite(issued))return null;
   const metadata=Object.freeze({owner:who,accountSource:source,...mailbox,generation});
   let last=issued;
   const handle=Object.freeze({metadata,
    current(){const t=now();if(retired||!Number.isFinite(t)||t<last||t-issued>300000||!healthy(accountId,c)||state.epoch(accountId)!==epoch||revision(c)!==rev||identity(c)!==source||nativeMailboxKey(c)!==mailboxKey){retired=true;handles.delete(handle);return null}last=t;return metadata},
    close(){retired=true;handles.delete(handle)},toJSON(){throw new Error('Private authority is not serializable')}
   });handles.add(handle);return handle;
  },
  releaseAll(){for(const h of handles)h.close();handles.clear()},
  close(){closed=true;for(const h of handles)h.close();handles.clear();state.close();authorities.delete(api);const f=weakSink.deref();if(f)sinks.delete(f)},
  toJSON(){throw new Error('Private authority is not serializable')}
 });
 authorities.add(api);try{sink(api)}catch(error){api.close();throw error}return api;
}
