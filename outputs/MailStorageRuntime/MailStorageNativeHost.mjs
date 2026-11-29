import {createNativeBuildTransitionTransport} from './NativeBuildTransitionTransport.mjs';
const fail=(code,message='Die native E-Mail-Speicherverbindung ist nicht verfügbar.')=>Object.assign(new Error(message),{code});
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join(',')===[...keys].sort().join(',');
const bounded=value=>typeof value==='string'&&value.length>0&&value.length<=1024;
const identityKeys=['clientId','generation','origin','profileId','buildId'];
export async function connectNativeMailStorageHost({origin,buildId}={}){
 const w=globalThis.window,handlers=w?.webkit?.messageHandlers;
 if(!handlers||!('outlookMailStorageSource' in handlers))return null;
 const handler=handlers.outlookMailStorageSource,config=w.__outlookNativeMailStorageConfig;
 if(typeof handler?.postMessage!=='function'||typeof w.prompt!=='function'||!exact(config,['version','documentNonce'])||config.version!==1||!bounded(config.documentNonce)||!bounded(origin)||!(/^[a-f0-9]{64}$/).test(buildId||''))throw fail('native-host-unavailable');
 const url=new URL(origin);if(url.origin!==origin||!['http:','https:'].includes(url.protocol))throw fail('native-origin');
 const documentNonce=config.documentNonce,prompt=w.prompt.bind(w),post=handler.postMessage.bind(handler),nativeFetch=globalThis.fetch?.bind(globalThis);
 let closed=false,closing,participant=null,owner=null,contextHandle,identity;
 const contexts=new WeakMap(),seals=new WeakMap();
 const envelope=(operation,args)=>({version:1,documentNonce,operation,args});
 const unpack=reply=>{if(!reply||reply.version!==1||typeof reply.ok!=='boolean')throw fail('native-protocol');if(!reply.ok)throw fail(bounded(reply.error?.code)?reply.error.code:'native-host-unavailable',bounded(reply.error?.message)?reply.error.message:undefined);if(!Object.hasOwn(reply,'result'))throw fail('native-protocol');return reply.result};
 const live=()=>{if(closed)throw fail('native-context-closed')};
 const sync=(operation,args)=>{live();let response;try{response=JSON.parse(prompt('outlookMailStorageSource/v1:'+JSON.stringify(envelope(operation,args))))}catch(error){throw fail('native-sync-unavailable')}return unpack(response)};
 const rpc=async(operation,args)=>{live();const result=unpack(await post(envelope(operation,args)));live();return result};
 const context=Object.freeze({});
 const contextValue=value=>{if(value!==context||!contexts.has(value))throw fail('native-context');return contexts.get(value)};
 const sealValue=value=>{const handle=seals.get(value);if(!handle)throw fail('native-seal');return handle};
 const adoptOwner=value=>{if(!(exact(value,['token','bootstrapId','ownerEpoch'])||exact(value,['token','bootstrapId','ownerEpoch','active'])&&typeof value.active==='boolean')||!bounded(value.token)||!bounded(value.bootstrapId)||!Number.isSafeInteger(value.ownerEpoch)||value.ownerEpoch<0)throw fail('native-api-owner');owner=Object.freeze({...value})};
 const boot=await rpc('bootstrap',{origin,buildId});
 if(!boot||!exact(boot.identity,identityKeys)||identityKeys.some(k=>!bounded(boot.identity[k]))||boot.identity.origin!==origin||boot.identity.buildId!==buildId||!bounded(boot.contextHandle))throw fail('native-identity');
 identity=Object.freeze({...boot.identity});contextHandle=boot.contextHandle;contexts.set(context,contextHandle);adoptOwner(boot.apiOwner);
 const assertContext=(value,claimed)=>{live();const handle=contextValue(value);if(!exact(claimed,identityKeys)||identityKeys.some(k=>claimed[k]!==identity[k]))throw fail('native-identity');if(sync('assertContext',{contextHandle:handle,identity})!==true)throw fail('native-context');return true};
 const assertApiOwner=()=>{assertContext(context,identity);if(sync('assertApiOwner',{contextHandle})!==true)throw fail('native-api-owner');return true};
 async function route(operation,seal,peer,request){assertContext(context,identity);if(!participant||!exact(peer,identityKeys)||identityKeys.some(k=>peer[k]!==identity[k]))throw fail('unknown-source-client');const result=await rpc(operation,{contextHandle,sealHandle:sealValue(seal),peer,request});if(!exact(result,['local'])||result.local!==true)throw fail('unknown-source-client');assertContext(context,identity);const callback=participant[{pauseClient:'pause',flushClient:'flush',verifyClient:'verify',resumeClient:'resume'}[operation]];const value=await callback(request);assertContext(context,identity);if(operation==='verifyClient'&&value!==true)throw fail('native-participant-not-paused');return value;}
 const host=Object.freeze({
  async identify(value){assertContext(value,identity);const actual=await rpc('identify',{contextHandle});if(!exact(actual,identityKeys)||identityKeys.some(k=>actual[k]!==identity[k]))throw fail('native-identity');return Object.freeze({...actual})},assertContext,
  async acquireSeal({origin:claimOrigin,profileId,scopeKey,context:value}){assertContext(value,identity);if(claimOrigin!==origin||profileId!==identity.profileId||!bounded(scopeKey))throw fail('native-scope');const receipt=await rpc('acquireSeal',{origin,profileId,scopeKey,contextHandle});const handle=receipt?.sealHandle;if(!exact(receipt,['sealHandle'])||!bounded(handle))throw fail('native-seal');const seal=Object.freeze({});seals.set(seal,handle);return seal},
  assertSeal(seal,scope){if(sync('assertSeal',{...scope,contextHandle,sealHandle:sealValue(seal)})!==true)throw fail('native-seal');return true},
  async clients(seal){const list=await rpc('clients',{contextHandle,sealHandle:sealValue(seal)});if(!Array.isArray(list)||list.length!==1||!exact(list[0],identityKeys)||identityKeys.some(k=>list[0][k]!==identity[k]))throw fail('unknown-source-client');return [Object.freeze({...list[0]})]},
  pauseClient:(...args)=>route('pauseClient',...args),flushClient:(...args)=>route('flushClient',...args),verifyClient:(...args)=>route('verifyClient',...args),resumeClient:(...args)=>route('resumeClient',...args),
  async releaseSeal(seal){const handle=sealValue(seal);await rpc('releaseSeal',{contextHandle,sealHandle:handle});seals.delete(seal)}
 });
 if(Object.hasOwn(boot,'buildTransitions')&&(!exact(boot.buildTransitions,['version'])||boot.buildTransitions.version!==1))throw fail('native-build-protocol');
 const buildTransitions=boot.buildTransitions?createNativeBuildTransitionTransport({identity,contextHandle,rpc,sync,assertContext:()=>assertContext(context,identity),isClosing:()=>closed||!!closing}):null;
 const connection=Object.freeze({...(buildTransitions?{buildTransitions}:{}),host,context,origin,profileId:identity.profileId,buildId,assertApiOwner,
  async registerParticipant(callbacks){if(participant||!exact(callbacks,['pause','flush','verify','resume'])||Object.values(callbacks).some(v=>typeof v!=='function'))throw fail('native-participant');assertContext(context,identity);const ack=await rpc('registerParticipant',{contextHandle,buildId});if(!exact(ack,['registered'])||ack.registered!==true)throw fail('native-participant');participant=Object.freeze({...callbacks})},
  async beginSourcePrepare(args){assertApiOwner();return rpc('beginSourcePrepare',{...args,contextHandle})},
  async abortSourcePrepare(args){assertApiOwner();return rpc('abortSourcePrepare',{...args,contextHandle})},
  async confirmSourceBinding(args){assertApiOwner();const result=await rpc('confirmSourceBinding',{...args,contextHandle});if(result?.apiOwner)adoptOwner(result.apiOwner);assertApiOwner();return result},
  async request(input,init){assertApiOwner();if(typeof nativeFetch!=='function')throw fail('native-fetch');const request=new Request(typeof input==='string'?new URL(input,origin):input,init),target=new URL(request.url);if(target.origin!==origin||!target.pathname.startsWith('/bridge/')||target.username||target.password)throw fail('native-request-origin');const headers=new Headers(request.headers);headers.set('X-Outlook-Mail-Owner',owner.token);return nativeFetch(new Request(request,{headers,redirect:'error'}))},
  close(){if(closed)return Promise.resolve();return closing??=(async()=>{try{await rpc('close',{contextHandle})}finally{closed=true;participant=null;owner=null;contexts.delete(context)}})()}
 });
 assertApiOwner();return connection;
}
