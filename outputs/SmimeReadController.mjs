// Isolated original-byte controller. No storage, rendering, provider or API rights.
export function createSmimeReadController({selection,readOriginal,verifyOriginal,authorize,trustRevision,crypto=globalThis.crypto,monotonic=()=>globalThis.performance?.now?.(),now=Date.now}={}){
 const fail=code=>Object.assign(new Error('Die ursprüngliche Nachricht oder ihre Freigabe wurde geändert. Öffnen Sie sie erneut.'),{code});
 const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
 const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
 const text=value=>typeof value==='string'&&value.length>0&&value.length<=2048&&value.trim()===value&&!/[\x00-\x1f\x7f]/.test(value);
 const exact=(object,keys)=>plain(object)&&Object.keys(object).length===keys.length&&keys.every(key=>Object.hasOwn(object,key));
 function source(value){
  const fields=value?.kind==='provider'?['kind','messageId','accountId','identity','revision','uid','claimedSender']:value?.kind==='archive'?['kind','messageId','originalDigest','revision','claimedSender']:['kind','messageId','originalDigest','claimedSender'];
  if(!exact(value,fields)||!fields.every(key=>text(value[key]))||!['provider','import','archive'].includes(value.kind)||value.messageId.length>2048||value.claimedSender.length>254||value.claimedSender!==value.claimedSender.toLowerCase()||!/^[-A-Za-z0-9.!#$%&'*+/=?^_`{|}~]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$/.test(value.claimedSender)||['import','archive'].includes(value.kind)&&(!hex(value.originalDigest)||value.kind==='import'&&value.messageId!=='eml-'+value.originalDigest))throw fail('selection');
  return Object.freeze(Object.fromEntries(fields.map(key=>[key,value[key]])));
 }
 if(![selection,readOriginal,verifyOriginal,authorize,trustRevision,monotonic,now].every(fn=>typeof fn==='function')||!crypto?.subtle?.digest)throw fail('configuration');
 let active=null;const issued=new WeakMap();
 const policy=()=>{const result=authorize();if(result!==true){result?.catch?.(()=>{});throw fail('permission')}};
 const trust=()=>{const value=trustRevision();if(!text(value)||value.length>128){value?.catch?.(()=>{});throw fail('trust-revision')}return value};
 const capture=()=>{const value=selection();if(!value||!value.handle||typeof value.handle!=='object')throw fail('selection');return {handle:value.handle,source:source(value.source)}};
 const current=job=>{
  job.controller.signal.throwIfAborted();job.parentSignal?.throwIfAborted();policy();if(trust()!==job.trustRevision)throw fail('trust-revision');const tick=monotonic();if(!Number.isFinite(tick)||tick<job.started||tick-job.started>=300000)throw fail('expired');if(active!==job)throw fail('superseded');
  const value=capture();if(value.handle!==job.handle||JSON.stringify(value.source)!==job.stamp)throw fail('source');return true;
 };
 const invalidate=()=>{active?.controller.abort();active=null};
 return Object.freeze({invalidate,
  async verifySelected({signal}={}){
   invalidate();policy();signal?.throwIfAborted();const selected=capture(),controller=new AbortController();
   const started=monotonic();if(!Number.isFinite(started))throw fail('clock');const job={...selected,stamp:JSON.stringify(selected.source),controller,parentSignal:signal,started,trustRevision:trust(),published:false};active=job;
   const cancel=()=>controller.abort();signal?.addEventListener('abort',cancel,{once:true});if(signal?.aborted)cancel();
   const timer=setTimeout(cancel,45000);timer.unref?.();
   try{
    current(job);const response=await readOriginal(job.source,controller.signal);current(job);
    if(!response||JSON.stringify(source(response.source))!==job.stamp||!(response.bytes instanceof Uint8Array)||response.bytes.length<1||response.bytes.length>20_000_000)throw fail('original');
    const bytes=new Uint8Array(response.bytes),digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),byte=>byte.toString(16).padStart(2,'0')).join('');current(job);
    if(['import','archive'].includes(job.source.kind)&&digest!==job.source.originalDigest)throw fail('original-digest');
    const result=await verifyOriginal(bytes,controller.signal,job.source.claimedSender,job.trustRevision);current(job);
    if(!plain(result)||result.inputDigest!==digest||result.trustRevision!==job.trustRevision||result.claimedSender!==job.source.claimedSender||!['verified','unverified'].includes(result.integrity)||!['verified','unverified','unconfigured','not-checked'].includes(result.chain)||typeof result.mailboxMatches!=='boolean'||result.revocation!=='not-checked'||result.integrity==='unverified'&&result.content!==null||result.content!==null&&(!(result.content instanceof Uint8Array)||result.content.length>20_000_000))throw fail('verification-response');
    const signerEmails=result.signerEmails===undefined?[]:result.signerEmails;
    if(!Array.isArray(signerEmails)||signerEmails.length>64||signerEmails.some(email=>typeof email!=='string'||email.length>254||email!==email.toLowerCase()||!/^[-A-Za-z0-9.!#$%&'*+/=?^_`{|}~]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$/.test(email))||new Set(signerEmails).size!==signerEmails.length||result.mailboxMatches&&!signerEmails.includes(job.source.claimedSender)||result.reason!==undefined&&!['invalid-or-unsupported','multiple-or-missing-signers'].includes(result.reason))throw fail('verification-response');
    const envelopeKeys=['originalClaimedSender','originalFromStatus','signerMatchesOriginalFrom','displaySenderMatchesOriginalFrom'],hasEnvelope=envelopeKeys.some(key=>Object.hasOwn(result,key));
    let originalClaimedSender=null,originalFromStatus='not-checked',signerMatchesOriginalFrom=false,displaySenderMatchesOriginalFrom=false;
    if(hasEnvelope){
     if(!envelopeKeys.every(key=>Object.hasOwn(result,key))||!['single','missing','ambiguous','unsupported'].includes(result.originalFromStatus)||typeof result.signerMatchesOriginalFrom!=='boolean'||typeof result.displaySenderMatchesOriginalFrom!=='boolean')throw fail('verification-response');
     originalClaimedSender=result.originalClaimedSender;originalFromStatus=result.originalFromStatus;
     if(originalFromStatus==='single'?(typeof originalClaimedSender!=='string'||originalClaimedSender.length>254||originalClaimedSender!==originalClaimedSender.toLowerCase()||!/^[-A-Za-z0-9.!#$%&'*+/=?^_`{|}~]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$/.test(originalClaimedSender)):originalClaimedSender!==null)throw fail('verification-response');
     signerMatchesOriginalFrom=result.integrity==='verified'&&originalFromStatus==='single'&&signerEmails.includes(originalClaimedSender);displaySenderMatchesOriginalFrom=originalFromStatus==='single'&&originalClaimedSender===job.source.claimedSender;
     if(result.signerMatchesOriginalFrom!==signerMatchesOriginalFrom||result.displaySenderMatchesOriginalFrom!==displaySenderMatchesOriginalFrom)throw fail('verification-response');
    }
    const content=result.content===null?null:new Uint8Array(result.content),checkedAt=now();if(!Number.isFinite(checkedAt))throw fail('clock');
    const data={source:job.source,inputDigest:digest,trustRevision:job.trustRevision,checkedAt,integrity:result.integrity,chain:result.chain,mailboxMatches:result.mailboxMatches,signerEmails:Object.freeze([...signerEmails]),reason:result.reason||null,originalClaimedSender,originalFromStatus,signerMatchesOriginalFrom,displaySenderMatchesOriginalFrom,revocation:'not-checked',algorithmPolicy:result.algorithmPolicy==='not-evaluated'?'not-evaluated':null,outerHeadersProtected:false};
    Object.defineProperty(data,'content',{enumerable:true,get:()=>content===null?null:new Uint8Array(content)});Object.freeze(data);
    issued.set(data,job);return data;
   }catch(error){if(active===job){controller.abort();active=null}throw error}
   finally{clearTimeout(timer);signal?.removeEventListener('abort',cancel)}
  },
  publish(proof,write){
   const job=issued.get(proof);if(!job||job.published||typeof write!=='function')throw fail('proof');current(job);
   // UI commit must be synchronous. No caller-supplied proof can enter this path.
   if(write.constructor?.name==='AsyncFunction')throw fail('async-publish');job.published=true;
   const value=write(proof);if(value?.then){value.catch?.(()=>{});throw fail('async-publish')}return value;
  }
 });
}
