export const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
export const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
export const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
export const fail=(message='Die Google-Verfügbarkeit konnte nicht sicher bestätigt werden. Teilnehmer bleiben unbekannt.',code='freebusy-unconfirmed')=>Object.assign(new Error(message),{code});
export function requestSignal(signal,timeout=15000){
 const controller=new AbortController(),abort=()=>controller.abort(),timer=setTimeout(abort,timeout);
 if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});
 return {signal:controller.signal,close(){clearTimeout(timer);signal?.removeEventListener('abort',abort)}};
}
export async function readJson(response,maximum=256000){
 const length=response.headers?.get('content-length');
 if(length!==undefined&&length!==null&&(!/^\d+$/.test(length)||Number(length)>maximum)){await response.body?.cancel?.().catch(()=>{});throw fail()}
 const reader=response.body?.getReader?.();if(!reader)throw fail();let size=0,done=false;const chunks=[];
 try{for(;;){const part=await reader.read();if(part.done){done=true;break}size+=part.value.byteLength;if(size>maximum)throw fail();chunks.push(Buffer.from(part.value))}}
 finally{if(!done)await reader.cancel().catch(()=>{});reader.releaseLock()}
 const bytes=Buffer.concat(chunks);if(bytes.subarray(0,3).equals(Buffer.from([239,187,191])))throw fail();
 try{const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));if(!plain(value))throw fail();return value}catch{throw fail()}
}
