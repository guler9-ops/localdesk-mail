import {Resolver} from 'node:dns/promises';
import {publicDiscoveryDomain,publicDiscoveryAddress} from './DavDiscoveryDns.mjs';
const valid16=value=>Number.isInteger(value)&&value>=0&&value<=65535;
function domainOf(input){
 if(typeof input!=='string'||input.length>512||/[\x00-\x20\x7f]/.test(input))return null;
 const parts=input.split('@');if(parts.length>2||parts.length===2&&!parts[0])return null;
 return publicDiscoveryDomain(parts.at(-1));
}
function order(records,random){
 const integer=max=>{const value=Number(random());return Math.floor(Math.max(0,Math.min(Number.isFinite(value)?value:0,1-Number.EPSILON))*(max+1))};
 const output=[];
 for(const priority of [...new Set(records.map(row=>row.priority))].sort((a,b)=>a-b)){
  const group=records.filter(row=>row.priority===priority).sort((a,b)=>a.weight-b.weight);
  while(group.length){const total=group.reduce((sum,row)=>sum+row.weight,0);let index;
   if(total){const pick=integer(total);let sum=0;index=group.findIndex(row=>(sum+=row.weight)>=pick)}else index=integer(group.length-1);
   output.push(group.splice(index,1)[0]);
  }
 }
 return output;
}
const absent=error=>['ENODATA','ENOTFOUND'].includes(error?.code);
export async function discoverManageSieve(input,{signal,resolver,random=Math.random,timeout=3500}={}){
 const domain=domainOf(input),result=(status,candidates=[])=>({domain:domain||'',status,candidates,requiresExplicitConnection:true});
 if(!domain||('_sieve._tcp.'+domain).length>253)return result('invalid');
 if(!Number.isInteger(timeout)||timeout<1||timeout>3500)throw new Error('Invalid discovery budget');
 const dns=resolver||new Resolver({timeout:1200,tries:1}),controller=new AbortController();let timer,abortReject;
 const interrupted=new Promise((_,reject)=>abortReject=reject);
 const abort=()=>{if(controller.signal.aborted)return;controller.abort();try{dns.cancel?.()}catch{}abortReject(Object.assign(new Error('Anbietersuche abgebrochen.'),{name:'AbortError'}))};
 if(signal?.aborted)throw Object.assign(new Error('Anbietersuche abgebrochen.'),{name:'AbortError'});
 signal?.addEventListener('abort',abort,{once:true});timer=setTimeout(abort,timeout);
 const current=()=>controller.signal.throwIfAborted();
 const lookup=async(method,name)=>{try{const records=await dns[method](name);current();return {records,available:Array.isArray(records)}}catch(error){current();return {records:[],available:absent(error)}}};
 try{return await Promise.race([interrupted,(async()=>{
  const srv=await lookup('resolveSrv','_sieve._tcp.'+domain);if(!srv.available)return result('dns-error');
  if(!srv.records.length)return result('not-found');
  if(srv.records.length>32)return result('dns-error');
  if(srv.records.some(row=>row?.name==='.'||row?.name===''))return result('unavailable');
  const records=[];
  for(const row of srv.records){const host=publicDiscoveryDomain(row?.name);if(!host||!valid16(row.port)||!row.port||!valid16(row.priority)||!valid16(row.weight))continue;records.push({host,port:row.port,priority:row.priority,weight:row.weight})}
  const selected=[],seen=new Set();
  for(const row of order(records,random)){const key=row.host+':'+row.port;if(seen.has(key))continue;seen.add(key);selected.push(row);if(selected.length===10)break}
  const hosts=[...new Set(selected.map(row=>row.host))],decisions=new Map();
  await Promise.all(hosts.map(async host=>{const answers=await Promise.all([lookup('resolve4',host),lookup('resolve6',host)]),ips=answers.flatMap(answer=>answer.records);decisions.set(host,answers.every(answer=>answer.available)&&ips.length>0&&ips.length<=64&&ips.every(publicDiscoveryAddress))}));current();
  const candidates=selected.filter(row=>decisions.get(row.host)).slice(0,5).map(row=>({...row,security:'starttls'}));
  return result(candidates.length?'found':records.length?'dns-error':'not-found',candidates);
 })()]);}
 catch(error){if(signal?.aborted)throw Object.assign(new Error('Anbietersuche abgebrochen.'),{name:'AbortError'});if(controller.signal.aborted)return result('dns-error');throw error}
 finally{clearTimeout(timer);signal?.removeEventListener('abort',abort)}
}
