import {Resolver} from 'node:dns/promises';
import {BlockList,isIP} from 'node:net';
import {domainToASCII} from 'node:url';

const service={caldav:'_caldavs._tcp',carddav:'_carddavs._tcp'};
const validHost=/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+(?:[a-z]{2,63}|xn--[a-z\d-]{1,58}[a-z\d])$/;
const specialSuffixes=['localhost','local','internal','invalid','test','example','onion','home.arpa','alt','arpa'];
const reservedAddresses=new BlockList();
for(const [address,prefix] of [
 ['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],
 ['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.88.99.0',24],['192.168.0.0',16],
 ['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4],
])reservedAddresses.addSubnet(address,prefix,'ipv4');
for(const [address,prefix] of [['2001::',23],['2001:db8::',32],['2002::',16],['3fff::',20]])
 reservedAddresses.addSubnet(address,prefix,'ipv6');
const globalV6=new BlockList();
globalV6.addSubnet('2000::',3,'ipv6');

function domainName(input){
 if(typeof input!=='string'||input.length>253||!/^[\p{L}\p{M}\p{N}.-]+$/u.test(input))return null;
 const name=domainToASCII(input.toLowerCase().replace(/\.$/,''));
 if(!name||name.length>253||!validHost.test(name)||isIP(name)||
    specialSuffixes.some(tld=>name===tld||name.endsWith('.'+tld)))return null;
 return name;
}

function publicAddress(address){
 if(typeof address!=='string')return false;
 const family=isIP(address);
 if(family===4)return !reservedAddresses.check(address,'ipv4');
 return family===6&&globalV6.check(address,'ipv6')&&!reservedAddresses.check(address,'ipv6');
}

// Shared by credential-free mail autoconfiguration; callers must pin these final addresses.
export {domainName as publicDiscoveryDomain,publicAddress as publicDiscoveryAddress};

function safePaths(records){
 if(!Array.isArray(records)||records.length>64)return undefined;
 const paths=[];
 for(const record of records){
  if(!Array.isArray(record)||record.length>32)return undefined;
  for(const item of record){
   if(typeof item!=='string'||item.length>1024)return undefined;
   if(!/^path(?:=|$)/i.test(item))continue;
   const path=item.slice(5);
   if(path.length>1024||!path.startsWith('/')||path.startsWith('//')||
      /[^a-zA-Z0-9._~!$&'()*+,;=:@/%-]|%(?![0-9a-fA-F]{2})/.test(path))return undefined;
   try{
    for(const segment of path.split('/')){
     const decoded=decodeURIComponent(segment);
     if(decoded==='.'||decoded==='..'||/[\x00-\x1f\x7f/\\?#]/.test(decoded))return undefined;
    }
   }catch{return undefined}
   paths.push(path);
  }
 }
 const unique=[...new Set(paths)];
 return unique.length>1?undefined:unique[0]??null;
}

function randomInteger(random,maximum){
 const value=Number(random());
 return Math.floor(Math.max(0,Math.min(Number.isFinite(value)?value:0,1-Number.EPSILON))*(maximum+1));
}

function srvOrder(records,random){
 const ordered=[];
 const priorities=[...new Set(records.map(item=>item.priority))].sort((a,b)=>a-b);
 for(const priority of priorities){
  const group=records.filter(item=>item.priority===priority).sort((a,b)=>a.weight-b.weight);
  while(group.length){
   const sum=group.reduce((total,item)=>total+item.weight,0);
   let index;
   if(sum){
    const draw=randomInteger(random,sum);
    let running=0;
    index=group.findIndex(record=>(running+=record.weight)>=draw);
   }else index=randomInteger(random,group.length-1);
   ordered.push(group.splice(index,1)[0]);
  }
 }
 return ordered;
}

async function lookup(resolve){
 try{return {records:await resolve(),available:true}}
 catch(error){
  const absent=['ENODATA','ENOTFOUND'].includes(error?.code);
  return {records:[],available:absent};
 }
}

async function confirmedPublicHost(resolver,name){
 const answers=await Promise.all([
  lookup(()=>resolver.resolve4(name)),lookup(()=>resolver.resolve6(name))
 ]);
 if(answers.some(answer=>!answer.available||!Array.isArray(answer.records)))return null;
 const ips=answers.flatMap(answer=>answer.records);
 return ips.length>0&&ips.length<=64&&ips.every(publicAddress);
}

const valid16Bit=value=>Number.isInteger(value)&&value>=0&&value<=65535;

export async function discoverDavDomain(kind,input,{resolver,random=Math.random}={}){
 const domain=domainName(input);
 const result=(status,candidates=[])=>({domain:domain||'',status,candidates});
 if(!Object.hasOwn(service,kind)||!domain)return result('invalid');
 const owner=service[kind]+'.'+domain;
 if(owner.length>253)return result('invalid');
 const dns=resolver||new Resolver({timeout:1800,tries:1});
 const [srv,txt]=await Promise.all([lookup(()=>dns.resolveSrv(owner)),lookup(()=>dns.resolveTxt(owner))]);
 if(!srv.available||!Array.isArray(srv.records))return result('unavailable');
 if(!srv.records.length||srv.records.some(record=>record?.name==='.'||record?.name===''))return result('not_found');
 if(srv.records.length>64||!txt.available)return result('unavailable');
 const contextPath=safePaths(txt.records);
 if(contextPath===undefined)return result('unavailable');
 const records=[];
 for(const record of srv.records){
  const name=domainName(record?.name);
  if(!name||!valid16Bit(record.port)||record.port===0||!valid16Bit(record.priority)||!valid16Bit(record.weight))continue;
  records.push({name,port:record.port,priority:record.priority,weight:record.weight});
 }
 const selected=[];
 const visited=new Set();
 for(const record of srvOrder(records,random)){
  const identity=record.name+':'+record.port;
  if(visited.has(identity))continue;
  visited.add(identity);
  selected.push(record);
  if(selected.length===10)break;
 }
 const decisions=new Map();
 const uniqueHosts=[...new Set(selected.map(record=>record.name))];
 await Promise.all(uniqueHosts.map(async name=>decisions.set(name,await confirmedPublicHost(dns,name))));
 const candidates=selected.filter(record=>decisions.get(record.name)===true).slice(0,5)
  .map(({name,port,priority,weight})=>({
   url:'https://'+name+(port===443?'':':'+port)+(contextPath||'/'),contextPath,priority,weight
  }));
 return candidates.length?result('found',candidates):
  result(uniqueHosts.some(name=>decisions.get(name)===null)?'unavailable':'not_found');
}
