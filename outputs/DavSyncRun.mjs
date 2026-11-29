import {combineDavPages,planDavInventory} from './DavSyncPlan.mjs';

const strongTag=etag=>typeof etag==='string'&&/^"[^"\r\n]+"$/.test(etag);
const failed=kind=>({ok:false,kind});
const maxPages=20;
const maxResources=1000;
const batchSize=25;

export async function collectDavChanges(run,state,{signal}={}){
 const invoke=async(action,options={})=>{
  signal?.throwIfAborted();
  const result=await run(action,options,signal);
  signal?.throwIfAborted();
  return result;
 };
 const previous=new Map(state.resources.map(row=>[row.href,row]));
 let summary;
 if(state.mode!=='inventory'){
  let token=state.token??null, baseline=token===null;
  let pages=[];
  for(let page=0;page<maxPages;page++){
   const result=await invoke('sync-list',{token});
   if(!result.ok){
    if(result.kind==='unsupported'&&!pages.length)break;
    if(result.kind==='token_invalid'&&!baseline&&!pages.length){token=null;baseline=true;continue}
    return result;
   }
   pages.push({baseToken:token,nextToken:result.token,complete:result.complete,changes:result.changes});
   token=result.token;
   if(!result.complete)continue;
   let combined;
   try{combined=combineDavPages(pages[0].baseToken,pages)}catch{return failed('partial')}
   const seen=new Set(combined.changes.map(change=>change.href));
   const changes=baseline?
    [...combined.changes,...state.resources.filter(row=>!seen.has(row.href)).map(({href})=>({href,kind:'remove'}))]:
    combined.changes;
   summary={changes,mode:'sync',token};
   break;
  }
  if(!summary&&pages.length)return failed('limit');
 }
 if(!summary){
  const result=await invoke('inventory');
  if(!result.ok)return result;
  let plan;
  try{plan=planDavInventory({complete:true,resources:state.resources},result)}catch{return failed('partial')}
  const resources=new Map(result.resources.map(row=>[row.href,row]));
  summary={mode:'inventory',token:null,changes:[
   ...plan.fetch.map(href=>({kind:'upsert',...resources.get(href)})),
   ...plan.removed.map(href=>({kind:'remove',href}))
  ]};
 }
 if(summary.changes.length>maxResources)return failed('limit');
 const nextResources=new Map(previous);
 const changes=[];
 const requests=[];
 for(const metadata of summary.changes){
  const {href,kind,etag}=metadata;
  if(kind==='remove'){
   nextResources.delete(href);
   if(previous.has(href))changes.push({href,kind});
  }else if(kind==='upsert'&&typeof etag==='string'){
   if(!strongTag(etag)||previous.get(href)?.etag!==etag)requests.push({href,etag});
  }else return failed('partial');
 }
 let bytes=0;
 const batches=[];
 for(let offset=0;offset<requests.length;offset+=batchSize)batches.push(requests.slice(offset,offset+batchSize));
 while(batches.length){
  const items=batches.shift();
  const result=await invoke('multiget',{items});
  if(!result.ok){
   if(result.kind!=='limit'||items.length===1)return result;
   const middle=Math.ceil(items.length/2);
   batches.unshift(items.slice(0,middle),items.slice(middle));
   continue;
  }
  if(!Array.isArray(result.records)||result.records.length!==items.length)return failed('partial');
  for(let index=0;index<items.length;index++){
   const expected=items[index],record=result.records[index];
   if(record?.href!==expected.href||typeof record.etag!=='string'||typeof record.data!=='string')return failed('partial');
   if(expected.etag&&expected.etag!==record.etag)return failed('changed');
   bytes+=Buffer.byteLength(record.data);
   if(bytes>8_000_000)return failed('limit');
   nextResources.set(record.href,{href:record.href,etag:record.etag});
   changes.push({...record,kind:'upsert'});
  }
 }
 if(nextResources.size>maxResources)return failed('limit');
 return {ok:true,changes,cursor:{mode:summary.mode,token:summary.token,resources:[...nextResources.values()]}};
}
