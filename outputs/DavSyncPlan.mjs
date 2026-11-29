const fail=message=>{throw new Error(message)};
const validHref=value=>typeof value==='string'&&value.startsWith('/')&&value.length<=2048;
const validToken=value=>typeof value==='string'&&value.length>0&&value.length<=4096;
const strongTag=value=>typeof value==='string'&&/^"[^"\r\n]*"$/.test(value);
const validFingerprint=value=>typeof value==='string'&&value.length>0&&value.length<=256;
const maximumChanges=1000;

function entries(rows){
 if(!Array.isArray(rows)||rows.length>maximumChanges)fail('Invalid DAV resource list');
 const result=new Map();
 for(const row of rows){
  if(!validHref(row?.href)||result.has(row.href))fail('Invalid or repeated DAV href');
  result.set(row.href,row);
 }
 return result;
}

// Each page has already been authenticated and parsed by the DAV transport.
// An intermediate 507 is resumable only when its collection token advances.
export function combineDavPages(startToken,pages){
 if((startToken!==null&&!validToken(startToken))||!Array.isArray(pages)||!pages.length||pages.length>20)
  fail('Invalid DAV sync cursor');
 const history=new Set([startToken]),changes=new Map();
 let token=startToken;
 for(let index=0;index<pages.length;index++){
  const page=pages[index];
  if(page.baseToken!==token||!validToken(page.nextToken)||typeof page.complete!=='boolean'||
     page.complete!==(index===pages.length-1))fail('Incomplete DAV sync response');
  const rows=entries(page.changes);
  const noAdvance=page.complete&&rows.size===0&&page.nextToken===token;
  if(!noAdvance&&history.has(page.nextToken))fail('DAV sync cursor did not advance');
  for(const [href,change] of rows)changes.set(href,change);
  if(changes.size>maximumChanges)fail('DAV sync response exceeds resource limit');
  token=page.nextToken;
  history.add(token);
 }
 return {baseToken:startToken,nextToken:token,complete:true,changes:[...changes.values()]};
}

// A time-filtered REPORT and a partial multistatus can never supply this inventory.
export function planDavInventory(previous,inventory){
 if(previous?.complete!==true||inventory?.complete!==true)fail('Incomplete DAV collection inventory');
 const old=entries(previous.resources),current=entries(inventory.resources);
 return {
  fetch:[...current].filter(([href,row])=>!strongTag(row.etag)||old.get(href)?.etag!==row.etag).map(([href])=>href),
  removed:[...old.keys()].filter(href=>!current.has(href)),
 };
}

// The caller stores operations, conflicts, and token in one transaction. No state is
// mutated by this planner. existingByHref links imports to a pre-existing local object
// only for conflict reporting, so imported data cannot overwrite that object implicitly.
export function planDavReconciliation(state,batch,localById,{existingByHref=new Map(),allowDelete=false}={}){
 if(batch?.complete!==true||batch.baseToken!==state.token||
    (!validToken(batch.nextToken)&&!(batch.mode==='inventory'&&batch.nextToken===null)))
  fail('DAV sync was not based on the current cursor');
 const links=new Map(state.links),conflicts=new Map(state.conflicts),operations=[];
 const claimed=new Set([...links.values()].map(link=>link.localId));
 for(const [href,change] of entries(batch.changes)){
  if(change.kind!=='remove'&&(change.kind!=='upsert'||!validFingerprint(change.fingerprint)||
     typeof change.localId!=='string'||!change.localId||change.data===undefined))
   fail('Invalid DAV object change');
  const previous=links.get(href);
  const local=previous?localById.get(previous.localId):null;
  if(change.kind==='remove'){
   if(!previous||!local){
    links.delete(href);
    conflicts.delete(href);
   }else if(local.fingerprint!==previous.fingerprint){
    conflicts.set(href,{kind:'local_edit_remote_delete',localId:previous.localId,remote:change});
   }else{
    if(allowDelete)operations.push({kind:'delete',href,localId:previous.localId});
    links.delete(href);
    conflicts.delete(href);
   }
   continue;
  }
  if(previous){
   if(!local){
    if(change.fingerprint!==previous.fingerprint)
     conflicts.set(href,{kind:'local_delete_remote_edit',localId:previous.localId,remote:change});
    continue;
   }
   if(local.fingerprint!==previous.fingerprint&&local.fingerprint!==change.fingerprint){
    if(change.fingerprint!==previous.fingerprint)
     conflicts.set(href,{kind:'local_edit_remote_edit',localId:previous.localId,remote:change});
    else
     conflicts.delete(href);
    continue;
   }
  }
  const localId=previous?.localId||change.localId;
  if(!previous&&(existingByHref.has(href)||localById.has(localId)||claimed.has(localId))){
   conflicts.set(href,{kind:'unlinked_match',localId:existingByHref.get(href)||localId,remote:change});
   continue;
  }
  if(local?.fingerprint!==change.fingerprint)operations.push({kind:'upsert',href,localId,data:change.data});
  claimed.add(localId);
  links.set(href,{localId,etag:change.etag,fingerprint:change.fingerprint});
  conflicts.delete(href);
 }
 return {operations,state:{token:batch.nextToken,links,conflicts}};
}
