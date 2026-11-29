export function createDavNativeReminderTargetIndex(storage,{now=Date.now,uuid=()=>globalThis.crypto.randomUUID(),limit=160}={}){
 const day=86400000,uuidPattern=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
 const fail=()=>{throw new Error('Der gerätelokale Erinnerungsindex ist nicht verfügbar.')};
 if(!storage||typeof storage.update!=='function'||!Number.isInteger(limit)||limit<1||limit>160)fail();
 const nativeId=token=>'dav-reminder-'+token;
 const utc=value=>typeof value==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z$/.test(value)&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value;
 const integer=value=>Number.isSafeInteger(value);
 const sourceDigest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
 const target=value=>{
  if(!value||typeof value!=='object'||value.sourceIdentityDigest!==undefined&&!sourceDigest(value.sourceIdentityDigest)||!uuidPattern.test(value.accountId)||typeof value.href!=='string'||!value.href.startsWith('/')||value.href.startsWith('//')||value.href.length>2048||/[^a-zA-Z0-9._~!$&'()*+,;=:@/%-]|%(?![\da-fA-F]{2})/.test(value.href)||
   typeof value.uid!=='string'||!value.uid.trim()||value.uid.length>1024||/[\x00-\x1f\x7f]/.test(value.uid)||!utc(value.start)||typeof value.zone!=='string'||value.zone.length>100||! /^[A-Za-z0-9_+/-]*$/.test(value.zone)||
   !integer(value.calendarDays)||value.calendarDays<0||value.calendarDays>365||!integer(value.milliseconds)||value.milliseconds<0||value.milliseconds%60000||value.calendarDays*1440+value.milliseconds/60000>525600||!integer(value.alarmDue)||
   typeof value.etag!=='string'||value.etag.length>256||!/^"[!#-~\u0080-\u00ff]*"$/.test(value.etag)||!uuidPattern.test(value.appliedPendingId)||typeof value.browserId!=='string'||value.browserId.length>10000)return null;
  try{
   const id=JSON.parse(value.browserId),event=JSON.parse(id[0]),start=Date.parse(value.start),minutes=value.calendarDays*1440+value.milliseconds/60000;
   const expected=['dav-display',value.accountId,value.href,value.uid,value.start,minutes,...(value.zone&&value.calendarDays?['calendarDays',value.calendarDays]:[]),...(sourceDigest(value.sourceIdentityDigest)?['sourceIdentity',value.sourceIdentityDigest]:[])];
   if(!Array.isArray(id)||!Array.isArray(event)||id.length!==4||id[1]!==value.start.slice(0,10)||id[2]!==start||id[3]!==value.alarmDue||JSON.stringify(event)!==JSON.stringify(expected))return null;
  }catch{return null}
  return {browserId:value.browserId,accountId:value.accountId,...(sourceDigest(value.sourceIdentityDigest)?{sourceIdentityDigest:value.sourceIdentityDigest}:{}),href:value.href,uid:value.uid,start:value.start,zone:value.zone,calendarDays:value.calendarDays,milliseconds:value.milliseconds,alarmDue:value.alarmDue,etag:value.etag,appliedPendingId:value.appliedPendingId};
 };
 const row=value=>{
  const source=target(value);
  if(!source||!uuidPattern.test(value.token)||!integer(value.plannedAt)||!integer(value.createdAt)||!integer(value.expiresAt)||value.createdAt>value.plannedAt||value.expiresAt!==value.plannedAt+day||value.expiresAt-value.createdAt>8*day||typeof value.retired!=='boolean')return null;
  return {...source,token:value.token,plannedAt:value.plannedAt,createdAt:value.createdAt,expiresAt:value.expiresAt,retired:value.retired};
 };
 const normalize=(records,clock)=>{
  if(!Array.isArray(records)||records.length>320)fail();
  const result=[],tokens=new Set(),ids=new Set();
  for(const item of records){const next=row(item);if(!next||next.expiresAt<=clock||tokens.has(next.token)||ids.has(next.browserId))continue;tokens.add(next.token);ids.add(next.browserId);result.push(next)}
  if(result.length>limit)fail();return result;
 };
 const transact=fn=>storage.update(records=>{const clock=now();if(!integer(clock))fail();const rows=normalize(records,clock);return fn(rows,clock)});
 return Object.freeze({
  plan({candidates=[],activeBrowserIds=[],pendingAccountIds=[],clearedBrowserIds=[],pendingSourceIdentities={}}={}){
   if(!pendingSourceIdentities||typeof pendingSourceIdentities!=='object'||Array.isArray(pendingSourceIdentities)||Object.keys(pendingSourceIdentities).length>20||Object.entries(pendingSourceIdentities).some(([id,value])=>!uuidPattern.test(id)||(value!==null&&!sourceDigest(value))))return Promise.reject(new Error('Ungültige aktuelle Anbieterquellen.'));
   if(!Array.isArray(candidates)||candidates.length>40||!Array.isArray(activeBrowserIds)||activeBrowserIds.length>20000||!Array.isArray(pendingAccountIds)||pendingAccountIds.length>20||pendingAccountIds.some(id=>!uuidPattern.test(id))||!Array.isArray(clearedBrowserIds)||clearedBrowserIds.length>40||[...activeBrowserIds,...clearedBrowserIds].some(id=>typeof id!=='string'||id.length>10000))return Promise.reject(new Error('Ungültige gerätelokale Erinnerungsziele.'));
   return transact((rows,clock)=>{
    const active=new Set(activeBrowserIds),pending=new Set(pendingAccountIds),handles=[],seen=new Set();let saturated=false;
    for(const entry of rows){if(!sourceDigest(entry.sourceIdentityDigest)||pending.has(entry.accountId)&&Object.hasOwn(pendingSourceIdentities,entry.accountId)&&pendingSourceIdentities[entry.accountId]!==entry.sourceIdentityDigest)entry.retired=true;else if(active.has(entry.browserId))entry.retired=false;else if(!pending.has(entry.accountId))entry.retired=true}
    for(const input of candidates){
     const source=target(input);if(!source||!sourceDigest(source.sourceIdentityDigest)||Object.hasOwn(pendingSourceIdentities,source.accountId)&&pendingSourceIdentities[source.accountId]!==source.sourceIdentityDigest||!active.has(source.browserId)||seen.has(source.browserId)||!integer(input.at)||input.at<=clock||input.at>clock+7*day)fail();seen.add(source.browserId);
     let current=rows.find(entry=>entry.browserId===source.browserId);
     if(!current){
      if(rows.length>=limit){saturated=true;continue}
      let token;for(let attempt=0;attempt<5;attempt++){const value=uuid();if(uuidPattern.test(value)&&!rows.some(entry=>entry.token===value)){token=value;break}}if(!token)fail();
      current={...source,token,plannedAt:input.at,createdAt:clock,expiresAt:input.at+day,retired:false};rows.push(current);
     }else{
      if(current.plannedAt!==input.at){current.createdAt=clock;current.plannedAt=input.at;current.expiresAt=input.at+day}
      Object.assign(current,source,{retired:false});
     }
     handles.push({browserId:current.browserId,id:nativeId(current.token),kind:'dav',davToken:current.token});
    }
    const explicit=new Set(clearedBrowserIds);for(const entry of rows)if(explicit.has(entry.browserId)&&!seen.has(entry.browserId))entry.retired=true;
    const mappings=rows.map(entry=>({browserId:entry.browserId,id:nativeId(entry.token)}));
    const clears=[...new Set([...rows.filter(entry=>entry.retired).map(entry=>nativeId(entry.token)),...clearedBrowserIds.map(id=>mappings.find(entry=>entry.browserId===id)?.id).filter(Boolean)])];
    return {rows,result:{handles,mappings,clearedIds:clears,saturated}};
   });
  },
  resolve(token){
   if(typeof token!=='string'||!uuidPattern.test(token))return Promise.resolve(null);
   return transact(rows=>({rows,result:rows.find(entry=>entry.token===token&&!entry.retired&&sourceDigest(entry.sourceIdentityDigest))||null}));
  },
  acknowledgeCleared(ids){
   if(!Array.isArray(ids)||ids.length>40||ids.some(id=>typeof id!=='string'))return Promise.reject(new Error('Ungültige Erinnerungsquittierung.'));
   return transact(rows=>{const cleared=new Set(ids),next=rows.filter(entry=>!entry.retired||!cleared.has(nativeId(entry.token)));return {rows:next,result:rows.length-next.length}});
  }
 });
}

export function createDavNativeReminderTargetStorage(database=globalThis.indexedDB){
 const databaseName='outlook-dav-native-targets',version=1,objectStore='targets';let opening=null;
 const unavailable=()=>new Error('Der gerätelokale Erinnerungsindex ist nicht verfügbar.');
 const open=()=>opening??=new Promise((resolve,reject)=>{
  if(!database||typeof database.open!=='function'){reject(unavailable());return}
  let request,settled=false;const timer=setTimeout(()=>fail(),5000);const fail=()=>{if(!settled){settled=true;clearTimeout(timer);opening=null;reject(unavailable())}};
  try{request=database.open(databaseName,version)}catch{fail();return}
  request.onupgradeneeded=()=>{const db=request.result;if(!db.objectStoreNames.contains(objectStore))db.createObjectStore(objectStore,{keyPath:'token'})};
  request.onerror=fail;request.onblocked=fail;
  request.onsuccess=()=>{const db=request.result;if(settled){db.close();return}settled=true;clearTimeout(timer);db.onversionchange=()=>{db.close();opening=null};resolve(db)};
 });
 return Object.freeze({update:async mutator=>{
  const db=await open();return new Promise((resolve,reject)=>{
   let transaction,result,settled=false;const timer=setTimeout(()=>{try{transaction?.abort()}catch{};fail()},5000);
   const fail=()=>{if(!settled){settled=true;clearTimeout(timer);reject(unavailable())}};
   try{
    transaction=db.transaction(objectStore,'readwrite');const store=transaction.objectStore(objectStore),request=store.getAll(undefined,321);
    transaction.onabort=fail;transaction.onerror=fail;transaction.oncomplete=()=>{if(!settled){settled=true;clearTimeout(timer);resolve(result)}};
    request.onerror=()=>{try{transaction.abort()}catch{};fail()};
    request.onsuccess=()=>{
     try{
      const previous=request.result;if(!Array.isArray(previous)||previous.length>320)throw unavailable();
      const next=mutator(previous);if(!next||!Array.isArray(next.rows)||next.rows.length>160||next.then)throw unavailable();
      let same=false;try{same=JSON.stringify(previous)===JSON.stringify(next.rows)}catch{}
      if(!same){store.clear();for(const entry of next.rows)store.put(entry)}result=next.result;
     }catch{try{transaction.abort()}catch{};fail()}
    };
   }catch{try{transaction?.abort()}catch{};fail()}
  });
 }});
}
