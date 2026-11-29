import {createHash,randomBytes} from 'node:crypto';

const googleScope='https://mail.google.com/ openid email';
const calendarEventScope='https://www.googleapis.com/auth/calendar.events.readonly';
const calendarWriteScope='https://www.googleapis.com/auth/calendar.events';
const calendarListScope='https://www.googleapis.com/auth/calendar.calendarlist.readonly';
const calendarScope=[calendarEventScope,calendarListScope,'openid','email'].join(' ');
const emailPattern=/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const digestPattern=/^[a-f0-9]{64}$/;
const calendarReadScopes=[calendarEventScope,calendarWriteScope,'https://www.googleapis.com/auth/calendar.readonly','https://www.googleapis.com/auth/calendar'];
const calendarListReadScopes=[calendarListScope,'https://www.googleapis.com/auth/calendar.calendarlist','https://www.googleapis.com/auth/calendar.readonly','https://www.googleapis.com/auth/calendar'];
export function googleOAuth(origin,env=process.env,http=fetch,{calendar=false}={}){
 const clientId=env.OUTLOOK_GOOGLE_CLIENT_ID||'';
 const clientSecret=env.OUTLOOK_GOOGLE_CLIENT_SECRET||'';
 if(!/^[\w.-]+\.apps\.googleusercontent\.com$/.test(clientId)||!clientSecret)return null;
 const clientBinding=createHash('sha256').update(calendar?'calendar:'+clientId:clientId).digest('hex');
 const callback=origin+'/oauth/google/callback';
 const pending=new Map();
 const authorizations=new Map();
 const live=new Map();
 const stableIdentity=identity=>typeof identity?.sub==='string'&&/^[!-~]{1,255}$/.test(identity.sub)?
  createHash('sha256').update(JSON.stringify(['google-openid-sub-v1',clientBinding,identity.sub])).digest('hex'):null;
 const writePermission=entry=>calendar&&entry?.writeRequested===true&&entry.identityVerified===true&&digestPattern.test(entry.stableIdentityDigest||'')&&entry.scopes?.includes(calendarWriteScope)===true;
 const authorization=entry=>({writeAuthorized:!!writePermission(entry),stableIdentityDigest:entry?.stableIdentityDigest||null});
 async function userinfo(access){
  const response=await http('https://openidconnect.googleapis.com/v1/userinfo',{
   headers:{Authorization:'Bearer '+access},redirect:'error',signal:AbortSignal.timeout(10000)
  });
  if(!response.ok)throw new Error('Google konnte das angemeldete Konto nicht bestätigen.');
  return response.json();
 }
 async function token(parameters){
  const body=new URLSearchParams({client_id:clientId,client_secret:clientSecret,...parameters});
  const response=await http('https://oauth2.googleapis.com/token',{method:'POST',body,redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!response.ok){
   if(parameters.grant_type==='refresh_token'&&response.status===400){
    const data=await response.json().catch(()=>null);
    if(data?.error==='invalid_grant')
     throw Object.assign(new Error('Google verlangt eine erneute Anmeldung.'),{googleReauthRequired:true});
   }
   throw new Error('Google konnte die Zugriffsfreigabe nicht bestätigen.');
  }
  const data=await response.json();
  if(typeof data.access_token!=='string'||data.access_token.length>5000||/[\x00-\x20\x7f]/.test(data.access_token)||
     !Number.isFinite(Number(data.expires_in))||Number(data.expires_in)<=0)throw new Error('Google hat keine gültige Zugriffsfreigabe geliefert.');
  if(calendar&&data.scope!==undefined&&(typeof data.scope!=='string'||data.scope.length>20000))throw Object.assign(new Error('Google hat ungültige Zugriffsrechte geliefert.'),{googleCalendarScopeDenied:true});
  const scopes=typeof data.scope==='string'?data.scope.split(/\s+/).filter(Boolean):null;
  if(calendar&&scopes&&!calendarReadScopes.some(scope=>scopes.includes(scope)))
   throw Object.assign(new Error('Der lesende Kalenderzugriff wurde nicht freigegeben.'),{googleCalendarScopeDenied:true});
  return {access:data.access_token,refresh:typeof data.refresh_token==='string'?data.refresh_token:'',
   until:Date.now()+Number(data.expires_in)*1000,scopes};
 }
 return {
  start(address,{remember=false,mailConnection,write=false}={}){
   if(typeof address!=='string'||address.length>254||!emailPattern.test(address))throw new Error('Prüfen Sie die E-Mail-Adresse.');
   if(mailConnection!==undefined){
    const uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
    if(!mailConnection||typeof mailConnection!=='object'||
     !(mailConnection.newConnection===true&&mailConnection.accountId===undefined&&mailConnection.connectionRevision===undefined||
      mailConnection.newConnection===undefined&&uuid.test(mailConnection.accountId)&&uuid.test(mailConnection.connectionRevision)))
     throw new Error('Öffnen Sie die Kontenübersicht und starten Sie die Google-Anmeldung erneut.');
   }
   const now=Date.now();
   for(const [key,item] of pending)if(item.expires<now)pending.delete(key);
   for(const [key,item] of authorizations)if(item.expires<now)authorizations.delete(key);
   if(pending.size+authorizations.size>=20)throw new Error('Es sind zu viele Anmeldungen offen.');
   const state=randomBytes(32).toString('base64url'),verifier=randomBytes(48).toString('base64url');
   pending.set(state,{address,verifier,remember:remember===true,writeRequested:calendar&&write===true,expires:now+300000,...(mailConnection?{mailConnection:{...mailConnection}}:{})});
   const link=new URL('https://accounts.google.com/o/oauth2/v2/auth');
   link.search=new URLSearchParams({client_id:clientId,redirect_uri:callback,response_type:'code',scope:calendar?(write===true?calendarScope.replace(calendarEventScope,calendarWriteScope):calendarScope):googleScope,
    state,code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',
    login_hint:address,access_type:'offline',prompt:'consent'});
   return link.href;
  },
  ownsState(state){return pending.has(state)},
  cancel(state){
   const item=pending.get(state)||authorizations.get(state);
   if(!item||item.committing)return false;
   item.cancelled=true;
   pending.delete(state);
   if(item.key)live.delete(item.key);
   return true;
  },
  complete(state){authorizations.delete(state)},
  async finish(query){
   const state=query.get('state'),item=pending.get(state);
   if(!item||item.expires<Date.now())throw new Error('Diese Anmeldung ist abgelaufen.');
   pending.delete(state);
   authorizations.set(state,item);
   const authorizationCurrent=()=>!item.cancelled&&item.expires>=Date.now()&&authorizations.get(state)===item;
   const checkCurrent=()=>{if(!authorizationCurrent())throw new Error('Die Google-Anmeldung wurde abgebrochen oder ist abgelaufen.')};
   const code=query.get('code');
   if(query.has('error')||!code||code.length>4096)throw new Error('Die Google-Anmeldung wurde abgebrochen.');
   const credentials=await token({grant_type:'authorization_code',code,code_verifier:item.verifier,redirect_uri:callback});
   checkCurrent();
   const identity=await userinfo(credentials.access);
   checkCurrent();
   if(identity?.email_verified!==true||typeof identity.email!=='string'||identity.email.toLowerCase()!==item.address.toLowerCase()){
    throw new Error('Melden Sie sich mit der E-Mail-Adresse an, die Sie im Klon eingegeben haben.');
   }
   if(!credentials.refresh)throw new Error('Google hat keinen Zugriff für die laufende Outlook-Sitzung gewährt.');
   const stableIdentityDigest=calendar?stableIdentity(identity):null;
   if(item.writeRequested&&credentials.scopes?.includes(calendarWriteScope)&&!stableIdentityDigest)
    throw new Error('Google konnte die dauerhafte Kontoidentität für Schreibzugriff nicht bestätigen.');
   const key=randomBytes(32).toString('hex');
   item.key=key;
   live.set(key,{...credentials,refreshing:null,...(calendar?{writeRequested:item.writeRequested,stableIdentityDigest,identityVerified:!!stableIdentityDigest,expectedEmail:identity.email.toLowerCase()}:{} )});
   return {email:identity.email,key,remember:item.remember,authorizationCurrent,
    authorizationCommit:()=>{checkCurrent();item.committing=true},...(item.mailConnection?{mailConnection:item.mailConnection}:{})};
  },
  exportGrant(key){
   const entry=live.get(key);
   if(!entry?.refresh)throw new Error('Die Google-Freigabe ist nicht verfügbar.');
   return {clientBinding,refresh:entry.refresh,
    ...(calendar?{listAuthorized:calendarListReadScopes.some(scope=>entry.scopes?.includes(scope)),...authorization(entry)}:{})};
  },
  resume(grant,{email}={}){
   if(!grant||grant.clientBinding!==clientBinding||typeof grant.refresh!=='string'||!/^[!-~]{1,5000}$/.test(grant.refresh))return null;
   if(calendar&&(Object.hasOwn(grant,'writeAuthorized')!==Object.hasOwn(grant,'stableIdentityDigest')||
    grant.writeAuthorized!==undefined&&typeof grant.writeAuthorized!=='boolean'||
    grant.stableIdentityDigest!==undefined&&grant.stableIdentityDigest!==null&&(typeof grant.stableIdentityDigest!=='string'||!digestPattern.test(grant.stableIdentityDigest))))return null;
   const proved=calendar&&grant.writeAuthorized===true&&digestPattern.test(grant.stableIdentityDigest||'');
   if(calendar&&grant.writeAuthorized===true&&!proved)return null;
   const key=randomBytes(32).toString('hex');
   live.set(key,{access:'',refresh:grant.refresh,until:0,refreshing:null,
    scopes:calendar?[proved?calendarWriteScope:calendarEventScope,...(grant.listAuthorized===true?[calendarListScope]:[])]:null,
    ...(calendar?{writeRequested:!!proved,identityVerified:false,stableIdentityDigest:grant.stableIdentityDigest||null,expectedEmail:typeof email==='string'?email.toLowerCase():null}:{})});
   return key;
  },
  async access(key){
   const entry=live.get(key);
   if(!entry)throw new Error('Melden Sie das Google-Konto erneut an.');
   if(Date.now()+60000<entry.until)return entry.access;
   if(!entry.refreshing){
    entry.refreshing=token({grant_type:'refresh_token',refresh_token:entry.refresh}).then(async next=>{
     if(calendar&&entry.stableIdentityDigest){
      const identity=await userinfo(next.access);
      if(identity?.email_verified!==true||typeof identity.email!=='string'||stableIdentity(identity)!==entry.stableIdentityDigest||entry.expectedEmail&&identity.email.toLowerCase()!==entry.expectedEmail)
       throw Object.assign(new Error('Die Google-Kontoidentität wurde geändert. Melden Sie sich erneut an.'),{googleReauthRequired:true});
     }
     if(calendar&&live.get(key)!==entry)throw new Error('Die Google-Verbindung wurde geändert.');
     Object.assign(entry,{...next,refresh:next.refresh||entry.refresh,scopes:next.scopes??entry.scopes,
      ...(calendar?{identityVerified:!!entry.stableIdentityDigest}:{})});
     return entry.access;
    }).catch(error=>{
     if(calendar&&(error.googleCalendarScopeDenied||error.googleReauthRequired))entry.scopes=[];
     if(error.googleReauthRequired)throw error;
     throw new Error('Die Google-Anmeldung konnte gerade nicht geprüft werden. Versuchen Sie es erneut.');
    })
      .finally(()=>{entry.refreshing=null});
   }
   return entry.refreshing;
  },
  permitsCalendarList(key){return calendar&&calendarListReadScopes.some(scope=>live.get(key)?.scopes?.includes(scope))},
  calendarAuthorization(key){return authorization(live.get(key))},
  needsCalendarWriteValidation(key){const entry=live.get(key);return calendar&&entry?.writeRequested===true&&entry.identityVerified===false&&digestPattern.test(entry.stableIdentityDigest||'')&&entry.scopes?.includes(calendarWriteScope)===true},
  clear(key){live.delete(key)}
 };
}

export function googleCalendarManager(oauth,http=fetch,vault=null){
 const accounts=new Map();
 const remembered=new Map();
 const primary={id:'primary',name:'Hauptkalender',primary:true,timeZone:'',accessRole:'unknown',writable:false};
 let loaded=false,loading=null,loadError='',updates=Promise.resolve();
 const identity=email=>createHash('sha256').update(email.toLowerCase()).digest('hex');
 const authorization=key=>oauth?.calendarAuthorization?.(key)||{writeAuthorized:false,stableIdentityDigest:null};
 const entry=(email,key)=>({id:identity(email),email,key,connectionGeneration:randomBytes(32).toString('hex'),stableIdentityDigest:authorization(key).stableIdentityDigest,listed:new Map(),listRequest:null});
 const list=()=>Array.from(accounts.values(),({id,email,key,connectionGeneration,stableIdentityDigest})=>({
  id,email,listAuthorized:!!oauth?.permitsCalendarList(key),remembered:remembered.has(id),needsReconnect:!key,
  writeAuthorized:!!key&&authorization(key).writeAuthorized,connectionGeneration,
  stableIdentityDigest:authorization(key).stableIdentityDigest||stableIdentityDigest||null
 }));
 const readSourceGuard=(source,account,calendarId,signal)=>{
  if(source===undefined)return()=>{};
  const changed=()=>Object.assign(new Error('Die Google-Kalenderquelle wurde geändert. Laden Sie ausdrücklich neu.'),{code:'google-read-source-changed'});
  if(!source||typeof source!=='object'||Array.isArray(source)||Object.keys(source).sort().join(',')!=='accountId,calendarId,generation,identity'||!digestPattern.test(source.accountId||'')||!digestPattern.test(source.generation||'')||source.identity!==null&&!digestPattern.test(source.identity||'')||source.accountId!==account.id||source.calendarId!==calendarId||calendarId!=='primary'&&!digestPattern.test(calendarId))throw changed();
  source=Object.freeze({...source});const key=account.key,generation=account.connectionGeneration,providerId=calendarId==='primary'?'primary':account.listed.get(calendarId)?.providerId;
  return()=>{signal?.throwIfAborted();if(accounts.get(account.id)!==account||account.key!==key||!key||generation!==source.generation||account.connectionGeneration!==generation||(authorization(key).stableIdentityDigest||account.stableIdentityDigest||null)!==source.identity||calendarId!=='primary'&&account.listed.get(calendarId)?.providerId!==providerId)throw changed();return true};
 };
 const requireAccount=id=>{
  const account=accounts.get(id);
  if(!account)throw new Error('Verbinden Sie den Google-Kalender erneut.');
  return account;
 };
 const needsReconnect=()=>Object.assign(new Error('Melden Sie den Google-Kalender erneut an.'),{googleReauthRequired:true});
 const serial=action=>{
  const request=updates.then(action);
  updates=request.catch(()=>{});
  return request;
 };
 async function restore(){
  if(!vault||loaded)return;
  if(loading)return loading;
  loading=(async()=>{
   try{
    const rows=await vault.read(),validated=new Map();
    if(!Array.isArray(rows)||rows.length>20)throw new Error();
    for(const row of rows){
     const {email,grant}=row||{};
     if(typeof email!=='string'||email.length>254||!emailPattern.test(email)||!grant||
      typeof grant.clientBinding!=='string'||!(/^[a-f0-9]{64}$/).test(grant.clientBinding)||
      typeof grant.refresh!=='string'||!(/^[!-~]{1,5000}$/).test(grant.refresh)||
      typeof grant.listAuthorized!=='boolean'||
      Object.keys(grant).some(key=>!['clientBinding','refresh','listAuthorized','writeAuthorized','stableIdentityDigest'].includes(key))||
      Object.hasOwn(grant,'writeAuthorized')!==Object.hasOwn(grant,'stableIdentityDigest')||
      grant.writeAuthorized!==undefined&&typeof grant.writeAuthorized!=='boolean'||
      grant.stableIdentityDigest!==undefined&&grant.stableIdentityDigest!==null&&(typeof grant.stableIdentityDigest!=='string'||!digestPattern.test(grant.stableIdentityDigest))||
      grant.writeAuthorized===true&&!digestPattern.test(grant.stableIdentityDigest||'')||validated.has(identity(email)))throw new Error();
     validated.set(identity(email),{email,grant});
    }
    for(const [id,row] of validated){
     remembered.set(id,row);
     if(!accounts.has(id))accounts.set(id,entry(row.email,oauth?.resume(row.grant,{email:row.email})||null));
    }
    loaded=true;loadError='';
   }catch{loadError='Gespeicherte Google-Kalender konnten nicht aus dem Schlüsselbund geladen werden.'}
   finally{loading=null}
  })();
  return loading;
 }
 function writeRemembered(id,next){
  const rows=Array.from(remembered.entries()).filter(([key])=>key!==id).map(([,value])=>value);
  if(next)rows.push(next);
  return vault.write(rows);
 }
 async function access(account){
  const key=account.key;
  if(!key||!oauth)throw needsReconnect();
  try{return await oauth.access(key)}
  catch(error){
   if(error.googleReauthRequired&&account.key===key){
    oauth.clear(key);
    account.key=null;
    account.listed.clear();
   }
   throw error;
  }
 }
 const manager={
  list,
  async restore(){
   await restore();
   return {available:!!vault,error:loadError};
  },
  async connect({email,key,remember=false}){
   try{
    return await serial(async()=>{
     await restore();
     const account=entry(email,key),id=account.id;
     const previous=accounts.get(id);
     if(!previous&&accounts.size>=20)throw new Error('Es sind zu viele Google-Kalender verbunden.');
     if(remember&&(!vault||!loaded))throw new Error(loadError||'Der macOS-Schlüsselbund ist nicht verfügbar.');
     if(remember||remembered.has(id)){
      const row=remember?{email,grant:oauth.exportGrant(key)}:null;
      await writeRemembered(id,row);
      if(row)remembered.set(id,row);else remembered.delete(id);
     }
     accounts.set(id,account);
     if(previous?.key&&previous.key!==key)oauth.clear(previous.key);
    });
   }catch(error){oauth.clear(key);throw error}
  },
  async forget(id){
   return serial(async()=>{
    await restore();
    if(vault&&!loaded)throw new Error(loadError);
    if(remembered.has(id)){
     await writeRemembered(id,null);
     remembered.delete(id);
    }
    const account=accounts.get(id);
    if(account?.key)oauth?.clear(account.key);
    accounts.delete(id);
    return list();
   });
  },
  async calendars({id,source:readSource},signal){
   await restore();
   const account=requireAccount(id);
   if(!account.key)throw needsReconnect();
   const readCurrent=readSourceGuard(readSource,account,'primary',signal);readCurrent();const receipt=()=>readSource===undefined?{}:{account:list().find(row=>row.id===account.id)};
   const primaryOnly=()=>{readCurrent();return{calendars:[primary],listAuthorized:false,...receipt()}};
   if(!oauth.permitsCalendarList(account.key))return primaryOnly();
   const request={};
   account.listRequest=request;
   const fetchPages=googleCalendarPages(http,signal,readCurrent);readCurrent();const accessToken=await access(account);readCurrent();
   if(accounts.get(id)!==account||account.listRequest!==request)throw new Error('Die Kalenderverbindung wurde geändert. Starten Sie den Abruf erneut.');
   if(!oauth.permitsCalendarList(account.key)){
    account.listed.clear();
    return primaryOnly();
   }
   const url=new URL('https://www.googleapis.com/calendar/v3/users/me/calendarList');
   url.search=new URLSearchParams({minAccessRole:'reader',showDeleted:'false',showHidden:'false',maxResults:'250',
    fields:'kind,nextPageToken,items(id,summary,summaryOverride,timeZone,primary,accessRole,hidden,deleted)'});
   const found=await fetchPages(url,accessToken,'calendar#calendarList',500,512_000,item=>googleCalendarListEntry(id,item));
   if(accounts.get(id)!==account||account.listRequest!==request)throw new Error('Die Kalenderverbindung wurde geändert. Starten Sie den Abruf erneut.');
   readCurrent();account.listed=new Map(found.map(item=>[item.id,Object.freeze(item)]));
   const calendars=found.map(({providerId,...item})=>({...item,writable:authorization(account.key).writeAuthorized&&['owner','writer'].includes(item.accessRole)})).sort((a,b)=>Number(b.primary)-Number(a.primary)||a.name.localeCompare(b.name,'de'));
   if(!calendars.some(item=>item.primary))calendars.unshift(primary);
   readCurrent();return {calendars,listAuthorized:true,...receipt()};
  },
  async events({id,calendarId='primary',timeMin,timeMax,source:readSource},signal){
   await restore();
   const account=requireAccount(id);
   if(!account.key)throw needsReconnect();
   const readCurrent=readSourceGuard(readSource,account,calendarId,signal);readCurrent();
   const providerId=calendarId==='primary'?'primary':account.listed.get(calendarId)?.providerId;
   if(!providerId||calendarId!=='primary'&&!oauth.permitsCalendarList(account.key))
    throw new Error('Dieser Google-Kalender ist nicht verfügbar. Laden Sie die Kalenderliste erneut.');
   const utc=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
   const validTime=value=>typeof value==='string'&&utc.test(value)&&Number.isFinite(Date.parse(value))&&
    new Date(value).toISOString().slice(0,19)===value.slice(0,19);
   if(!validTime(timeMin)||!validTime(timeMax)||Date.parse(timeMax)<=Date.parse(timeMin)||
    Date.parse(timeMax)-Date.parse(timeMin)>730*86400000)throw new Error('Wählen Sie einen gültigen Zeitraum bis zu 730 Tagen.');
   const fetchPages=googleCalendarPages(http,signal,readCurrent);readCurrent();
   const accessToken=await access(account);readCurrent();
   if(accounts.get(id)!==account)throw new Error('Die Kalenderverbindung wurde geändert. Starten Sie den Abruf erneut.');
   if(calendarId!=='primary'&&!oauth.permitsCalendarList(account.key))
    throw new Error('Der Zugriff auf weitere Google-Kalender ist nicht mehr freigegeben.');
   const url=new URL('https://www.googleapis.com/calendar/v3/calendars/'+encodeURIComponent(providerId)+'/events');
   url.search=new URLSearchParams({timeMin,timeMax,singleEvents:'true',showDeleted:'false',maxResults:'250',
    fields:'kind,nextPageToken,items(id,etag,eventType,locked,recurringEventId,summary,description,location,start,end,visibility,transparency,status)'});
   const events=await fetchPages(url,accessToken,'calendar#events',2000,4_000_000,item=>{
    if(item?.status==='cancelled')return null;
    const event=googleCalendarEvent(item);
    if(!event)throw new Error('Google hat ungültige Kalenderdaten geliefert.');
    return event;
   });
   if(accounts.get(id)!==account||calendarId!=='primary'&&account.listed.get(calendarId)?.providerId!==providerId)
    throw new Error('Die Kalenderverbindung wurde geändert. Starten Sie den Abruf erneut.');
   readCurrent();return events;
  },
  async eventsWithSource(input,signal){
   await restore();
   const account=requireAccount(input?.id),generation=account.connectionGeneration;
   const events=await manager.events(input,signal);
   if(signal?.aborted||accounts.get(account.id)!==account||account.connectionGeneration!==generation)
    throw new Error('Die Kalenderverbindung wurde geändert. Starten Sie den Abruf erneut.');
   return {events,account:list().find(item=>item.id===account.id)};
  },
  async resolveCalendarSource(source,{write=false,signal,reconnectIdentityProbe=false}={}){
   const changed=()=>Object.assign(new Error('Die Google-Kalenderquelle wurde geändert. Öffnen Sie den Termin erneut.'),{code:'google-calendar-source-changed'});
   if(!source||!digestPattern.test(source.accountId||'')||!digestPattern.test(source.identity||'')||!digestPattern.test(source.generation||'')||
    typeof source.calendarId!=='string'||!source.calendarId||source.calendarId.length>1024||
    source.providerId!==undefined&&(typeof source.providerId!=='string'||!source.providerId||source.providerId.length>1024||/[\x00-\x1f\x7f]/.test(source.providerId)))throw changed();
   source=Object.freeze({accountId:source.accountId,identity:source.identity,generation:source.generation,calendarId:source.calendarId,
    ...(source.providerId!==undefined?{providerId:source.providerId}:{})});
   await restore();const account=requireAccount(source.accountId),key=account.key;
   const probe=reconnectIdentityProbe===true&&write!==true;
   const assertBase=(allowPendingWrite=false)=>{
    if(signal?.aborted)throw Object.assign(new Error('Kalenderprüfung abgebrochen.'),{name:'AbortError'});
    const auth=authorization(key);
    if(!key||accounts.get(account.id)!==account||account.key!==key||auth.stableIdentityDigest!==source.identity||
     !probe&&account.connectionGeneration!==source.generation)throw changed();
    if(write===true&&!auth.writeAuthorized&&!(allowPendingWrite&&oauth.needsCalendarWriteValidation?.(key)))throw new Error('Schreibzugriff wurde nicht ausdrücklich freigegeben. Verbinden Sie den Google-Kalender erneut.');
    return true;
   };
   assertBase(true);
   if(!account.listed.has(source.calendarId)&&oauth.permitsCalendarList(key)){
    await manager.calendars({id:account.id},signal);assertBase();
   }
   let metadata=account.listed.get(source.calendarId);
   if(!metadata&&source.calendarId!=='primary')throw new Error('Laden Sie die Google-Kalenderliste erneut.');
   const providerId=metadata?.providerId||'primary';
   if(source.providerId!==undefined&&source.providerId!==providerId)throw changed();
   const accessToken=await access(account);assertBase();
   if(oauth.permitsCalendarList(key)){
    const timeout=AbortSignal.timeout(10000),abort=signal?AbortSignal.any([signal,timeout]):timeout;
    abort.throwIfAborted();assertBase();
    const url=new URL('https://www.googleapis.com/calendar/v3/users/me/calendarList/'+encodeURIComponent(providerId));
    url.searchParams.set('fields','id,summary,summaryOverride,timeZone,primary,accessRole,hidden,deleted');
    const response=await http(url.href,{headers:{Authorization:'Bearer '+accessToken},redirect:'error',signal:abort});
    assertBase();if(!response.ok)throw new Error('Die aktuellen Kalenderrechte konnten nicht bestätigt werden.');
    const item=await response.json();assertBase();abort.throwIfAborted();
    metadata=googleCalendarListEntry(account.id,item);
    if(!metadata||metadata.id!==source.calendarId||source.calendarId==='primary'&&!metadata.primary||providerId!=='primary'&&metadata.providerId!==providerId)throw changed();
    account.listed.set(source.calendarId,Object.freeze(metadata));
   }else{
    if(write===true||source.providerId!==undefined&&source.providerId!=='primary')throw new Error('Die aktuellen Kalenderrechte müssen erneut freigegeben werden.');
    metadata={...primary,providerId:'primary'};
   }
   const writable=authorization(key).writeAuthorized&&['owner','writer'].includes(metadata.accessRole);
   if(write===true&&!writable)throw new Error('Dieser Google-Kalender ist nur zum Lesen freigegeben.');
   const heldMetadata=metadata,heldGeneration=account.connectionGeneration;
   const assertCurrent=()=>{
    assertBase();
    if(account.connectionGeneration!==heldGeneration||oauth.permitsCalendarList(key)&&account.listed.get(source.calendarId)!==heldMetadata||
     write===true&&(!authorization(key).writeAuthorized||!['owner','writer'].includes(heldMetadata.accessRole)))throw changed();
    return true;
   };
   const resolved=Object.freeze({accountId:account.id,identity:source.identity,generation:heldGeneration,calendarId:source.calendarId,providerId:metadata.providerId});
   assertCurrent();return Object.freeze({source:resolved,accessToken,calendarName:metadata.name,accessRole:metadata.accessRole,writable:write===true&&writable,assertCurrent});
  }
 };
 return manager;
}

function googleCalendarPages(http,signal,readCurrent=()=>{}){
 const timeout=AbortSignal.timeout(25_000);
 const abort=signal?AbortSignal.any([signal,timeout]):timeout;
 abort.throwIfAborted();
 return async (url,access,kind,maxItems,maxBytes,normalizeItem)=>{
   const entries=[];
   const entryIds=new Set();
   const fetchedPages=new Set();
   let totalBytes=0;
   for(let page=0;page<20;page++){
    let response;
    try{
     readCurrent();response=await http(url.href,{headers:{Authorization:'Bearer '+access},redirect:'error',signal:abort});
    }catch(error){if(error?.code==='google-read-source-changed')throw error;
     throw new Error(timeout.aborted?'Der Google-Kalenderabruf dauerte zu lange. Versuchen Sie es erneut.':
      'Der Google-Kalender konnte nicht abgerufen werden.');
    }
    readCurrent();if(!response.ok)throw new Error(response.status===401||response.status===403?
     'Google hat den Kalenderzugriff verweigert. Prüfen Sie die Freigabe und die aktivierte Calendar API.':
     'Der Google-Kalender konnte nicht abgerufen werden.');
    let result;
    try{readCurrent();result=await response.json();readCurrent()}catch(error){if(error?.code==='google-read-source-changed')throw error;
     throw new Error(timeout.aborted?'Der Google-Kalenderabruf dauerte zu lange. Versuchen Sie es erneut.':
      'Google hat ungültige Kalenderdaten geliefert.');
    }
    readCurrent();const items=result?.kind===kind&&result.items===undefined?[]:result?.items;
    if(!Array.isArray(items)||items.length>250)throw new Error('Google hat ungültige Kalenderdaten geliefert.');
    for(const item of items){
     const entry=normalizeItem(item);
     if(!entry)continue;
     if(entryIds.has(entry.id))throw new Error('Google hat ungültige Kalenderdaten geliefert.');
     entryIds.add(entry.id);
     entries.push(entry);
     totalBytes+=Buffer.byteLength(JSON.stringify(entry));
     if(entries.length>maxItems||totalBytes>maxBytes)
      throw new Error(kind==='calendar#events'?
       'Der gewählte Zeitraum enthält zu viele Kalenderdaten. Wählen Sie einen kleineren Zeitraum.':
       'Die Google-Kalenderliste enthält zu viele Einträge.');
    }
    if(result.nextPageToken===undefined){
     abort.throwIfAborted();
     return entries;
    }
    if(typeof result.nextPageToken!=='string'||!result.nextPageToken||result.nextPageToken.length>4096||fetchedPages.has(result.nextPageToken))
     throw new Error('Google hat ungültige Kalenderdaten geliefert.');
    fetchedPages.add(result.nextPageToken);
    url.searchParams.set('pageToken',result.nextPageToken);
   }
   throw new Error(kind==='calendar#events'?'Der Google-Kalender enthält zu viele Ergebnisse. Wählen Sie einen kleineren Zeitraum.':
    'Die Google-Kalenderliste enthält zu viele Einträge.');
 };
}

function googleCalendarListEntry(accountId,item){
 if(item?.hidden===true||item?.deleted===true||item?.accessRole==='freeBusyReader')return null;
 if(!item||typeof item.id!=='string'||!item.id||item.id.length>1024||/^[.]{1,2}$|[\u0000-\u001f\u007f]/.test(item.id)||
  !['reader','writerWithoutPrivateAccess','writer','owner'].includes(item.accessRole))
  throw new Error('Google hat ungültige Kalenderdaten geliefert.');
 const primary=item.primary===true;
 const rawName=[item.summaryOverride,item.summary].find(value=>typeof value==='string'&&value.trim());
 const name=rawName?rawName.trim().slice(0,250):primary?'Hauptkalender':'Kalender ohne Namen';
 const id=primary?'primary':createHash('sha256').update(JSON.stringify([accountId,item.id])).digest('hex');
 const timeZone=typeof item.timeZone==='string'?item.timeZone.slice(0,100):'';
 return {id,name,primary,timeZone,providerId:item.id,accessRole:item.accessRole};
}

function googleCalendarEvent(item){
 if(!item||typeof item.id!=='string'||!item.id||item.id.length>1024||/[\u0000-\u001f\u007f]/.test(item.id))return null;
 const text=(value,max)=>typeof value==='string'?value.slice(0,max):'';
 const datePart=value=>{
  if(typeof value?.date==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(value.date)){
   const timestamp=Date.parse(value.date+'T00:00:00Z');
   if(Number.isFinite(timestamp)&&new Date(timestamp).toISOString().slice(0,10)===value.date)return {date:value.date};
  }
  if(typeof value?.dateTime==='string'&&value.dateTime.length<=64&&
   /(?:Z|[+-]\d{2}:\d{2})$/.test(value.dateTime)&&Number.isFinite(Date.parse(value.dateTime)))return {dateTime:value.dateTime};
  return null;
 };
 const start=datePart(item.start),end=datePart(item.end);
 if(!start||!end||Boolean(start.date)!==Boolean(end.date))return null;
 if(start.date?end.date<=start.date:Date.parse(end.dateTime)<Date.parse(start.dateTime))return null;
 const metadata={};let safeMetadata=true;
 for(const [key,max] of [['eventType',64],['recurringEventId',1024]]){
  if(item[key]===undefined)continue;
  if(typeof item[key]==='string'&&item[key]&&item[key].length<=max&&!/[\x00-\x1f\x7f]/.test(item[key]))metadata[key]=item[key];
  else safeMetadata=false;
 }
 if(item.locked!==undefined){if(typeof item.locked==='boolean')metadata.locked=item.locked;else safeMetadata=false;}
 if(safeMetadata&&typeof item.etag==='string'&&item.etag.length<=256&&/^"[\x21\x23-\x7e]{1,254}"$/.test(item.etag))metadata.etag=item.etag;
 return {id:item.id,summary:text(item.summary,500),description:text(item.description,8000),location:text(item.location,1000),
  ...metadata,
  start,end,visibility:item.visibility==='private'||item.visibility==='confidential'?'private':'default',
  transparency:item.transparency==='transparent'?'transparent':'opaque'};
}
