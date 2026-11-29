// Explicit composition with the unchanged Legacy barrier; no Legacy write grant
// survives retirement and no source/profile authority is minted by this adapter.
export function createMailProviderRuntimeBinding({legacyBarrier,provider,getDriver}){
 const active=()=>getDriver()!=null;
 const sourceBarrier=new Proxy(legacyBarrier,{get(target,key){
  if(key==='pauseLegacyWrites')return()=>{const legacy=target.pauseLegacyWrites(),next=provider.pause();return{flush:callback=>legacy.flush(callback),resume(){legacy.resume();next.resume()},commit(mode){legacy.commit(mode);next.commit()}}};
  if(key==='abortRequests')return()=>{target.abortRequests();provider.abortRequests()};
  if(key==='settleRequests')return async()=>{await Promise.all([target.settleRequests(),provider.settleRequests()])};
  if(key==='assertNoUnknownWriters')return()=>target.assertNoUnknownWriters()&&provider.status().pending===0;
  if(key==='status')return()=>{const legacy=target.status(),next=provider.status();return{...legacy,paused:legacy.paused&&next.paused,pending:legacy.pending+next.pending}};
  return Reflect.get(target,key)
 }});
 const accountCapability=area=>area==='mail-receive'?'mail.sync':area==='mail-account-actions'?'mail.accountSetup':null;
 const accountBarrier=new Proxy(legacyBarrier,{get(target,key){if(key==='guardArea')return(area,...args)=>active()&&accountCapability(area)?provider.guard(provider.capture(accountCapability(area)),accountCapability(area)):target.guardArea(area,...args);if(key==='run')return(area,operation,options)=>active()&&accountCapability(area)?provider.run(accountCapability(area),()=>operation(),options):target.run(area,operation,options);return Reflect.get(target,key)}});
 const requireSchedule=()=>{if(getDriver()?.allows('mail.schedule')!==true)throw Object.assign(Error('The active schedule writer is unavailable'),{code:'unsupported'});return provider.guard(provider.capture('mail.send'),'mail.send')};
 const scheduleBarrier=new Proxy(legacyBarrier,{get(target,key){if(key==='guardArea')return(area,...args)=>active()&&area==='mail-timers'?requireSchedule():target.guardArea(area,...args);if(key==='run')return(area,operation,options)=>active()&&area==='mail-timers'?(requireSchedule(),provider.run('mail.send',()=>operation(),options)):target.run(area,operation,options);return Reflect.get(target,key)}});
 return Object.freeze({sourceBarrier,accountBarrier,scheduleBarrier});
}
export function activeMailProviderRequestCapability(path){
 if(path==='/bridge/calendar/reminders')return'calendar.mail';
 if(typeof path==='string'&&/^\/bridge\/mail\/(?:yahoo|fastmail)\/status\?state=[A-Za-z0-9_-]{43}$/.test(path))return'mail.accountSetup';
 if(["/bridge/mail/discover", "/bridge/mail/runtime", "/bridge/mail/verify-settings", "/bridge/mail/connect", "/bridge/mail/check-connection", "/bridge/mail/forget", "/bridge/mail/unremember", "/bridge/mail/reload", "/bridge/mail/repair", "/bridge/mail/folders", "/bridge/mail/google/start", "/bridge/mail/google/status", "/bridge/mail/google/cancel", "/bridge/mail/yahoo/availability", "/bridge/mail/yahoo/start", "/bridge/mail/yahoo/status", "/bridge/mail/yahoo/finish", "/bridge/mail/yahoo/cancel", "/bridge/mail/fastmail/availability", "/bridge/mail/fastmail/start", "/bridge/mail/fastmail/status", "/bridge/mail/fastmail/finish", "/bridge/mail/fastmail/cancel"].includes(path))return'mail.accountSetup';
 if(['/bridge/next','/bridge/result','/bridge/heartbeat','/bridge/mail/search','/bridge/mail/download'].includes(path))return'mail.api';
 if(path==='/bridge/mail/receive'||path==='/bridge/mail/accounts')return'mail.sync';
 if(path==='/bridge/mail/send'||/^\/bridge\/mail\/(?:smime-compose|smime-protection)\/(?:prepare|confirm|cancel|status)$/.test(path))return'mail.send';
 return null;
}

export function createMailProviderReceiveAdapter({legacy,provider,getDriver}){return Object.freeze({capture(){return getDriver()!=null?provider.capture('mail.sync'):legacy.capture()},guard(handle){return getDriver()!=null?provider.guard(handle,'mail.sync'):legacy.guard(handle)},commit(handle,operation){if(getDriver()!=null){provider.guard(handle,'mail.sync');return operation()}return legacy.commit(handle,operation)}})}
