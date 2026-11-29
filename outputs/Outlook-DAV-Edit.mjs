import {randomUUID} from 'node:crypto';
import {davCreateDateRange,davCreateDateShift,davCreateDateLabel} from './DavWriteContext.mjs';
import {readDavVcardPrimaryFields,rewriteDavVcardPrimaryField,readDavVcardPostalAddress,rewriteDavVcardPostalAddress} from './DavVcardPrimaryField.mjs';
import {readDavCalendarTitleTargets,rewriteDavCalendarFloatingDefinition,readDavCalendarInstanceFields,rewriteDavCalendarInstanceFields,davCalendarEditContent,rewriteDavCalendarDisplayAlarm,rewriteDavCalendarUnboundedUtcInstance,rewriteDavCalendarUnboundedUtcReset,rewriteDavCalendarUnboundedUtcDuration,rewriteDavCalendarFloatingEndSeriesDuration,rewriteDavCalendarFloatingInstance,rewriteDavCalendarFloatingInstanceReset,rewriteDavCalendarFloatingSeriesDuration,rewriteDavCalendarFloatingDurationStart,rewriteDavCalendarFloatingDurationValue,rewriteDavCalendarFloatingTime,rewriteDavCalendarNamedStoredDurationInstance,rewriteDavCalendarNamedStoredDurationReset,rewriteDavCalendarNamedStoredSeriesDuration,rewriteDavCalendarStoredDurationInstance,rewriteDavCalendarStoredDurationReset,rewriteDavCalendarStoredSeriesDuration,rewriteDavCalendarDateSeriesDuration,rewriteDavCalendarDateInstanceTime,rewriteDavCalendarDateInstanceReset,davCalendarKnownIanaZone,rewriteDavCalendarNamedInstanceTime,rewriteDavCalendarNamedInstanceReset,rewriteDavCalendarNamedSeriesDuration,rewriteDavCalendarWeeklyInstanceReset,rewriteDavCalendarWeeklyInstanceTime,rewriteDavCalendarWeeklySeriesDuration,rewriteDavCalendarDurationValue,rewriteDavCalendarDurationStart,rewriteDavCalendarDateTime,rewriteDavCalendarNamedTime,rewriteDavCalendarUtcTime,rewriteDavCalendarTitle,rewriteDavCalendarLocation,rewriteDavCalendarNotes} from './DavCalendarTitle.mjs';

const names={
 alarmTime:'Die Alarm-Ortszeit fehlt oder ist mehrdeutig. Wählen Sie einen anderen Vorlauf.',
 private_access:'Der Anbieter bestätigt für diesen privaten Termin nicht eindeutig Ihr Eigentum und das Schreibrecht. Der Termin bleibt nur lesbar.',
 settings:'Dieser Servereintrag kann hier nicht bearbeitet werden.',
 changed:'Der Eintrag wurde beim Anbieter geändert. Aktualisieren Sie die Serveransicht vor einem neuen Versuch.',
 zoneTime:'Eine Ortszeit in der Terminzone ist nicht vorhanden oder mehrdeutig. Diese Serie wird nicht teilweise geändert.',
 seriesStart:'DTSTART passt nicht zum Serienmuster (BYMONTH/BYDAY/BYMONTHDAY/BYSETPOS). Diese nach RFC uneindeutige Serie wird nicht teilweise bearbeitet.',
 seriesLimit:'Die Serie umfasst mehr als 52 gültige Vorkommen. Eine unvollständige Vorschau wird nicht angeboten.',
 excluded:'Dieses Vorkommen ist durch EXDATE ausgeschlossen. Es wird nicht automatisch wiederhergestellt.',
 uncertain:'Ob der Anbieter gespeichert hat, ist unklar. Aktualisieren Sie die Serveransicht vor einem neuen Versuch.',
 connection:'Der Anbieter konnte nicht erreicht werden.',
 locked:'Der Anbieter hat den Eintrag vorübergehend gesperrt.',
 redirect:'Der Anbieter leitet den Eintrag an eine andere Adresse um. Aktualisieren Sie die Serveransicht.',
 auth:'Der Anbieter hat die Anmeldung oder Änderung abgelehnt.',
 unchanged:'Das Feld enthält bereits diesen Wert.',
 expired:'Die Bestätigung ist abgelaufen oder wurde bereits verwendet.'
};
const failure=(kind,status=kind==='settings'?400:409)=>({status,result:{error:names[kind]||'Der Anbieter hat die Änderung nicht bestätigt.',kind}});
const strongTag=value=>typeof value==='string'&&value.length<=256&&/^"[!#-~\u0080-\u00ff]*"$/.test(value);
const validHref=value=>typeof value==='string'&&/^\/(?!\/)[\x21-\x7e]{1,2047}$/.test(value);
function validName(value){
 return typeof value==='string'&&value.trim().length>0&&[...value].length<=120&&!/[\p{Cc}\p{Cs}]/u.test(value);
}
function fold(line){
 let result='',length=0;
 for(const character of line){
  const size=Buffer.byteLength(character);
  if(length+size>75){result+='\r\n ';length=1}
  result+=character;
  length+=size;
 }
 return result;
}
export function renameDavVcard(data,name){
 if(typeof data!=='string'||Buffer.byteLength(data)>500_000||!validName(name))return null;
 const lines=data.split(/\r\n|\n|\r/);
 const starts=lines.filter(line=>/^BEGIN:VCARD$/i.test(line));
 const ends=lines.filter(line=>/^END:VCARD$/i.test(line));
 if(starts.length!==1||ends.length!==1||!/^BEGIN:VCARD$/i.test(lines[0])||
  !/^END:VCARD$/i.test(lines.findLast(line=>line.length)||'')||
  lines.filter(line=>/^VERSION:[34]\.0$/i.test(line)).length!==1||
  lines.filter(line=>/^(?:[a-z0-9-]+\.)?UID(?:[;:])/i.test(line)).length!==1)return null;
 const matching=lines.flatMap((line,index)=>/^(?:[a-z0-9-]+\.)?FN(?:[;:])/i.test(line)?[index]:[]);
 if(matching.length!==1)return null;
 const start=matching[0];
 // Encoded or structured alternate name representations require an editor aware of their parameters.
 if(!/^(?:[a-z0-9-]+\.)?FN:/i.test(lines[start]))return null;
 let end=start+1;
 while(end<lines.length&&/^[ \t]/.test(lines[end]))end++;
 const colon=lines[start].indexOf(':');
 const encoded=name.trim().replace(/[\\,;]/g,'\\$&');
 lines.splice(start,end-start,fold(lines[start].slice(0,colon+1)+encoded));
 const result=lines.join('\r\n');
 return Buffer.byteLength(result)<=500_000?result:null;
}

function privateSingleCalendar(data,uid){
 const plain=davCalendarEditContent(data);if(!plain)return false;
 const lines=plain.split(/\r\n|\r|\n/),classes=lines.filter(line=>/^CLASS(?:[;:])/i.test(line));
 if(classes.length!==1||!/^CLASS:PRIVATE$/i.test(classes[0])||
  lines.filter(line=>/^BEGIN:VEVENT$/i.test(line)).length!==1||
  lines.some(line=>/^(?:[A-Z0-9-]+\.)?(?:ORGANIZER|ATTENDEE|RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|METHOD)(?:[;:])/i.test(line)))return false;
 try{const targets=readDavCalendarTitleTargets(data);return targets.length===1&&targets[0].uid===uid&&!targets[0].recurrenceId}catch{return false}
}
function calendarEdit(data,uid,scope,name,field,timing){
 const unfolded=davCalendarEditContent(data);
 if(!unfolded)return null;
 if(timing.privateSingle===true){if(scope!=='single'||!privateSingleCalendar(data,uid))return null}
 else if(/^(?:(?:[A-Z0-9-]+\.)?(?:ORGANIZER|ATTENDEE)(?:[;:])|CLASS(?:;[^:]*)?:(?:PRIVATE|CONFIDENTIAL)[ \t]*$)/im.test(unfolded))return null;
 const recurring=/^RRULE(?:[;:])/im.test(unfolded);
 if(field==='floatingDefinition'){if(scope!=='instance'||!recurring)return null;try{return rewriteDavCalendarFloatingDefinition(data,{uid,...timing})}catch(error){return ['excluded','seriesLimit','seriesStart','zoneTime'].includes(error?.code)?{blocked:error.code}:null}}
 if(field==='instanceFields'){if(scope!=='instance'||!recurring)return null;try{return rewriteDavCalendarInstanceFields(data,{uid,...timing})}catch(error){return ['excluded','seriesLimit','seriesStart','zoneTime'].includes(error?.code)?{blocked:error.code}:null}}
 if(['floatingDefinition','instanceFields','instanceTiming','instanceReset','zonedInstanceTiming','zonedInstanceReset','dateInstanceTiming','dateInstanceReset','durationInstanceTiming','durationInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset','unboundedUtcInstanceTiming','unboundedUtcInstanceReset'].includes(field)){
  if(scope!=='instance'||!recurring)return null;
  try{
   if(field==='unboundedUtcInstanceTiming')return rewriteDavCalendarUnboundedUtcInstance(data,{uid,...timing});
   if(field==='unboundedUtcInstanceReset')return rewriteDavCalendarUnboundedUtcReset(data,{uid,...timing});
   if(field==='floatingInstanceTiming')return rewriteDavCalendarFloatingInstance(data,{uid,...timing});
   if(field==='floatingInstanceReset')return rewriteDavCalendarFloatingInstanceReset(data,{uid,...timing});
   if(field==='zonedDurationInstanceTiming')return rewriteDavCalendarNamedStoredDurationInstance(data,{uid,...timing});
   if(field==='zonedDurationInstanceReset')return rewriteDavCalendarNamedStoredDurationReset(data,{uid,...timing});
   if(field==='durationInstanceTiming')return rewriteDavCalendarStoredDurationInstance(data,{uid,...timing});
   if(field==='durationInstanceReset')return rewriteDavCalendarStoredDurationReset(data,{uid,...timing});
   if(field==='dateInstanceTiming')return rewriteDavCalendarDateInstanceTime(data,{uid,...timing});
   if(field==='dateInstanceReset')return rewriteDavCalendarDateInstanceReset(data,{uid,...timing});
   if(field==='zonedInstanceTiming')return rewriteDavCalendarNamedInstanceTime(data,{uid,...timing});
   if(field==='zonedInstanceReset')return rewriteDavCalendarNamedInstanceReset(data,{uid,...timing});
   return field==='instanceReset'?rewriteDavCalendarWeeklyInstanceReset(data,{uid,...timing}):rewriteDavCalendarWeeklyInstanceTime(data,{uid,...timing})}
  catch(error){return ['excluded','seriesLimit','seriesStart','zoneTime'].includes(error?.code)?{blocked:error.code}:null}
 }
 if((scope==='series')!==recurring)return null;
 if(field&&!['seriesDuration','zonedSeriesDuration','dateSeriesDuration','durationSeriesValue','zonedDurationSeriesValue','floatingSeriesDuration','floatingEndSeriesDuration','unboundedUtcDuration'].includes(field)&&/^(?:[A-Z0-9-]+\.)?(?:RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID)(?:[;:])/im.test(unfolded))return null;
 try{
  if(field==='zonedDurationSeriesValue')return rewriteDavCalendarNamedStoredSeriesDuration(data,{uid,...timing});
  if(field==='durationSeriesValue')return rewriteDavCalendarStoredSeriesDuration(data,{uid,...timing});
  if(field==='dateSeriesDuration')return rewriteDavCalendarDateSeriesDuration(data,{uid,...timing});
  if(field==='zonedSeriesDuration')return rewriteDavCalendarNamedSeriesDuration(data,{uid,...timing});
  if(field==='seriesDuration')return rewriteDavCalendarWeeklySeriesDuration(data,{uid,...timing});
  if(field==='durationValue')return rewriteDavCalendarDurationValue(data,{uid,...timing});
  if(field==='durationStart')return rewriteDavCalendarDurationStart(data,{uid,...timing});
  if(field==='unboundedUtcDuration')return rewriteDavCalendarUnboundedUtcDuration(data,{uid,...timing});
  if(field==='floatingEndSeriesDuration')return rewriteDavCalendarFloatingEndSeriesDuration(data,{uid,...timing});
  if(field==='floatingSeriesDuration')return rewriteDavCalendarFloatingSeriesDuration(data,{uid,...timing});
  if(field==='floatingDurationStart')return rewriteDavCalendarFloatingDurationStart(data,{uid,...timing});
  if(field==='floatingDurationValue')return rewriteDavCalendarFloatingDurationValue(data,{uid,...timing});
  if(field==='floatingTiming')return rewriteDavCalendarFloatingTime(data,{uid,...timing});
  if(field==='dateTiming')return rewriteDavCalendarDateTime(data,{uid,...timing});
  if(field==='zonedTiming')return rewriteDavCalendarNamedTime(data,{uid,...timing});
  if(field==='timing')return rewriteDavCalendarUtcTime(data,{uid,...timing});
  if(field==='displayAlarm')return rewriteDavCalendarDisplayAlarm(data,{uid,minutes:timing.alarmMinutes,calendarLead:timing.alarmCalendarLead});
  if(field==='location')return rewriteDavCalendarLocation(data,{uid,location:name});
  if(field==='notes')return rewriteDavCalendarNotes(data,{uid,notes:name});
  return rewriteDavCalendarTitle(data,{uid,title:name});
 }
 catch(error){return ['seriesLimit','seriesStart','zoneTime','alarmTime'].includes(error?.code)?{blocked:error.code}:null}
}
export function davEdits(accounts,run,now=Date.now,kind='carddav'){
 const staged=new Map();
 const same=(first,second)=>['kind','url','username','password'].every(key=>first[key]===second[key]);
 const prune=()=>{
  for(const [id,draft] of staged)if(draft.expiresAt<=now())staged.delete(id);
  if(staged.size>=16)staged.delete(staged.keys().next().value);
 };
 function readEntry(id,href,etag,signal,handle){
  if(!validHref(href)||!strongTag(etag))return failure('settings');
  return accounts.withAccount(id,async config=>{
   if(config.kind!==kind)return failure('settings');
   const source=await run({action:'multiget',config,items:[{href,etag}]},signal);
   if(!source.ok)return failure(source.kind);
   const resource=source.records?.[0];
   if(source.records?.length!==1||resource?.href!==href||resource.etag!==etag)return failure('changed');
   if(typeof resource.data!=='string')return failure('settings');
   return handle(resource.data,config);
  });
 }
 async function privateAccess(config,href,etag,signal){
  const access=await run({action:'private-edit-access',config,href,etag},signal);
  signal?.throwIfAborted();
  return access?.ok===true&&access.ownWritable===true&&access.href===href&&access.etag===etag;
 }
 return {
  fields(input,signal){
   if(kind==='caldav'){
    const {id,href,etag,uid,scope,field,recurrenceId,viewZone,zone,recurrenceWall}=input||{};
    if(field==='privateSingle'){
     if(scope!=='single'||typeof uid!=='string'||!uid||Object.keys(input).some(key=>!['id','href','etag','uid','scope','field','sourceIdentityDigest'].includes(key)))return failure('settings');
     return readEntry(id,href,etag,signal,async(data,config)=>{
      if(!privateSingleCalendar(data,uid))return failure('settings');
      if(!await privateAccess(config,href,etag,signal))return failure('private_access');
      return {status:200,result:{classification:'PRIVATE',resource:{href,etag,uid,data}}};
     });
    }
    if(field!=='instanceFields'||scope!=='instance'||typeof uid!=='string'||!uid||uid.length>1024||Object.keys(input).some(key=>!['id','href','etag','uid','scope','field','recurrenceId','viewZone','zone','recurrenceWall','sourceIdentityDigest'].includes(key)))return failure('settings');
    return readEntry(id,href,etag,signal,data=>{signal?.throwIfAborted();try{return{status:200,result:{fields:readDavCalendarInstanceFields(data,{uid,recurrenceId,viewZone,zone,recurrenceWall})}}}catch(error){return failure(['excluded','seriesLimit','seriesStart','zoneTime'].includes(error?.code)?error.code:'settings')}});
   }
   if(kind!=='carddav')return failure('settings');
   const {id,href,etag,field}=input||{};
   return readEntry(id,href,etag,signal,data=>{
    try{return {status:200,result:field==='address'?
     {postal:readDavVcardPostalAddress(data)}:{fields:readDavVcardPrimaryFields(data).fields}}}
    catch{return failure('settings')}
   });
  },
  prepare(input,signal){
   const {id,href,etag,name,uid,scope,field,address,start,end,zone,duration,recurrenceId,recurrenceWall,preserveDuration,viewZone,alarmMinutes,alarmCalendarLead,changes,acknowledgeFloatingTime,privateSingle}=input||{};
   if(privateSingle!==undefined&&(privateSingle!==true||kind!=='caldav'||scope!=='single'||!([undefined,'location','notes','timing','zonedTiming','dateTiming','floatingTiming','floatingDurationStart','floatingDurationValue','durationStart','durationValue','displayAlarm'].includes(field))))return failure('settings');
   if(field==='instanceFields'&&(kind!=='caldav'||scope!=='instance'||name!==undefined||address!==undefined||start!==undefined||end!==undefined||duration!==undefined||preserveDuration!==undefined||alarmMinutes!==undefined||alarmCalendarLead!==undefined))return failure('settings');
   if(field==='floatingDefinition'&&(kind!=='caldav'||scope!=='instance'||acknowledgeFloatingTime!==true||!davCalendarKnownIanaZone(viewZone)||name!==undefined||address!==undefined||zone!==undefined||duration!==undefined||preserveDuration!==undefined||recurrenceWall!==undefined||alarmMinutes!==undefined||alarmCalendarLead!==undefined))return failure('settings');
   if(field!=='floatingDefinition'&&acknowledgeFloatingTime!==undefined)return failure('settings');
   if(!['floatingDefinition','instanceFields'].includes(field)&&changes!==undefined)return failure('settings');
   if(field==='displayAlarm'){
    const calendar=alarmCalendarLead!==undefined;
    if(name!==undefined||address!==undefined||start!==undefined||end!==undefined||zone!==undefined||duration!==undefined||recurrenceId!==undefined||recurrenceWall!==undefined||preserveDuration!==undefined||viewZone!==undefined||
     (calendar?(alarmMinutes!==undefined||!alarmCalendarLead||typeof alarmCalendarLead!=='object'||Array.isArray(alarmCalendarLead)||Object.keys(alarmCalendarLead).sort().join(',')!=='unit,value'||!['days','weeks'].includes(alarmCalendarLead.unit)||!Number.isInteger(alarmCalendarLead.value)||alarmCalendarLead.value<1||alarmCalendarLead.value>(alarmCalendarLead.unit==='days'?365:52)):(alarmMinutes!==null&&(!Number.isInteger(alarmMinutes)||alarmMinutes<0||alarmMinutes>525600))))return failure('settings');
   }
   if(['unboundedUtcInstanceTiming','unboundedUtcInstanceReset'].includes(field)&&(zone!==undefined||viewZone!==undefined||recurrenceWall!==undefined||duration!==undefined||preserveDuration!==undefined))return failure('settings');
   if(field==='unboundedUtcDuration'&&(zone!==undefined||viewZone!==undefined||start!==undefined||end!==undefined||recurrenceId!==undefined||recurrenceWall!==undefined||preserveDuration!==undefined))return failure('settings');
   if(['floatingInstanceTiming','floatingInstanceReset'].includes(field)&&(!davCalendarKnownIanaZone(viewZone)||zone!==undefined||recurrenceWall!==undefined||duration!==undefined||field==='floatingInstanceTiming'&&(typeof preserveDuration!=='boolean'||preserveDuration&&end!==undefined)||field==='floatingInstanceReset'&&preserveDuration!==undefined))return failure('settings');
   if(['floatingSeriesDuration','floatingEndSeriesDuration'].includes(field)&&(!davCalendarKnownIanaZone(viewZone)||zone!==undefined||start!==undefined||end!==undefined||recurrenceId!==undefined||recurrenceWall!==undefined||preserveDuration!==undefined))return failure('settings');
   if(['floatingDurationStart','floatingDurationValue'].includes(field)&&(!davCalendarKnownIanaZone(viewZone)||zone!==undefined||end!==undefined||recurrenceId!==undefined||recurrenceWall!==undefined||preserveDuration!==undefined||field==='floatingDurationStart'&&duration!==undefined||field==='floatingDurationValue'&&start!==undefined))return failure('settings');
   if(field==='floatingTiming'&&(!davCalendarKnownIanaZone(viewZone)||zone!==undefined||duration!==undefined||recurrenceId!==undefined||recurrenceWall!==undefined||preserveDuration!==undefined))return failure('settings');
   if(['durationSeriesValue','dateSeriesDuration','dateInstanceTiming','dateInstanceReset','durationInstanceTiming','durationInstanceReset'].includes(field)&&(zone!==undefined||recurrenceWall!==undefined))return failure('settings');
   if(['zonedSeriesDuration','zonedDurationSeriesValue','zonedInstanceTiming','zonedInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset'].includes(field)&&!davCalendarKnownIanaZone(zone))return failure('settings');
   if(['instanceReset','zonedInstanceReset','dateInstanceReset','durationInstanceReset','zonedDurationInstanceReset','floatingInstanceReset','unboundedUtcInstanceReset'].includes(field)&&(start!==undefined||end!==undefined||duration!==undefined))return failure('settings');
   if(['durationValue','seriesDuration','zonedSeriesDuration','dateSeriesDuration','durationSeriesValue','zonedDurationSeriesValue','floatingSeriesDuration','floatingEndSeriesDuration','unboundedUtcDuration'].includes(field)&&(start!==undefined||end!==undefined))return failure('settings');
   if(field==='zonedDurationInstanceTiming'&&(typeof preserveDuration!=='boolean'||duration!==undefined||preserveDuration&&end!==undefined))return failure('settings');
   if(field==='zonedDurationInstanceReset'&&preserveDuration!==undefined)return failure('settings');
   if(field==='zonedDurationSeriesValue'&&(recurrenceId!==undefined||recurrenceWall!==undefined))return failure('settings');
   if(field==='durationInstanceTiming'&&duration!==undefined)return failure('settings');
   if(field==='durationStart'&&end!==undefined)return failure('settings');
   const postal=kind==='carddav'&&field==='address';
   const primary=kind==='carddav'&&['email','phone'].includes(field);
   const optionalCalendarField=kind==='caldav'&&scope==='single'&&['displayAlarm','location','notes','timing','zonedTiming','dateTiming','floatingTiming','floatingDurationStart','floatingDurationValue','durationStart','durationValue'].includes(field)||kind==='caldav'&&scope==='series'&&['seriesDuration','zonedSeriesDuration','dateSeriesDuration','durationSeriesValue','zonedDurationSeriesValue','floatingSeriesDuration','floatingEndSeriesDuration','unboundedUtcDuration'].includes(field)||kind==='caldav'&&scope==='instance'&&['floatingDefinition','instanceFields','instanceTiming','instanceReset','zonedInstanceTiming','zonedInstanceReset','dateInstanceTiming','dateInstanceReset','durationInstanceTiming','durationInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset','unboundedUtcInstanceTiming','unboundedUtcInstanceReset'].includes(field);
   if(field!==undefined&&!primary&&!postal&&!optionalCalendarField)return failure('settings');
   if(field==='notes'){
    if(typeof name!=='string'||name.length>2000)return failure('settings');
   }else if(field!=='displayAlarm'&&!['timing','zonedTiming','dateTiming','floatingTiming','floatingDurationStart','floatingDurationValue','durationStart','durationValue','seriesDuration','zonedSeriesDuration','dateSeriesDuration','durationSeriesValue','zonedDurationSeriesValue','floatingSeriesDuration','floatingEndSeriesDuration','unboundedUtcDuration','floatingDefinition','instanceFields','instanceTiming','instanceReset','zonedInstanceTiming','zonedInstanceReset','dateInstanceTiming','dateInstanceReset','durationInstanceTiming','durationInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset','unboundedUtcInstanceTiming','unboundedUtcInstanceReset'].includes(field)&&!primary&&!postal&&!(optionalCalendarField&&name==='')&&!validName(name))return failure('settings');
   const value=typeof name==='string'?name.trim():name;
   if(kind==='caldav'&&(typeof uid!=='string'||!uid||uid.length>1024||!['single','series','instance'].includes(scope)||(scope==='instance')!==['floatingDefinition','instanceFields','instanceTiming','instanceReset','zonedInstanceTiming','zonedInstanceReset','dateInstanceTiming','dateInstanceReset','durationInstanceTiming','durationInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset','unboundedUtcInstanceTiming','unboundedUtcInstanceReset'].includes(field)))return failure('settings');
   return readEntry(id,href,etag,signal,async(data,config)=>{
    if(privateSingle===true&&(!privateSingleCalendar(data,uid)||!await privateAccess(config,href,etag,signal)))return failure('private_access');
    let edited;
    if(primary||postal){
     try{edited=postal?rewriteDavVcardPostalAddress(data,address):rewriteDavVcardPrimaryField(data,{field,value:name})}
     catch{return failure('settings')}
     if(!edited.changed)return failure('unchanged');
    }else{
     edited=kind==='caldav'?calendarEdit(data,uid,scope,value,field,{start,end,zone,duration,recurrenceId,recurrenceWall,preserveDuration,viewZone,alarmMinutes,alarmCalendarLead,changes,acknowledgeFloatingTime,privateSingle}):{data:renameDavVcard(data,name)};
    }
    if(edited?.blocked)return failure(edited.blocked);
    if(!edited?.data)return failure('settings');
    if(optionalCalendarField&&!edited.changed)return failure('unchanged');
    signal?.throwIfAborted();
    prune();
    const confirmation=randomUUID();
    staged.set(confirmation,{id,config,href,etag,data:edited.data,uid:edited.uid,privateSingle:privateSingle===true,expiresAt:now()+120000});
    return {status:200,result:field==='floatingDefinition'?{confirmation,name:'Ausnahmezeit und Angaben bewusst festlegen',detail:edited.preview,timeDecision:edited.timeDecision}:field==='instanceFields'?{confirmation,name:'Angaben dieses Vorkommens ändern',detail:edited.preview}:field==='displayAlarm'?{confirmation,name:'Erinnerung beim Anbieter ändern',detail:edited.preview}:['unboundedUtcInstanceTiming','unboundedUtcInstanceReset'].includes(field)?{confirmation,name:field==='unboundedUtcInstanceReset'?'UTC-Ausnahme unbegrenzter Serie zurücksetzen':'Einzelvorkommen unbegrenzter UTC-Serie ändern',detail:edited.preview}:field==='unboundedUtcDuration'?{confirmation,name:'Unbegrenzte UTC-Serie – Vorschaubeispiele',detail:edited.preview}:field==='floatingEndSeriesDuration'?{confirmation,name:'Seriendauer ohne feste Zeitzone ändern',detail:edited.preview}:['floatingInstanceTiming','floatingInstanceReset'].includes(field)?{confirmation,name:field==='floatingInstanceReset'?'Einzeltermin auf die Serie zurücksetzen':'Einzeltermin ohne feste Zeitzone ändern',detail:edited.preview}:field==='floatingSeriesDuration'?{confirmation,name:'Seriendauer ohne feste Zeitzone ändern',detail:edited.preview}:['floatingDurationStart','floatingDurationValue'].includes(field)?{confirmation,name:field==='floatingDurationStart'?'Beginn ohne feste Zeitzone verschieben':'Dauer ohne feste Zeitzone ändern',detail:edited.preview}:field==='floatingTiming'?{confirmation,name:'Ortszeiten ohne feste Zeitzone ändern',detail:edited.preview}:['zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset'].includes(field)?{confirmation,name:field==='zonedDurationInstanceReset'?'Einzeltermin auf die Serie zurücksetzen':'Einzeltermin in der Terminzeitzone ändern',detail:edited.preview}:field==='zonedDurationSeriesValue'?{confirmation,name:'Seriendauer in '+zone+' ändern',detail:edited.preview}:['durationInstanceTiming','durationInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset'].includes(field)?{confirmation,name:field==='durationInstanceReset'?'Einzeltermin auf die Serie zurücksetzen':'Einzeltermin der Serie ändern',detail:edited.preview}:field==='durationSeriesValue'?{confirmation,name:'Gespeicherte Seriendauer ändern',detail:edited.preview}:['dateSeriesDuration','dateInstanceTiming','dateInstanceReset','durationInstanceTiming','durationInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset'].includes(field)?{confirmation,name:field==='dateSeriesDuration'?'Ganztägige Seriendauer ändern':field==='dateInstanceReset'?'Ganztägigen Einzeltermin auf die Serie zurücksetzen':'Datum dieses Vorkommens ändern',detail:edited.preview}:['zonedInstanceTiming','zonedInstanceReset','dateInstanceTiming','dateInstanceReset','durationInstanceTiming','durationInstanceReset','zonedDurationInstanceTiming','zonedDurationInstanceReset','floatingInstanceTiming','floatingInstanceReset'].includes(field)?{confirmation,name:field==='zonedInstanceReset'?'Einzelausnahme in '+zone+' auf Serie zurücksetzen':'Zeit dieses Vorkommens in '+zone+' ändern',detail:edited.preview}:field==='zonedSeriesDuration'?{confirmation,name:'Seriendauer in '+zone+' ändern',detail:edited.preview}:field==='instanceReset'?{confirmation,name:'Einzelausnahme auf Serie zurücksetzen',detail:edited.preview}:field==='instanceTiming'?{confirmation,name:'Zeit dieses Vorkommens ändern',detail:edited.preview}:field==='seriesDuration'?{confirmation,name:'Seriendauer ändern',detail:edited.preview}:field==='durationValue'?{confirmation,name:'Dauer ändern',detail:['Beginn unverändert: '+edited.timing.start,'Bisherige Dauer: '+edited.previousDuration,'Neue Dauer: '+edited.timing.duration,'Neues Ende'+(edited.timing.type==='date'?' (ausschließlich)':' (UTC)')+': '+edited.timing.end]}:field==='durationStart'?{confirmation,name:'Beginn verschieben',detail:['Beginn: '+start,'Dauer unverändert: '+edited.timing.duration,'Ende'+(edited.timing.type==='date'?' (ausschließlich)':' (UTC)')+': '+edited.timing.end]}:field==='dateTiming'?{confirmation,name:'Ganztägiger Termin',detail:['Beginn: '+start,'Ende (ausschließlich): '+end]}:field==='zonedTiming'?{confirmation,name:'Terminzeit ('+zone+')',detail:[start+' '+zone,end+' '+zone]}:field==='timing'?{confirmation,name:'Terminzeit (UTC)',detail:[start,end]}:postal?{confirmation,address:edited.value,...(edited.previousAddress?{previousAddress:edited.previousAddress}:{})}:{confirmation,name:primary?edited.value:value}};
   });
  },
  confirm(input,signal){
   const confirmation=input?.confirmation;
   const draft=typeof confirmation==='string'&&staged.get(confirmation);
   if(draft)staged.delete(confirmation);
   if(!draft||draft.expiresAt<=now())return failure('expired');
   return accounts.withAccount(draft.id,async config=>{
    if(!same(config,draft.config))return failure('changed');
    signal?.throwIfAborted();
    if(draft.privateSingle&&!await privateAccess(config,draft.href,draft.etag,signal))return failure('private_access');
    const result=await run({action:'update',config,href:draft.href,etag:draft.etag,data:draft.data,...(draft.uid?{uid:draft.uid}:{}),confirmed:true},signal);
    if(!result.ok)return failure(result.kind==='connection'?'uncertain':result.kind);
    return {status:200,result:{updated:true}};
   });
  }
 };
}

function davCreateDraft(input,kind,clock,allowClientMeeting=false){
 if(input?.classification!==undefined&&(kind!=='caldav'||input.classification!=='PRIVATE'||input.clientMeeting!==undefined))return null;
 if(kind==='caldav'&&Object.keys(input||{}).some(key=>!['id','sourceIdentityDigest','uid','name','start','end','dateRange','location','notes','classification','clientMeeting','acknowledgeNewIntent','previousRecoveries','newIntentContext'].includes(key)))return null;
 if(input?.clientMeeting!==undefined&&(!allowClientMeeting||kind!=='caldav'||input.notes!==undefined||input.location!==undefined||input.dateRange!==undefined))return null;
 if(kind!=='caldav'&&(input?.notes!==undefined||input?.location!==undefined||input?.dateRange!==undefined))return null;
 const {name,uid}=input||{};
 if(!validName(name)||typeof uid!=='string'||!/^urn:uuid:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(uid))return null;
 const escape=value=>value.replace(/[\\,;]/g,'\\$&').replace(/\r\n|\r|\n/g,'\\n');
 const stamp=value=>{
  if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/.test(value))return '';
  const time=Date.parse(value);
  return Number.isFinite(time)&&new Date(time).toISOString()===value?
   value.replace(/[:-]/g,'').replace('.000',''):'';
 };
 const title=name.trim();
 let lines,detail;
 if(kind==='carddav'){
  const {email='',phone=''}=input;
  if(typeof email!=='string'||email.length>254||/[\p{Cc}\p{Cs}]/u.test(email)||(email&&!/^[^\s<>@\\,;:]+@[^\s<>@\\,;:]+$/.test(email))||
     typeof phone!=='string'||(phone&&!/^[0-9+(). /-]{1,60}$/.test(phone)))return null;
  lines=['BEGIN:VCARD','VERSION:4.0','UID:'+uid,'FN:'+escape(title),
   ...(email?['EMAIL:'+escape(email)]:[]),...(phone?['TEL:'+escape(phone)]:[]),'END:VCARD'];
  detail=[email,phone].filter(Boolean);
 }else if(kind==='caldav'){
  const {location='',notes=''}=input;
  if(typeof location!=='string'||[...location].length>500||Buffer.byteLength(location)>1000||/[\p{Cc}\p{Cs}]/u.test(location)||typeof notes!=='string'||[...notes].length>4000||Buffer.byteLength(notes)>8000||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\p{Cs}]/u.test(notes)||Buffer.byteLength(JSON.stringify({name,location,notes}))>10000)return null;
  const dates=input.dateRange===undefined?null:davCreateDateRange(input.dateRange);
  if(input.dateRange!==undefined&&(!dates||input.start!==undefined||input.end!==undefined||Object.keys(input).some(key=>!['id','sourceIdentityDigest','uid','name','dateRange','location','notes','classification','acknowledgeNewIntent','previousRecoveries','newIntentContext'].includes(key))))return null;
  const start=dates?dates.start.replace(/-/g,''):stamp(input.start),end=dates?dates.endExclusive.replace(/-/g,''):stamp(input.end);
  if(!start||!end||end<=start)return null;
  const now=new Date(clock());
  now.setUTCMilliseconds(0);
  const nowStamp=stamp(now.toISOString());
  lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Outlook Lokal//DAV//DE','BEGIN:VEVENT',
   'UID:'+uid,'DTSTAMP:'+nowStamp,(dates?'DTSTART;VALUE=DATE:':'DTSTART:')+start,(dates?'DTEND;VALUE=DATE:':'DTEND:')+end,'SUMMARY:'+escape(title),...(input.classification==='PRIVATE'?['CLASS:PRIVATE']:[]),...(location?['LOCATION:'+escape(location)]:[]),...(notes?['DESCRIPTION:'+escape(notes)]:[]),'END:VEVENT','END:VCALENDAR'];
  if(input.clientMeeting!==undefined){
   const meeting=input.clientMeeting,keys=meeting&&Object.keys(meeting).sort().join(',');
   if(!allowClientMeeting||keys!=='attendees,description,organizer'||typeof meeting.description!=='string'||meeting.description.length>4000||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\uD800-\uDFFF]/u.test(meeting.description)||typeof meeting.organizer!=='string'||!validClientMeetingAddress(meeting.organizer)||!Array.isArray(meeting.attendees)||meeting.attendees.length>50||new Set(meeting.attendees.map(email=>String(email).toLowerCase())).size!==meeting.attendees.length||meeting.attendees.some(email=>!validClientMeetingAddress(email)))return null;
   lines.splice(lines.indexOf('END:VEVENT'),0,'DESCRIPTION:'+escape(meeting.description),'ORGANIZER;SCHEDULE-AGENT=CLIENT:mailto:'+encodeURIComponent(meeting.organizer).replace(/%40/g,'@'),...meeting.attendees.map(email=>'ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;SCHEDULE-AGENT=CLIENT:mailto:'+encodeURIComponent(email).replace(/%40/g,'@')));
  }
  detail=[...(input.classification==='PRIVATE'?['Kennzeichnung: Privat']:[]),...(dates?['Ganztägig: '+davCreateDateLabel(dates.start)+' bis '+davCreateDateLabel(davCreateDateShift(dates.endExclusive,-1))+' einschließlich']: [input.start,input.end]),...(location?['Ort: '+location]:[]),...(notes?['Notizen: '+notes.replace(/\r\n?/g,'\n')]:[])];
 }else return null;
 return {name:title,uid,detail,data:lines.map(fold).join('\r\n')+'\r\n'};
}

const validClientMeetingAddress=value=>typeof value==='string'&&value.length<=254&&/^[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}$/.test(value);
export function davCreates(accounts,run,now=Date.now,createIdentity){
 const staged=new Map();
 return {
  prepare(input,signal){
   return accounts.withAccount(input?.id,async config=>{
    const identity=typeof createIdentity==='function'?createIdentity({input:structuredClone(input),kind:config.kind}):null;
    if(createIdentity!==undefined&&(!identity||Object.keys(identity).sort().join(',')!=='allowClientMeeting,confirmation,createdAt,expiresAt'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(identity.confirmation)||!Number.isSafeInteger(identity.createdAt)||identity.createdAt>now()||!Number.isSafeInteger(identity.expiresAt)||identity.expiresAt<=now()||identity.expiresAt-identity.createdAt>120000||identity.allowClientMeeting!==true))return failure('settings');
    const draft=davCreateDraft(input,config.kind,identity?()=>identity.createdAt:now,identity?.allowClientMeeting===true);
    if(!draft)return failure('settings');
    signal?.throwIfAborted();
    for(const [id,entry] of staged)if(entry.expiresAt<=now())staged.delete(id);
    if(staged.size>=16)staged.delete(staged.keys().next().value);
    const confirmation=identity?.confirmation||randomUUID();
    staged.set(confirmation,{id:input.id,config,draft,expiresAt:identity?.expiresAt??now()+120000});
    return {status:200,result:{confirmation,name:draft.name,detail:draft.detail}};
   });
  },
  confirm(input,signal){
   const confirmation=input?.confirmation;
   const entry=typeof confirmation==='string'&&staged.get(confirmation);
   if(entry)staged.delete(confirmation);
   if(!entry||entry.expiresAt<=now())return failure('expired');
   return accounts.withAccount(entry.id,async config=>{
    if(['kind','url','username','password'].some(key=>config[key]!==entry.config[key]))return failure('changed');
    signal?.throwIfAborted();
    const result=await run({action:'create',config,uid:entry.draft.uid,data:entry.draft.data,confirmed:true},signal);
    if(result.kind==='collision')return {status:409,result:{kind:'collision',
     error:'Dieser Eintrag besteht beim Anbieter bereits. Aktualisieren Sie die Serveransicht, bevor Sie einen neuen Eintrag anlegen.'}};
    if(!result.ok)return failure(result.kind==='connection'?'uncertain':result.kind);
    return {status:200,result:{updated:true}};
   });
  }
 };
}

function removableDavItem(kind,data){
 if(typeof data!=='string'||Buffer.byteLength(data)>500_000)return false;
 const plain=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'');
 if(kind==='carddav')return (plain.match(/^BEGIN:VCARD\s*$/gim)||[]).length===1&&
  (plain.match(/^END:VCARD\s*$/gim)||[]).length===1&&!/^KIND(?:;[^:]*)?:group\s*$/im.test(plain);
 if(kind!=='caldav')return false;
 const eventContent=davCalendarEditContent(data);
 if(!eventContent)return false;
 return (eventContent.match(/^BEGIN:VEVENT\s*$/gim)||[]).length===1&&
  (eventContent.match(/^END:VEVENT\s*$/gim)||[]).length===1&&
  !/^(?:[A-Z0-9-]+\.)?(?:ORGANIZER|ATTENDEE|RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|METHOD)(?:[;:])/im.test(eventContent)&&
  !/^CLASS(?:;[^:]*)?:(?:PRIVATE|CONFIDENTIAL)[ \t]*$/im.test(eventContent);
}

export function davRemovals(accounts,run,now=Date.now){
 const staged=new Map();
 return {
  prepare(input,signal){
   const {id,href,etag}=input||{};
   if(!validHref(href)||!strongTag(etag))return failure('settings');
   return accounts.withAccount(id,async config=>{
    const source=await run({action:'multiget',config,items:[{href,etag}]},signal);
    if(!source.ok)return failure(source.kind);
    const record=source.records?.[0];
    if(source.records?.length!==1||record?.href!==href||record.etag!==etag)return failure('changed');
    if(!removableDavItem(config.kind,record.data))return failure('settings');
    signal?.throwIfAborted();
    for(const [id,entry] of staged)if(entry.expiresAt<=now())staged.delete(id);
    if(staged.size>=16)staged.delete(staged.keys().next().value);
    const confirmation=randomUUID();
    staged.set(confirmation,{id,config,href,etag,expiresAt:now()+120000});
    return {status:200,result:{confirmation}};
   });
  },
  confirm(input,signal){
   const confirmation=input?.confirmation;
   const entry=typeof confirmation==='string'&&staged.get(confirmation);
   if(entry)staged.delete(confirmation);
   if(!entry||entry.expiresAt<=now())return failure('expired');
   return accounts.withAccount(entry.id,async config=>{
    if(['kind','url','username','password'].some(key=>config[key]!==entry.config[key]))return failure('changed');
    signal?.throwIfAborted();
    const result=await run({action:'delete',config,href:entry.href,etag:entry.etag,confirmed:true},signal);
    if(!result.ok)return failure(result.kind==='connection'?'uncertain':result.kind);
    if(result.removed!==true&&result.alreadyRemoved!==true)return failure('uncertain');
    return {status:200,result:{removed:result.removed===true,alreadyRemoved:result.alreadyRemoved===true}};
   });
  }
 };
}
