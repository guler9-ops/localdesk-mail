import {googleSeriesSplitBaseProfile,googleSplitCreationHash} from './GoogleSeriesSplitPlan.mjs';
import {googleSeriesTimingWall,googleSeriesTimingChoices} from './GoogleSeriesTimingPlan.mjs';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
import {calendarRelativeGroupDay} from './CalendarRelativeGroups.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
const fail=text=>{throw Error(text||'Dieses Wiederholungsmuster ist nicht vollständig für eine sichere Aufteilung belegt. Es wurde nichts geändert.')};
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const days=['SU','MO','TU','WE','TH','FR','SA'],groups={day:['MO','TU','WE','TH','FR','SA','SU'],weekday:['MO','TU','WE','TH','FR'],weekend:['SA','SU']};
const validDay=value=>typeof value==='string'&&/^(?!0000)\d{4}-\d\d-\d\d$/.test(value)&&Number.isFinite(Date.parse(value+'T00:00:00Z'))&&new Date(value+'T00:00:00Z').toISOString().slice(0,10)===value;
const number=day=>Date.parse(day+'T00:00:00Z')/86400000,string=value=>new Date(value*86400000).toISOString().slice(0,10);
const integer=value=>typeof value==='string'&&/^\d+$/.test(value)&&Number(value)>=1&&Number(value)<=2147483647&&Number.isInteger(Number(value));
function parseUntil(value){
 if(/^\d{8}$/.test(value)){const day=value.slice(0,4)+'-'+value.slice(4,6)+'-'+value.slice(6,8);if(!validDay(day))fail('Das gespeicherte DATE-Enddatum ist ungültig.');return {type:'until',valueType:'date',original:value,day}}
 if(!/^\d{8}T\d{6}Z$/.test(value))fail('UNTIL muss ein reines DATE oder eine UTC-Grenze mit ganzen Sekunden sein.');
 const iso=value.slice(0,4)+'-'+value.slice(4,6)+'-'+value.slice(6,8)+'T'+value.slice(9,11)+':'+value.slice(11,13)+':'+value.slice(13,15)+'Z',instant=Date.parse(iso);
 if(!Number.isFinite(instant)||new Date(instant).toISOString().replace('.000','')!==iso||!validDay(iso.slice(0,10)))fail('Die gespeicherte UTC-Endgrenze ist ungültig.');return {type:'until',valueType:'utc',original:value,instant};
}
export function googleSplitPatternRule(value){
 if(typeof value!=='string'||!value.startsWith('RRULE:')||value.length>16000)fail();const entries=value.slice(6).split(';').map(part=>part.split('='));if(entries.some(row=>row.length!==2)||new Set(entries.map(row=>row[0])).size!==entries.length)fail();const parts=Object.fromEntries(entries);
 if(Object.keys(parts).some(key=>!['FREQ','INTERVAL','COUNT','UNTIL','WKST','BYDAY','BYMONTHDAY','BYMONTH','BYSETPOS'].includes(key))||!['DAILY','WEEKLY','MONTHLY','YEARLY'].includes(parts.FREQ)||!integer(parts.INTERVAL||'1')||parts.COUNT!==undefined&&parts.UNTIL!==undefined)fail('Nur vollständig verstandene Tages-, Wochen-, Monats- und Jahresmuster mit genau einer Endart werden aufgeteilt.');
 const end=parts.COUNT!==undefined?(integer(parts.COUNT)?{type:'count',original:Number(parts.COUNT)}:fail('COUNT muss eine positive ganze Zahl sein.')):parts.UNTIL!==undefined?parseUntil(parts.UNTIL):{type:'none'},weekStart=parts.WKST||'MO';if(!days.includes(weekStart))fail();
 const rule={raw:value,parts,frequency:parts.FREQ,interval:Number(parts.INTERVAL||1),weekStart,end,...(end.type==='count'?{count:end.original}:{})};
 if(['DAILY','WEEKLY'].includes(rule.frequency)){
  if(['BYMONTH','BYMONTHDAY','BYSETPOS'].some(key=>parts[key]!==undefined)||rule.frequency==='DAILY'&&parts.BYDAY!==undefined)fail('Dieses zusätzliche Filtermuster wird nicht als einfaches Tages-/Wochenmuster umgedeutet.');
  const byday=parts.BYDAY?.split(',');if(byday&&(!byday.length||new Set(byday).size!==byday.length||byday.some(day=>!days.includes(day))))fail();return {...rule,days:byday||null,pattern:null};
 }
 if(rule.frequency==='MONTHLY'&&parts.BYMONTH!==undefined||parts.BYMONTH!==undefined&&(!/^([1-9]|1[012])$/.test(parts.BYMONTH)))fail('Ein Jahresmuster muss genau einen gültigen Monat haben.');
 if(rule.frequency==='YEARLY'&&parts.BYMONTH===undefined&&['BYDAY','BYMONTHDAY','BYSETPOS'].some(key=>parts[key]!==undefined))fail('Ein Jahresfilter ohne einzelnen BYMONTH kann eine Jahresmenge statt einer Monatsgruppe beschreiben. Dieses Muster wird nicht umgedeutet.');
 let pattern;
 if(parts.BYMONTHDAY!==undefined){if(parts.BYDAY!==undefined||parts.BYSETPOS!==undefined||!/^(-1|[1-9]|[12]\d|3[01])$/.test(parts.BYMONTHDAY))fail();pattern={type:'date',day:Number(parts.BYMONTHDAY)}}
 else if(parts.BYDAY!==undefined&&parts.BYSETPOS!==undefined){
  const byday=parts.BYDAY.split(',');if(new Set(byday).size!==byday.length||!/^(-1|[1-4])$/.test(parts.BYSETPOS))fail('Eine relative Gruppe benötigt eine eindeutige Position.');const group=Object.keys(groups).find(key=>groups[key].length===byday.length&&groups[key].every(day=>byday.includes(day)));if(!group)fail('Diese Wochentagsmenge entspricht keiner unterstützten Tag-/Wochentag-/Wochenendgruppe.');pattern={type:'group',group:{type:group,position:Number(parts.BYSETPOS)}};
 }else if(parts.BYDAY!==undefined){const match=parts.BYDAY.match(/^(-1|[1-4])(SU|MO|TU|WE|TH|FR|SA)$/);if(!match)fail('Das Monatsmuster benötigt genau einen ordinalen Wochentag oder eine echte Gruppe.');pattern={type:'weekday',position:Number(match[1]),weekday:days.indexOf(match[2])}}
 else{if(parts.BYSETPOS!==undefined)fail();pattern={type:'implicitDate'}}
 return {...rule,days:null,pattern,...(parts.BYMONTH!==undefined?{month:Number(parts.BYMONTH)}:{})};
}
export function googleSplitPatternCreationHash(event){
 try{
  if(!Array.isArray(event.recurrence)||event.recurrence.length!==1)throw Error();const rule=googleSplitPatternRule(event.recurrence[0]),day=event.start.date||googleSeriesTimingWall(Date.parse(event.start.dateTime),event.start.timeZone).slice(0,10);if(!validDay(day))throw Error();let value='RRULE:FREQ='+rule.frequency+';INTERVAL='+rule.interval;
  if(rule.frequency==='WEEKLY')value+=';WKST='+(rule.interval===1?'MO':rule.weekStart)+';BYDAY='+(rule.days||[days[new Date(day+'T00:00:00Z').getUTCDay()]]).slice().sort((a,b)=>(days.indexOf(a)+6)%7-(days.indexOf(b)+6)%7).join(',');
  if(rule.frequency==='YEARLY')value+=';BYMONTH='+(rule.month||Number(day.slice(5,7)));
  if(['MONTHLY','YEARLY'].includes(rule.frequency)){
   const p=rule.pattern;if(p.type==='date'||p.type==='implicitDate')value+=';BYMONTHDAY='+(p.type==='date'?p.day:Number(day.slice(8)));
   else if(p.type==='weekday')value+=';BYDAY='+p.position+days[p.weekday];else value+=';BYDAY='+groups[p.group.type].join(',')+';BYSETPOS='+p.group.position;
  }
  if(rule.end.type==='count')value+=';COUNT='+rule.end.original;else if(rule.end.type==='until')value+=';UNTIL='+rule.end.original;
  return googleSplitCreationHash({...event,recurrence:[value]});
 }catch{return googleSplitCreationHash(event)}
}
const monthIndex=day=>Number(day.slice(0,4))*12+Number(day.slice(5,7))-1;
const monthText=index=>String(Math.floor(index/12)).padStart(4,'0')+'-'+String(index%12+1).padStart(2,'0');
function lastDay(month){const year=Number(month.slice(0,4)),m=Number(month.slice(5));return m===2?(year%4===0&&(year%100!==0||year%400===0)?29:28):[4,6,9,11].includes(m)?30:31}
export function googleSplitPatternMonthDay(month,pattern,anchorDay){
 if(!/^\d{4}-(0[1-9]|1[012])$/.test(month)||!validDay(month+'-01'))fail();const maximum=lastDay(month);let day;
 if(pattern.type==='group')return calendarRelativeGroupDay(month,pattern.group)||null;
 if(pattern.type==='date'||pattern.type==='implicitDate'){const value=pattern.type==='implicitDate'?anchorDay:pattern.day;day=value===-1?maximum:value;if(day>maximum)return null}
 else if(pattern.type==='weekday'){const first=new Date(month+'-01T00:00:00Z').getUTCDay();day=1+(pattern.weekday-first+7)%7;if(pattern.position===-1)day+=Math.floor((maximum-day)/7)*7;else day+=(pattern.position-1)*7;if(day>maximum)return null}
 else fail();return month+'-'+String(day).padStart(2,'0');
}
export function googleSplitPatternDates(profile,throughDay){
 if(!validDay(throughDay)||throughDay<profile.firstDay)fail();const {rule}=profile,first=number(profile.firstDay),last=number(throughDay),result=[];let periods=0;
 const add=day=>{if(day&&day>=profile.firstDay&&day<=throughDay)result.push(day)},limit=()=>{if(++periods>10000)fail('Die vollständige Prefixprüfung überschreitet die Berechnungsgrenze. Es wurde nichts geändert.')};
 if(rule.frequency==='DAILY'){for(let day=first;day<=last;day+=rule.interval){limit();add(string(day))}}
 else if(rule.frequency==='WEEKLY'){const wkst=days.indexOf(rule.weekStart),weekday=new Date(first*86400000).getUTCDay(),week=first-(weekday-wkst+7)%7,offsets=(rule.days||[days[weekday]]).map(day=>(days.indexOf(day)-wkst+7)%7).sort((a,b)=>a-b);for(let start=week;start<=last;start+=rule.interval*7){limit();for(const offset of offsets)add(string(start+offset))}}
 else if(rule.frequency==='MONTHLY'){for(let month=monthIndex(profile.firstDay);month<=monthIndex(throughDay);month+=rule.interval){limit();add(googleSplitPatternMonthDay(monthText(month),rule.pattern,Number(profile.firstDay.slice(8))))}}
 else{const firstYear=Number(profile.firstDay.slice(0,4)),lastYear=Number(throughDay.slice(0,4)),month=rule.month||Number(profile.firstDay.slice(5,7));for(let year=firstYear;year<=lastYear;year+=rule.interval){limit();add(googleSplitPatternMonthDay(String(year).padStart(4,'0')+'-'+String(month).padStart(2,'0'),rule.pattern,Number(profile.firstDay.slice(8))))}}
 return result;
}
export function googleSplitPatternProfile(master,context){
 const rule=googleSplitPatternRule(master?.recurrence?.[0]),profile=googleSeriesSplitBaseProfile(master,context,rule);if(googleSplitPatternDates(profile,profile.firstDay)[0]!==profile.firstDay)fail('Der ursprüngliche Masterbeginn passt nicht zum gespeicherten Muster.');
 if(rule.end.type==='until'){if(profile.allDay!== (rule.end.valueType==='date'))fail('DATE- und zeitgebundene UNTIL-Grenzen dürfen nicht vermischt werden.');if(profile.allDay?profile.firstDay>rule.end.day:Date.parse(master.start.dateTime)>rule.end.instant)fail('Der Master beginnt nach seiner Endgrenze.')}
 return profile;
}
export function prepareGoogleSplitPattern(master,selected,context,prefixCount,changes,newId){
 const profile=googleSplitPatternProfile(master,context),original=selected?.originalStartTime,unchanged=profile.allDay?exact(original,['date'])&&original.date===selected?.start?.date:plain(original)&&original.date===undefined&&Number.isFinite(Date.parse(original.dateTime))&&Date.parse(original.dateTime)===Date.parse(selected?.start?.dateTime)&&(original.timeZone===undefined||original.timeZone===profile.zone);
 if(!Number.isSafeInteger(prefixCount)||prefixCount<1||profile.rule.end.type==='count'&&prefixCount>=profile.rule.end.original||typeof newId!=='string'||!/^[a-f0-9]{64}$/.test(newId)||!plain(selected)||typeof selected.id!=='string'||!selected.id||typeof selected.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(selected.etag)||selected.recurringEventId!==master.id||selected.iCalUID!==master.iCalUID||selected.status!=='confirmed'||selected.recurrence!==undefined||!unchanged)fail('Die spätere unveränderte Originalinstanz ist nicht bestätigt.');
 if(!exact(changes,['summary','description','location','start','end'])||!Object.keys(changes).length||Object.hasOwn(changes,'start')!==Object.hasOwn(changes,'end'))fail();validateGoogleEditChanges(changes);
 const splitDay=profile.allDay?selected.start.date:googleSeriesTimingWall(Date.parse(selected.start.dateTime),profile.zone).slice(0,10),candidates=googleSplitPatternDates(profile,splitDay);if(splitDay<=profile.firstDay||candidates.at(-1)!==splitDay)fail('Die Grenze passt nicht zur ursprünglichen Periodenphase.');
 if(profile.rule.end.type==='until'&&(profile.allDay?splitDay>profile.rule.end.day:Date.parse(original.dateTime)>profile.rule.end.instant))fail('Die ursprüngliche ausgewählte Instanz liegt hinter UNTIL.');
 const start=structuredClone(changes.start||selected.start),end=structuredClone(changes.end||selected.end);
 if(profile.allDay){if(changes.start||!exact(start,['date'])||!exact(end,['date'])||start.date!==splitDay||number(end.date)-number(start.date)!==1)fail('Das DATE-Datum bleibt bei dieser Aufteilung unverändert.')}
 else{for(const key of ['start','end']){const endpoint=key==='start'?start:end;if(!exact(endpoint,['dateTime','timeZone'])||endpoint.timeZone!==profile.zone||!Number.isFinite(Date.parse(endpoint.dateTime))||Date.parse(endpoint.dateTime)%1000)fail();const wall=googleSeriesTimingWall(Date.parse(endpoint.dateTime),profile.zone);if(wall.slice(0,10)!==splitDay||!googleSeriesTimingChoices(wall,profile.zone).some(choice=>choice.instant===Date.parse(endpoint.dateTime)))fail('Wählen Sie eine gültige Ortszeit mit ausdrücklichem Offset.');if(Object.hasOwn(changes,key)&&Date.parse(endpoint.dateTime)!==Date.parse(selected[key]?.dateTime)&&endpoint.dateTime.slice(0,19)!==wall)fail('Die geänderte Ortszeit und ihr Offset passen nicht zur IANA-Terminzone. Es wird keine Zeitlücke still verschoben.')}if(Date.parse(end.dateTime)<=Date.parse(start.dateTime))fail()}
 if(profile.rule.end.type==='until'&&(profile.allDay?splitDay>profile.rule.end.day:Date.parse(start.dateTime)>profile.rule.end.instant))fail('Die neue erste Instanz liegt hinter der unverändert gespeicherten UNTIL-Grenze.');
 const boundary=profile.allDay?string(number(splitDay)-1).replaceAll('-',''):new Date(Date.parse(original.dateTime)-1000).toISOString().replace('.000','').replaceAll('-','').replaceAll(':',''),prefixRule='RRULE:'+master.recurrence[0].slice(6).split(';').filter(part=>!part.startsWith('COUNT=')&&!part.startsWith('UNTIL=')).concat('UNTIL='+boundary).join(';');
 const tailRule=profile.rule.end.type==='count'?master.recurrence[0].replace(/(^RRULE:|;)COUNT=\d+(?=;|$)/,'$1COUNT='+(profile.rule.end.original-prefixCount)):master.recurrence[0],payload={id:newId};
 for(const field of ['summary','description','location','visibility','transparency','colorId','reminders','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf'])if(master[field]!==undefined)payload[field]=structuredClone(master[field]);for(const field of ['summary','description','location'])if(Object.hasOwn(changes,field))payload[field]=changes[field];Object.assign(payload,{start,end,recurrence:[tailRule]});
 if(Object.entries(changes).every(([key,value])=>googleSeriesHash(value)===googleSeriesHash(['start','end'].includes(key)?selected[key]:master[key]??'')))fail('Es wurden keine Angaben für folgende Termine geändert.');
 const range=profile.rule.end.type==='count'?{type:'count',original:profile.rule.end.original,remaining:profile.rule.end.original-prefixCount}:profile.rule.end.type==='until'?{type:'until',valueType:profile.rule.end.valueType,original:profile.rule.end.original}:{type:'none'};
 return {protocol:2,oldChanges:{recurrence:[prefixRule]},newEvent:payload,prefixCount,splitDay,range,private:profile.binding.private,master:profile.binding,selection:{id:selected.id,etag:selected.etag,originalStartTime:structuredClone(original)},calculation:{v:2,tzVersion:process.versions.tz||'',icuVersion:process.versions.icu||''},effects:{tailUnbounded:range.type==='none',untilLastMayChange:range.type==='until'&&!profile.allDay&&Date.parse(start.dateTime)!==Date.parse(selected.start.dateTime)}};
}
