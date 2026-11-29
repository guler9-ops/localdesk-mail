import {googleSeriesMaster,googleSeriesHash} from './GoogleSeriesPlan.mjs';
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const fail=message=>{throw Error(message||'Dieses Serienzeit-/COUNT-Muster ist in der ersten Fassung noch nicht unterstützt. Vorhandene Regeln bleiben unverändert.')};
const weekdays=['SU','MO','TU','WE','TH','FR','SA'],formatters=new Map();
function formatter(zone){if(!formatters.has(zone))formatters.set(zone,new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}));return formatters.get(zone)}
export function googleSeriesTimingWall(stamp,zone){
 const parts=Object.fromEntries(formatter(zone).formatToParts(new Date(stamp)).filter(part=>part.type!=='literal').map(part=>[part.type,part.value]));
 const wall=parts.year+'-'+parts.month+'-'+parts.day+'T'+parts.hour+':'+parts.minute+':'+parts.second;
 if(!/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(wall))fail('Die lokale IANA-Uhrzeit konnte nicht eindeutig dargestellt werden.');return wall;
}
function validDay(day){const stamp=Date.parse(day+'T00:00:00Z');return /^\d{4}-\d\d-\d\d$/.test(day)&&Number.isFinite(stamp)&&new Date(stamp).toISOString().slice(0,10)===day}
function offsets(zone,day,cache){
 const key=zone+'|'+day;if(cache.has(key))return cache.get(key);
 const found=new Set(),noon=Date.parse(day+'T12:00:00Z');
 for(let hour=-72;hour<=72;hour+=6){const stamp=noon+hour*3600000,local=googleSeriesTimingWall(stamp,zone);found.add((Date.parse(local+'Z')-stamp)/60000)}
 if([...found].some(value=>!Number.isInteger(value)||Math.abs(value)>24*60))fail('Diese historische IANA-Zone ist noch nicht minutengenau unterstützt.');const values=[...found];cache.set(key,values);return values;
}
export function googleSeriesTimingChoices(wall,zone,cache=new Map()){
 if(typeof wall!=='string'||!/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(wall)||!validDay(wall.slice(0,10)))return [];
 let format;try{format=formatter(zone)}catch{return []}
 const stamp=Date.parse(wall+'Z'),candidates=format.resolvedOptions().timeZone==='UTC'?[0]:offsets(zone,wall.slice(0,10),cache);
 return candidates.map(minutes=>({minutes,instant:stamp-minutes*60000})).filter(choice=>googleSeriesTimingWall(choice.instant,zone)===wall).sort((a,b)=>a.instant-b.instant);
}
function unique(wall,zone,cache){const candidates=googleSeriesTimingChoices(wall,zone,cache);if(candidates.length!==1)fail(candidates.length?'Eine Serienzeit liegt in einer doppeldeutigen IANA-Uhrzeit. Für diesen ersten ganzen Serienpfad wird keine Sommer-/Winterzeit still gewählt.':'Eine Serienzeit liegt in einer nicht vorhandenen IANA-Uhrzeit. Es wird kein Vorkommen übersprungen oder COUNT verkleinert.');return candidates[0]}
const offsetText=minutes=>(minutes<0?'-':'+')+String(Math.floor(Math.abs(minutes)/60)).padStart(2,'0')+':'+String(Math.abs(minutes)%60).padStart(2,'0');
export function googleSeriesTimingRule(value){
 if(typeof value!=='string'||!value.startsWith('RRULE:'))fail();const parts=value.slice(6).split(';'),parsed={};
 for(const part of parts){const match=part.match(/^([A-Za-z]+)=([^;\s]+)$/);if(!match)fail();const key=match[1].toUpperCase();if(Object.hasOwn(parsed,key)||!['FREQ','INTERVAL','COUNT','BYDAY','WKST'].includes(key))fail();parsed[key]=match[2]}
 const frequency=parsed.FREQ?.toUpperCase();if(!['DAILY','WEEKLY'].includes(frequency)||!/^\d+$/.test(parsed.COUNT||'')||!/^\d+$/.test(parsed.INTERVAL??'1'))fail('Nur vorhandene endliche DAILY-/WEEKLY-COUNT-Regeln sind in diesem ersten Pfad unterstützt. Endlose/UNTIL-Serien werden nicht automatisch befristet.');
 const count=Number(parsed.COUNT),interval=Number(parsed.INTERVAL??'1');if(!Number.isSafeInteger(count)||count<1||count>52||!Number.isSafeInteger(interval)||interval<1||interval>12)fail('Diese erste Fassung unterstützt COUNT1 bis52 und INTERVAL1 bis12.');
 const weekStart=parsed.WKST?.toUpperCase()||'MO';if(!['MO','SU'].includes(weekStart))fail();
 const days=parsed.BYDAY?.toUpperCase().split(',');if(days&&(frequency!=='WEEKLY'||!days.length||days.some(day=>!weekdays.includes(day))||new Set(days).size!==days.length))fail('Nur eindeutige nichtordinale Wochentage einer WEEKLY-Regel sind hier unterstützt.');
 return {raw:value,frequency,count,interval,weekStart,days};
}
function dates(profile){
 const first=Date.parse(profile.firstDay+'T00:00:00Z'),startWeekday=new Date(first).getUTCDay(),weekStart=weekdays.indexOf(profile.rule.weekStart),weekBase=first-((startWeekday-weekStart+7)%7)*86400000,days=profile.rule.days||[weekdays[startWeekday]],result=[];
 if(!days.includes(weekdays[startWeekday]))fail('Der erste Serientag gehört nicht zur vorhandenen Wochenregel. Er wird nicht automatisch verschoben.');
 for(let offset=0;offset<=365&&result.length<profile.rule.count;offset++){
  const stamp=first+offset*86400000,date=new Date(stamp),day=date.toISOString().slice(0,10);if(Number(day.slice(0,4))<2000||Number(day.slice(0,4))>2100)fail('Der geprüfte Serienbereich muss zwischen2000 und2100 liegen.');
  const included=profile.rule.frequency==='DAILY'?offset%profile.rule.interval===0:Math.floor((stamp-weekBase)/(7*86400000))%profile.rule.interval===0&&days.includes(weekdays[date.getUTCDay()]);
  if(included)result.push(day);
 }
 if(result.length!==profile.rule.count)fail('Die gesamte erste Serienvorschau darf höchstens52 Vorkommen innerhalb366Tagen umfassen. Es wurde keine Teilserie freigegeben.');return result;
}
function table(profile,cache=new Map()){
 const rows=dates(profile).map(day=>{
  const first=day+'T'+profile.startTime+':00',last=day+'T'+profile.endTime+':00',start=unique(first,profile.zone,cache),end=unique(last,profile.zone,cache),wallStart=Date.parse(first+'Z'),wallEnd=Date.parse(last+'Z');
  if(wallEnd<=wallStart||start.instant>=end.instant)fail('Beginn und Ende müssen auf demselben lokalen Tag in aufsteigender Reihenfolge liegen.');
  // Minute-only profile: check the whole wall interval, not just its endpoints.
  for(let stamp=wallStart;stamp<=wallEnd;stamp+=60000){const choice=unique(new Date(stamp).toISOString().slice(0,19),profile.zone,cache);if(choice.minutes!==start.minutes)fail('Ein Termin überschreitet einen IANA-Offsetwechsel. Diese erste Fassung deutet die Dauer nicht still um.')}
  if(end.minutes!==start.minutes||end.instant-start.instant!==wallEnd-wallStart)fail('Die genaue Seriendauer ist über diesen Offsetwechsel nicht eindeutig unterstützt.');
  return {day,timeZone:profile.zone,startWall:first,endWall:last,start:new Date(start.instant).toISOString(),end:new Date(end.instant).toISOString(),startOffset:offsetText(start.minutes),endOffset:offsetText(end.minutes)};
 });if(Date.parse(rows.at(-1).end)-Date.parse(rows[0].start)>366*86400000)fail('Der gesamte tatsächliche Serienzeitraum überschreitet366Tage.');return rows;
}
export function googleSeriesTimingProfile(event,context){
 const master=googleSeriesMaster(event,context);
 if(event.recurrence.length!==1)fail('RDATE/EXDATE/EXRULE und mehrere Regeln werden in diesem ersten Zeit-/COUNT-Pfad nicht umgeschrieben. Der Textpfad bleibt getrennt.');
 if(event.start.date!==undefined||event.end.date!==undefined||!event.start.timeZone||event.start.timeZone!==event.end.timeZone)fail('Dieser erste Pfad benötigt zeitgebundene Termine mit derselben ausdrücklich vorhandenen IANA-Zone. Ganztag und Zonenänderungen bleiben unverändert.');
 const startStamp=Date.parse(event.start.dateTime),endStamp=Date.parse(event.end.dateTime),zone=event.start.timeZone;if(startStamp%60000!==0||endStamp%60000!==0)fail('Vorhandene Sekunden oder Teilsekunden werden in diesem ersten Pfad nicht still gerundet.');
 const firstWall=googleSeriesTimingWall(startStamp,zone),lastWall=googleSeriesTimingWall(endStamp,zone);if(firstWall.slice(0,10)!==lastWall.slice(0,10))fail('Nacht- oder mehrtägige Serien werden in diesem ersten Pfad nicht umgedeutet.');
 const profile={master,zone,firstDay:firstWall.slice(0,10),startTime:firstWall.slice(11,16),endTime:lastWall.slice(11,16),rule:googleSeriesTimingRule(event.recurrence[0])};
 const rows=table(profile);if(Date.parse(rows[0].start)!==startStamp||Date.parse(rows[0].end)!==endStamp)fail('Der Master passt nicht eindeutig zu seiner vorhandenen IANA-Zone.');return {...profile,rows};
}
export function prepareGoogleSeriesTiming(event,context,input){
 const before=googleSeriesTimingProfile(event,context);let changes,operation;
 if(exact(input,['operation','startTime','endTime'])&&input.operation==='time'){
  if(!['startTime','endTime'].every(field=>typeof input[field]==='string'&&/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(input[field])))fail('Geben Sie Beginn und Ende ausdrücklich minutengenau an.');
  const first=table({...before,startTime:input.startTime,endTime:input.endTime})[0];changes={start:{dateTime:first.startWall+first.startOffset,timeZone:before.zone},end:{dateTime:first.endWall+first.endOffset,timeZone:before.zone}};operation='series-time';
  if(Date.parse(changes.start.dateTime)===Date.parse(event.start.dateTime)&&Date.parse(changes.end.dateTime)===Date.parse(event.end.dateTime))fail('Die Serienuhrzeiten bleiben unverändert. Es wird nichts vorbereitet.');
 }else if(exact(input,['operation','count'])&&input.operation==='count'){
  if(!Number.isSafeInteger(input.count)||input.count<1||input.count>52||input.count===before.rule.count)fail('Wählen Sie eine tatsächlich andere Anzahl zwischen1 und52.');
  changes={recurrence:[before.rule.raw.replace(/(^RRULE:|;)(COUNT=)\d+(?=;|$)/i,(_match,prefix,key)=>prefix+key+input.count)]};operation='series-count';
 }else fail('Wählen Sie genau eine Aktion: Serienuhrzeiten oder COUNT. Keine Text-, Datums-, Zonen- oder weiteren Regeländerungen im selben Schritt.');
 const afterEvent={...structuredClone(event),...changes},after=googleSeriesTimingProfile(afterEvent,context),beforeDays=new Set(before.rows.map(row=>row.day)),afterDays=new Set(after.rows.map(row=>row.day));
 return {operation,changes,before:before.rows,after:after.rows,master:before.master,timeZone:before.zone,removed:before.rows.filter(row=>!afterDays.has(row.day)),added:after.rows.filter(row=>!beforeDays.has(row.day)),beforeProviderComplete:false,afterCalculated:true,afterProviderObserved:false,beforeHash:googleSeriesHash(before.rows),afterHash:googleSeriesHash(after.rows),calculation:{v:1,tzVersion:process.versions.tz||'unknown',icuVersion:process.versions.icu||'unknown'}};
}
