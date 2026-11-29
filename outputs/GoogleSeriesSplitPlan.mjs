import {googleSeriesMaster,googleSeriesHash} from './GoogleSeriesPlan.mjs';
import {googleSeriesTimingWall,googleSeriesTimingChoices} from './GoogleSeriesTimingPlan.mjs';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
import {googleRecurringSemanticHash} from './GoogleRecurringCreatePlan.mjs';
const fail=text=>{throw Error(text||'Dieses Serienmuster kann noch nicht sicher ab diesem Vorkommen aufgeteilt werden. Die vorhandene Serie bleibt unverändert.')};
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const days=['SU','MO','TU','WE','TH','FR','SA'];
const validDay=day=>typeof day==='string'&&/^(?!0000)\d{4}-\d\d-\d\d$/.test(day)&&Number.isFinite(Date.parse(day+'T00:00:00Z'))&&new Date(day+'T00:00:00Z').toISOString().slice(0,10)===day;
export function googleSplitCreationHash(event){
 // Compare the ordinary create form's visible intent. Inherited reminders,
 // colours and guest flags remain in the actual payload, but cannot be used
 // as an invisible way around an uncertain create with a fresh provider ID.
 const payload=Object.fromEntries(['summary','description','location','start','end','attendees'].filter(key=>Object.hasOwn(event,key)).map(key=>[key,event[key]]));payload.visibility=['private','confidential'].includes(event.visibility)?'private':'default';let recurrence=event.recurrence;
 try{if(!Array.isArray(recurrence)||recurrence.length!==1)throw Error();const rule=googleSeriesSplitRule(recurrence[0]);let canonical='RRULE:FREQ='+rule.frequency+';INTERVAL='+rule.interval;
  if(rule.frequency==='WEEKLY'){const day=payload.start.date||googleSeriesTimingWall(Date.parse(payload.start.dateTime),payload.start.timeZone).slice(0,10),byday=rule.days||[days[new Date(day+'T00:00:00Z').getUTCDay()]];canonical+=';WKST='+(rule.interval===1?'MO':rule.weekStart)+';BYDAY='+[...byday].sort((a,b)=>(days.indexOf(a)+6)%7-(days.indexOf(b)+6)%7).join(',')}
  recurrence=[canonical+';COUNT='+rule.count];
 }catch{}
 return googleRecurringSemanticHash({...payload,recurrence});
}
export function googleSeriesSplitRule(value){
 if(typeof value!=='string'||!value.startsWith('RRULE:')||value.length>16000)fail();
 const entries=value.slice(6).split(';').map(part=>part.split('='));
 if(entries.some(row=>row.length!==2)||new Set(entries.map(row=>row[0])).size!==entries.length)fail();
 const parts=Object.fromEntries(entries);
 if(Object.keys(parts).some(key=>!['FREQ','INTERVAL','COUNT','BYDAY','WKST'].includes(key))||!['DAILY','WEEKLY'].includes(parts.FREQ)||!/^\d+$/.test(parts.COUNT||''))fail('Zunächst sind eigene persönliche DAILY-/WEEKLY-Serien mit COUNT unterstützt. Andere Regeln und offene Enden werden nicht umgeschrieben.');
 const count=Number(parts.COUNT),interval=Number(parts.INTERVAL||1),weekStart=parts.WKST||'MO';
 if(!Number.isInteger(count)||count<1||count>2147483647||!/^\d+$/.test(parts.INTERVAL||'1')||!Number.isInteger(interval)||interval<1||interval>2147483647||!days.includes(weekStart))fail();
 const selectedDays=parts.BYDAY?.split(',');
 if(selectedDays&&(parts.FREQ!=='WEEKLY'||!selectedDays.length||new Set(selectedDays).size!==selectedDays.length||selectedDays.some(day=>!days.includes(day))))fail();
 return {raw:value,count,interval,frequency:parts.FREQ,weekStart,days:selectedDays||null};
}
const readable=new Set(['kind','id','etag','status','htmlLink','created','updated','summary','description','location','creator','organizer','start','end','recurrence','iCalUID','sequence','visibility','transparency','colorId','reminders','eventType','locked','attendees','attendeesOmitted','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf']);
export function googleSeriesSplitProfile(master,context){
 return googleSeriesSplitBaseProfile(master,context,googleSeriesSplitRule(master?.recurrence?.[0]));
}
export function googleSeriesSplitBaseProfile(master,context,rule){
 const binding=googleSeriesMaster(master,context);
 if(typeof master.iCalUID!=='string'||!master.iCalUID||master.iCalUID.length>1024||/[\x00-\x1f\x7f]/.test(master.iCalUID))fail('Der tatsächliche Serien-UID-Beleg fehlt.');
 if(master.recurrence.length!==1||master.attendees?.length||master.attendeesOmitted===true||Object.keys(master).some(key=>!readable.has(key)))fail('Zunächst werden persönliche Standardserien ohne Gäste, Konferenz, Anhänge, besondere Zusatzfelder oder Ausnahmen aufgeteilt. Es wird nichts still weggelassen.');
 if(rule.count!==undefined&&rule.count<2)fail("Eine Serie mit nur einem Vorkommen benötigt keine Aufteilung.");
 const allDay=master.start.date!==undefined;
 let zone=null,firstDay;
 if(allDay){
  if(!exact(master.start,['date'])||!exact(master.end,['date'])||!validDay(master.start.date)||!validDay(master.end.date)||Date.parse(master.end.date)-Date.parse(master.start.date)!==86400000)fail('Der erste Ganztagspfad unterstützt eintägige DATE-Serien mit exklusivem Ende.');
  firstDay=master.start.date;
 }else{
  zone=master.start.timeZone;
  if(typeof zone!=='string'||zone!==master.end.timeZone||!zone||zone.length>100)fail('Die Serie benötigt dieselbe bestätigte IANA-Zone für Beginn und Ende.');
  for(const endpoint of [master.start,master.end]){
   if(!exact(endpoint,['dateTime','timeZone'])||typeof endpoint.dateTime!=='string'||!Number.isFinite(Date.parse(endpoint.dateTime))||Date.parse(endpoint.dateTime)%1000)fail('Für diesen Serienpfad sind ganze Sekunden erforderlich. Es wird nichts gerundet.');
   const wall=googleSeriesTimingWall(Date.parse(endpoint.dateTime),zone);
   if(!googleSeriesTimingChoices(wall,zone).some(choice=>choice.instant===Date.parse(endpoint.dateTime)))fail('Die Serienuhrzeit ist nicht eindeutig zur IANA-Zone belegt.');
  }
  firstDay=googleSeriesTimingWall(Date.parse(master.start.dateTime),zone).slice(0,10);
  if(firstDay!==googleSeriesTimingWall(Date.parse(master.end.dateTime),zone).slice(0,10))fail('Der erste Uhrzeitpfad unterstützt Vorkommen innerhalb eines Kalendertags.');
  if(Date.parse(master.end.dateTime)<=Date.parse(master.start.dateTime))fail('Das vorhandene Serienende ist ungültig.');
 }
 if(master.visibility!==undefined&&!['default','private','confidential','public'].includes(master.visibility)||master.transparency!==undefined&&!['opaque','transparent'].includes(master.transparency)||master.colorId!==undefined&&(typeof master.colorId!=='string'||!/^\d{1,20}$/.test(master.colorId)))fail();
 for(const name of ['guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf'])if(master[name]!==undefined&&typeof master[name]!=='boolean')fail();
 if(rule.days&&!rule.days.includes(days[new Date(firstDay+'T00:00:00Z').getUTCDay()]))fail('Der Masterbeginn passt nicht zur Wochenregel.');
 if(master.reminders!==undefined){
  const reminder=master.reminders;
  if(!exact(reminder,['useDefault','overrides'])||typeof reminder.useDefault!=='boolean'||reminder.overrides!==undefined&&(!Array.isArray(reminder.overrides)||reminder.overrides.length>5||reminder.overrides.some(row=>!exact(row,['method','minutes'])||!['email','popup'].includes(row.method)||!Number.isInteger(row.minutes)||row.minutes<0||row.minutes>40320))||reminder.useDefault&&reminder.overrides?.length)fail('Die vorhandenen Erinnerungen können nicht vollständig erhalten werden.');
 }
 return {binding,rule,allDay,zone,firstDay};
}
export function prepareGoogleSeriesSplit(master,selected,context,prefixCount,changes,newId){
 const profile=googleSeriesSplitProfile(master,context);
 const original=selected?.originalStartTime,startSelected=selected?.start;
 const unchanged=profile.allDay?exact(original,['date'])&&original.date===startSelected?.date:plain(original)&&original.date===undefined&&Number.isFinite(Date.parse(original.dateTime))&&Date.parse(original.dateTime)===Date.parse(startSelected?.dateTime)&&(original.timeZone===undefined||original.timeZone===profile.zone);
 if(!Number.isInteger(prefixCount)||prefixCount<1||prefixCount>=profile.rule.count||typeof newId!=='string'||!/^[a-f0-9]{64}$/.test(newId)||!plain(selected)||typeof selected.id!=='string'||!selected.id||selected.id.length>1024||typeof selected.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(selected.etag)||selected.recurringEventId!==master.id||selected.iCalUID!==master.iCalUID||selected.status!=='confirmed'||selected.recurrence!==undefined||!unchanged)fail('Das ausgewählte spätere unveränderte Vorkommen muss vollständig geprüft sein.');
 if(!exact(changes,['summary','description','location','start','end'])||!Object.keys(changes).length||Object.hasOwn(changes,'start')!==Object.hasOwn(changes,'end'))fail('Ändern Sie nur die gezeigten Grundangaben oder beide Uhrzeiten ausdrücklich.');
 validateGoogleEditChanges(changes);
 const splitDay=profile.allDay?selected.start.date:googleSeriesTimingWall(Date.parse(selected.start.dateTime),profile.zone).slice(0,10);
 if(!validDay(splitDay)||splitDay<=profile.firstDay)fail();
 const start=structuredClone(changes.start||selected.start),end=structuredClone(changes.end||selected.end);
 if(profile.allDay){if(changes.start||!exact(start,['date'])||!exact(end,['date'])||start.date!==splitDay||Date.parse(end.date)-Date.parse(start.date)!==86400000)fail('Das Datum wird beim Aufteilen nicht automatisch verschoben.');}
 else{
  for(const endpoint of [start,end]){
   if(!exact(endpoint,['dateTime','timeZone'])||endpoint.timeZone!==profile.zone||!Number.isFinite(Date.parse(endpoint.dateTime))||Date.parse(endpoint.dateTime)%1000)fail();
   const wall=googleSeriesTimingWall(Date.parse(endpoint.dateTime),profile.zone);
   if(wall.slice(0,10)!==splitDay||!googleSeriesTimingChoices(wall,profile.zone).some(choice=>choice.instant===Date.parse(endpoint.dateTime)))fail('Wählen Sie eine vorhandene Uhrzeit und bei einer Zeitfalte den Offset ausdrücklich.');
  }
  if(Date.parse(end.dateTime)<=Date.parse(start.dateTime))fail('Das Ende muss nach dem Beginn liegen.');
 }
 const recurrence=count=>[profile.rule.raw.replace(/(^RRULE:|;)COUNT=\d+(?=;|$)/,'$1COUNT='+count)];
 const payload={id:newId};
 for(const field of ['summary','description','location','visibility','transparency','colorId','reminders','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf'])if(master[field]!==undefined)payload[field]=structuredClone(master[field]);
 for(const field of ['summary','description','location'])if(Object.hasOwn(changes,field))payload[field]=changes[field];
 Object.assign(payload,{start,end,recurrence:recurrence(profile.rule.count-prefixCount)});
 if(Object.entries(changes).every(([key,value])=>googleSeriesHash(value)===googleSeriesHash(['start','end'].includes(key)?selected[key]:master[key]??'')))fail('Es wurden keine Angaben für folgende Termine geändert.');
 return {oldChanges:{recurrence:recurrence(prefixCount)},newEvent:payload,originalCount:profile.rule.count,prefixCount,remainingCount:profile.rule.count-prefixCount,splitDay,private:profile.binding.private,master:profile.binding,selection:{id:selected.id,etag:selected.etag,originalStartTime:structuredClone(selected.originalStartTime)},calculation:{v:1,tzVersion:process.versions.tz||'',icuVersion:process.versions.icu||''}};
}
