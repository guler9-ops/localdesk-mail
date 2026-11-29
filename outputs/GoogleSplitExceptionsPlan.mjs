import {prepareGoogleSplitPattern,googleSplitPatternProfile,googleSplitPatternDates,googleSplitPatternRule} from './GoogleSeriesSplitPatterns.mjs';
import {googleSeriesTimingWall,googleSeriesTimingChoices} from './GoogleSeriesTimingPlan.mjs';
import {googleSeriesHash} from './GoogleSeriesPlan.mjs';
import {googleExceptionSlot} from './GoogleSplitExceptionsReader.mjs';
const fail=text=>{throw Error(text||'Die Ausnahmen können mit diesen Serienangaben nicht vollständig erhalten werden. Es wurde nichts geändert.')};
const mutable=['summary','description','location','start','end','status','visibility','transparency','colorId','reminders','guestsCanInviteOthers','guestsCanModify','guestsCanSeeOtherGuests','anyoneCanAddSelf'];
function memberSlots(profile,throughDay,clock){
 const result=new Set();let count=0;for(const day of googleSplitPatternDates(profile,throughDay)){
  if(profile.allDay){if(profile.rule.end.type==='until'&&day>profile.rule.end.day)continue;if(profile.rule.end.type==='count'&&count>=profile.rule.end.original)break;count++;result.add('D:'+day)}
  else{const choices=googleSeriesTimingChoices(day+'T'+clock,profile.zone).filter(item=>profile.rule.end.type!=='until'||item.instant<=profile.rule.end.instant);if(!choices.length)continue;if(profile.rule.end.type==='count'&&count>=profile.rule.end.original)break;count++;for(const choice of choices)result.add('T:'+choice.instant)}
 }return result;
}
// This is an explicit regular-slot view for the existing pure rule planner,
// never passed off as a provider-returned unchanged selected instance.
export function googleExceptionBoundaryBasis(master,selected,context){
 const profile=googleSplitPatternProfile(master,context),slot=googleExceptionSlot(selected.originalStartTime);
 if(profile.allDay!== (slot.type==='date'))fail();
 let start,end;
 if(profile.allDay){start={date:slot.value};end={date:new Date(Date.parse(slot.value+'T00:00:00Z')+86400000).toISOString().slice(0,10)}}
 else{
  const originalWall=googleSeriesTimingWall(slot.value,profile.zone),masterWall=googleSeriesTimingWall(Date.parse(master.start.dateTime),profile.zone);
  if(originalWall.slice(11)!==masterWall.slice(11)||selected.originalStartTime.timeZone!==undefined&&selected.originalStartTime.timeZone!==profile.zone||!googleSeriesTimingChoices(originalWall,profile.zone).some(choice=>choice.instant===slot.value))fail('Der ursprüngliche Slot passt nicht zur bestätigten Serienuhrzeit.');
  const duration=Date.parse(master.end.dateTime)-Date.parse(master.start.dateTime);start={dateTime:new Date(slot.value).toISOString(),timeZone:profile.zone};end={dateTime:new Date(slot.value+duration).toISOString(),timeZone:profile.zone};
 }
 return {...structuredClone(selected),status:'confirmed',start,end,originalStartTime:structuredClone(selected.originalStartTime)};
}
export function planGoogleSplitExceptions({master,selected,context,proof,changes,newId}){
 const basis=googleExceptionBoundaryBasis(master,selected,context),profile=googleSplitPatternProfile(master,context);
 if(!proof||proof.providerPrefixComplete!==true||!Array.isArray(proof.exceptions)||!Number.isSafeInteger(proof.prefixCount)||proof.prefixCount<1||typeof proof.prefixSnapshotHash!=='string')fail();
 if(proof.exceptions.length){const last=proof.exceptions.map(item=>profile.allDay?item.original.date:googleSeriesTimingWall(Date.parse(item.original.dateTime),profile.zone).slice(0,10)).sort().at(-1),slots=memberSlots(profile,last,profile.allDay?null:googleSeriesTimingWall(Date.parse(master.start.dateTime),profile.zone).slice(11));if(proof.exceptions.some(item=>!slots.has(item.slot.key)))fail('Eine vorhandene Ausnahme ist nicht durch einen ursprünglichen gültigen Slot der aktuellen Serienregel belegt.');}
 const base=prepareGoogleSplitPattern(master,basis,context,proof.prefixCount,changes,newId),newZone=base.newEvent.start.timeZone;
 const exceptions=proof.exceptions.map(item=>{
  const value=structuredClone(item);if(value.partition!=='tail')return value;
  const day=profile.allDay?value.original.date:googleSeriesTimingWall(Date.parse(value.original.dateTime),profile.zone).slice(0,10);
  if(profile.allDay)value.newOriginal={date:day};
  else{
   const clock=googleSeriesTimingWall(Date.parse(base.newEvent.start.dateTime),newZone).slice(11),choices=googleSeriesTimingChoices(day+'T'+clock,newZone),sameClock=clock===googleSeriesTimingWall(Date.parse(master.start.dateTime),profile.zone).slice(11),originalInstant=Date.parse(value.original.dateTime),choice=choices.length===1?choices[0]:sameClock?choices.find(item=>item.instant===originalInstant):null;if(!choice)fail('Eine vorhandene Ausnahme hätte im neuen Muster einen fehlenden oder mehrdeutigen Originalslot.');value.newOriginal={dateTime:new Date(choice.instant).toISOString(),timeZone:newZone};
  }
  if(value.status==='cancelled')value.body={...Object.fromEntries(mutable.filter(key=>Object.hasOwn(value.raw,key)).map(key=>[key,structuredClone(value.raw[key])])),status:'cancelled'};
  else{
   for(const key of ['summary','description','location'])if(googleSeriesHash(master[key]??null)!==googleSeriesHash(base.newEvent[key]??null)&&!Object.hasOwn(value.raw,key))fail('Ein fehlender effektiver Ausnahmewert könnte neue Serienangaben erben. Diese Ausnahme muss zuerst ausdrücklich geklärt werden.');
   value.body=Object.fromEntries(mutable.filter(key=>Object.hasOwn(value.raw,key)).map(key=>[key,structuredClone(value.raw[key])]));
  }
  return value;
 });
 const tails=exceptions.filter(item=>item.partition==='tail');if(tails.length){const rule=googleSplitPatternRule(base.newEvent.recurrence[0]),newProfile={...profile,firstDay:base.splitDay,rule},last=tails.map(item=>profile.allDay?item.newOriginal.date:googleSeriesTimingWall(Date.parse(item.newOriginal.dateTime),newZone).slice(0,10)).sort().at(-1),available=memberSlots(newProfile,last,profile.allDay?null:googleSeriesTimingWall(Date.parse(base.newEvent.start.dateTime),newZone).slice(11));
  if(tails.some(item=>!available.has(googleExceptionSlot(item.newOriginal).key)))fail('Eine vorhandene Ausnahme hätte durch COUNT, UNTIL oder eine Zeitlücke keinen ursprünglichen Slot in der neuen Teilserie. Die Anlage wird vor jeder Änderung verweigert.');
 }
 return {protocol:3,master:structuredClone(master),selected:structuredClone(selected),boundaryBasis:basis,base,prefixProof:{count:proof.prefixCount,hash:proof.prefixSnapshotHash},exceptions,inventoryHash:proof.inventoryHash,newEvent:base.newEvent,oldChanges:base.oldChanges,requiresUnknownHistoryAcknowledgement:exceptions.some(item=>item.unknownHistory),effects:{nonAtomic:true,tailFirst:true,temporaryDuplicates:true,temporarilyRestoredCancellations:exceptions.some(item=>item.partition==='tail'&&item.status==='cancelled'),providerFutureComplete:false,sendUpdates:'none'}};
}
// Enumerate only the finite original prefix. Exceptions occupy their original
// slots even if moved beyond the actual-time window or subsequently cancelled.
export function googleExceptionExpectedPrefix(master,selected,context){
 const profile=googleSplitPatternProfile(master,context),basis=googleExceptionBoundaryBasis(master,selected,context),boundary=googleExceptionSlot(basis.originalStartTime),last=profile.allDay?boundary.value:googleSeriesTimingWall(boundary.value,profile.zone).slice(0,10),expected=new Map();
 for(const day of googleSplitPatternDates(profile,last)){
  if(profile.allDay){const slot=googleExceptionSlot({date:day});if(slot.value<=boundary.value)expected.set(slot.key,slot)}
  else{const clock=googleSeriesTimingWall(Date.parse(master.start.dateTime),profile.zone).slice(11),choices=googleSeriesTimingChoices(day+'T'+clock,profile.zone).filter(choice=>(profile.rule.end.type!=='until'||choice.instant<=profile.rule.end.instant)&&(day<last||choice.instant===boundary.value));if(choices.length)expected.set('W:'+day,{day,choices:choices.map(choice=>choice.instant)})}
 }
 const boundaryKey=profile.allDay?boundary.key:'W:'+last;if(!expected.has(boundaryKey)||expected.size<2||profile.rule.end.type==='count'&&expected.size>profile.rule.end.original)fail('Die ursprüngliche Aufteilungsgrenze ist nicht durch das Serienmuster belegt.');
 return {profile,basis,boundary,boundaryKey,expected};
}
