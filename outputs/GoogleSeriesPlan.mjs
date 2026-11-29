import {createHash} from 'node:crypto';
import {validateGoogleEditChanges} from './GoogleEditJournal.mjs';
import {validateGoogleGuestsList} from './GoogleGuestsPlan.mjs';
import {canonicalGoogleAttendeeEmail} from './GoogleOperationJournal.mjs';
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const fail=text=>{throw Error(text||'Diese Google-Serie kann nicht sicher als Seriengrundangabe bearbeitet werden.')};
const key=value=>canonicalGoogleAttendeeEmail(value).toLowerCase();
const validId=value=>typeof value==='string'&&value.length>0&&value.length<=1024&&!/[\x00-\x1f\x7f]/.test(value)&&!['.','..'].includes(value);
export const seriesTextFields=['summary','location','description'];
function canonical(value,depth=0){
 if(depth>32)fail('Die Seriendaten sind zu verschachtelt.');
 if(value===null||typeof value==='string'||typeof value==='boolean')return value;
 if(typeof value==='number'){if(!Number.isFinite(value))fail();return value}
 if(Array.isArray(value))return value.map(child=>canonical(child,depth+1));
 if(!plain(value))fail();return Object.fromEntries(Object.keys(value).sort().map(name=>[name,canonical(value[name],depth+1)]));
}
export const googleSeriesHash=value=>createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');
export const googleSeriesUnchanged=(event,changedFields)=>googleSeriesHash(Object.fromEntries(Object.entries(event).filter(([name])=>!changedFields.includes(name)&&!['etag','updated','sequence'].includes(name))));
export function validateGoogleSeriesChanges(changes){
 if(!plain(changes)||Object.keys(changes).some(field=>!seriesTextFields.includes(field))||!Object.keys(changes).length)fail('Wählen und bearbeiten Sie mindestens ein Textfeld bewusst. Zeiten, Wiederholung und Teilnehmer gehören nicht zu diesem Schritt.');
 validateGoogleEditChanges(changes);return changes;
}
export function googleSeriesMaster(event,context){
 if(!plain(event)||!validId(event.id)||typeof event.etag!=='string'||!/^"[\x21\x23-\x7e]{1,254}"$/.test(event.etag)||event.status==='cancelled'||event.eventType!==undefined&&event.eventType!=='default'||event.locked!==undefined&&event.locked!==false||event.recurringEventId!==undefined||event.originalStartTime!==undefined)fail('Nur eine ungesperrte Standardserie mit echtem Master wird hier unterstützt.');
 const recurrence=event.recurrence;
 if(!Array.isArray(recurrence)||!recurrence.length||recurrence.length>50||Buffer.byteLength(JSON.stringify(recurrence))>32000||recurrence.some(line=>typeof line!=='string'||!line||!/^((?:RRULE|EXRULE|RDATE|EXDATE)(?:;[^:\r\n]{1,1000})?):[^\r\n]{1,16000}$/.test(line)||/[\x00-\x1f\x7f]/.test(line)))fail('Die vorhandene Wiederholungsdefinition ist hier nicht sicher unterstützbar. Sie wurde nicht verändert.');
 validateGoogleEditChanges({start:event.start,end:event.end});
 const providerEmail=canonicalGoogleAttendeeEmail(context.source.providerId==='primary'?context.accountEmail:context.source.providerId);
 if(!providerEmail||!['owner','writer'].includes(context.accessRole)||context.writable!==true||event.organizer?.self!==true||key(event.organizer.email)!==key(providerEmail))fail('Dieser Kalender ist nicht eindeutig als organisierender Kalender mit Schreibrecht bestätigt.');
 if(event.attendeesOmitted!==undefined&&event.attendeesOmitted!==false||event.attendees!==undefined&&!Array.isArray(event.attendees))fail('Die Teilnehmerliste ist nicht vollständig bestätigt. Es wurde nichts geändert.');
 const rows=event.attendees||[];if(rows.length>10000)fail('Die vollständige Teilnehmerliste ist zu umfangreich.');
 const seen=new Set();for(let index=0;index<rows.length;index+=50)validateGoogleGuestsList(rows.slice(index,index+50));
 for(const row of rows){const email=key(row.email);if(seen.has(email))fail('Die Teilnehmerzuordnung ist widersprüchlich.');seen.add(email);if((row.organizer===true||row.self===true)&&email!==key(providerEmail))fail('Die Eigen- oder Organisatorzuordnung ist widersprüchlich.')}
 for(const field of seriesTextFields)if(event[field]!==undefined&&(typeof event[field]!=='string'||Buffer.from(event[field],'utf8').toString('utf8')!==event[field]))fail('Die Textfelder der Serie sind nicht vollständig lesbar.');
 if(Buffer.byteLength(JSON.stringify(event))>500000)fail('Die vollständigen Seriendaten sind zu umfangreich.');
 const invariant=Object.fromEntries(Object.entries(event).filter(([name])=>!seriesTextFields.includes(name)&&!['etag','updated','sequence'].includes(name)));
 return {masterId:event.id,etag:event.etag,private:['private','confidential'].includes(event.visibility),attendeeCount:rows.length,organizerEmail:providerEmail,snapshot:googleSeriesHash(event),invariant:googleSeriesHash(invariant),recurrenceHash:googleSeriesHash(recurrence),timeHash:googleSeriesHash({start:event.start,end:event.end}),attendeesHash:googleSeriesHash(rows)};
}
export function prepareGoogleSeriesText(event,context,changes){
 validateGoogleSeriesChanges(changes);const master=googleSeriesMaster(event,context);
 if(Object.entries(changes).every(([field,value])=>(event[field]??'')===value))fail('Die Seriengrundangaben enthalten diese Angaben bereits. Es wird keine erneute Änderung vorbereitet.');
 if(Object.entries(changes).some(([field,value])=>(event[field]??'')===value))fail('Senden Sie nur tatsächlich geänderte Textfelder, keine unveränderten Originalwerte.');
 master.unchangedHash=googleSeriesUnchanged(event,Object.keys(changes));
 return {master,changes:structuredClone(changes),before:Object.fromEntries(Object.keys(changes).map(field=>[field,event[field]??'']))};
}
export function googleSeriesObserved(event,context,row){
 try{const master=googleSeriesMaster(event,context);return master.masterId===row.source.eventId&&master.invariant===row.master.invariant&&googleSeriesUnchanged(event,Object.keys(row.changes))===row.master.unchangedHash&&Object.entries(row.changes).every(([field,value])=>(event[field]??'')===value)}catch{return false}
}
