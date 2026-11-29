import {canonicalGoogleAttendeeEmail} from './GoogleOperationJournal.mjs';
import {createHash} from 'node:crypto';
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value)&&Object.getPrototypeOf(value)===Object.prototype;
const exact=(value,keys)=>plain(value)&&Object.keys(value).every(key=>keys.includes(key));
const fail=message=>{throw new Error(message||'Die vollständige Gästeliste kann nicht sicher bearbeitet werden. Es wurde nichts geändert.')};
const key=email=>canonicalGoogleAttendeeEmail(email)?.toLowerCase();
export function validateGoogleGuestsList(rows){
 if(!Array.isArray(rows)||rows.length>50||Buffer.byteLength(JSON.stringify(rows))>120000)fail('Diese App bearbeitet höchstens 50 vollständig gelesene Gäste innerhalb ihres Speicherlimits.');
 const seen=new Set();for(const row of rows){if(!plain(row)||!key(row.email)||seen.has(key(row.email)))fail();seen.add(key(row.email));
  if(['self','organizer','resource','optional'].some(field=>row[field]!==undefined&&typeof row[field]!=='boolean')||row.responseStatus!==undefined&&!['needsAction','accepted','tentative','declined'].includes(row.responseStatus))fail();
  // Preserve the full JSON object, including future provider properties. Never coerce it.
  if(JSON.stringify(row).length>16000||JSON.stringify(row)!==JSON.stringify(JSON.parse(JSON.stringify(row))))fail();
 }return rows;
}
export function googleGuestsIdentity(event,context){
 const providerEmail=canonicalGoogleAttendeeEmail(context.source.providerId==='primary'?context.accountEmail:context.source.providerId);
 if(!providerEmail||!['owner','writer'].includes(context.accessRole)||!context.writable||event.organizer?.self!==true||key(event.organizer.email)!==key(providerEmail))fail('Dieser Kalender ist nicht eindeutig als organisierender Kalender mit Schreibrecht bestätigt.');
 if(event.status==='cancelled'||event.eventType!==undefined&&event.eventType!=='default'||event.recurrence!==undefined||event.recurringEventId!==undefined||event.originalStartTime!==undefined||event.locked!==undefined&&typeof event.locked!=='boolean'||event.attendeesOmitted!==undefined&&event.attendeesOmitted!==false)fail('Nur unabhängige Standardtermine mit vollständig gelesener Gästeliste werden unterstützt.');
 const rows=validateGoogleGuestsList(event.attendees??[]);
 for(const row of rows)if((row.organizer===true||row.self===true)&&key(row.email)!==key(providerEmail))fail('Die Organisator- oder Eigenzuordnung ist widersprüchlich.');
 return {rows,organizerEmail:providerEmail};
}
export function prepareGoogleGuests(event,context,changes){
 const {rows,organizerEmail}=googleGuestsIdentity(event,context);
 if(!exact(changes,['add','remove','optional'])||!['add','remove','optional'].every(field=>Array.isArray(changes[field])&&changes[field].length<=50))fail('Gästeänderungen sind nicht vollständig angegeben.');
 const next=structuredClone(rows),touched=new Set(),effects={added:[],removed:[],optional:[]};
 const claim=email=>{const normalized=canonicalGoogleAttendeeEmail(email),identity=key(email);if(!normalized||touched.has(identity)||identity===key(organizerEmail))fail('Eine Adresse ist ungültig, mehrfach geändert oder gehört zum Organisator.');touched.add(identity);return {normalized,identity}};
 const existing=email=>{const {identity}=claim(email),index=next.findIndex(row=>key(row.email)===identity);if(index<0||next[index].self===true||next[index].organizer===true||next[index].resource===true)fail('Dieser Gast fehlt oder ist als Eigen-, Organisator- oder Ressourcenzeile geschützt.');return index};
 for(const email of changes.remove){const index=existing(email);effects.removed.push({email:next[index].email,optional:next[index].optional===true,responseStatus:next[index].responseStatus||'needsAction'});next.splice(index,1)}
 for(const change of changes.optional){if(!exact(change,['email','optional'])||typeof change.optional!=='boolean')fail();const index=existing(change.email),before=next[index].optional===true;if(before===change.optional)fail('Eine gewählte Gastrolle ist bereits unverändert.');next[index].optional=change.optional;effects.optional.push({email:next[index].email,before,after:change.optional,responseStatus:next[index].responseStatus||'needsAction'})}
 for(const change of changes.add){if(!exact(change,['email','optional'])||typeof change.optional!=='boolean')fail();const {normalized,identity}=claim(change.email);if(next.some(row=>key(row.email)===identity))fail('Dieser Gast ist bereits vorhanden.');next.push({email:normalized,optional:change.optional,responseStatus:'needsAction'});effects.added.push({email:normalized,optional:change.optional})}
 if(!touched.size)fail('Wählen Sie mindestens eine konkrete Gästeänderung.');validateGoogleGuestsList(next);
 return {before:structuredClone(rows),after:next,effects};
}
export const googleGuestsSnapshot=rows=>createHash('sha256').update(JSON.stringify(rows)).digest('hex');
export function googleGuestsObserved(actual,expected){
 try{validateGoogleGuestsList(actual);validateGoogleGuestsList(expected)}catch{return false}
 if(actual.length!==expected.length)return false;
 return expected.every(row=>{const current=actual.find(item=>key(item.email)===key(row.email));return current&&(current.optional===true)===(row.optional===true)&&(current.organizer===true)===(row.organizer===true)&&(current.resource===true)===(row.resource===true)});
}
