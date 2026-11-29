import {randomBytes} from 'node:crypto';
const nonce=()=>randomBytes(32).toString('hex'),hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const fail=(code,message)=>Object.assign(Error(message),{code});
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join('|')===[...keys].sort().join('|');
export function createSignJournalOperations({journal,now=Date.now}={}){
 if(!journal?.history||!journal?.previewCleanup||!journal?.confirmCleanup)throw TypeError('Actual signing journal required');
 const tickets=new Map();let retired=false,last=0;
 function current(owner){if(retired||!hex(owner))throw fail('sign-history-unavailable','Der Signaturverlauf ist nicht mehr verbunden. Öffne ihn erneut.');const t=now();if(!Number.isSafeInteger(t)||t<last)throw fail('sign-history-clock','Die lokale Zeit hat sich geändert. Öffne den Verlauf erneut.');last=t;return t}
 function ticket(body,owner){const time=current(owner);if(!exact(body,['id','revision'])||!hex(body.id)||!hex(body.revision))throw fail('sign-history-input','Die Auswahl ist ungültig.');const row=tickets.get(body.id);if(!row||row.owner!==owner||row.revision!==body.revision||row.expires<time)throw fail('sign-cleanup-stale','Die Vorschau ist nicht mehr aktuell. Wähle die Einträge erneut.');return row}
 return Object.freeze({
  history({owner}={}){current(owner);return journal.history(owner)},
  preview(body,{owner}={}){const time=current(owner);if(!exact(body,['selection']))throw fail('sign-history-input','Wähle die abgeschlossenen Einträge aus.');for(const [id,row]of tickets)if(row.expires<time)tickets.delete(id);if(tickets.size>=5&&![...tickets.values()].some(row=>row.owner===owner))throw fail('sign-history-busy','Schließe eine vorhandene Vorschau und öffne den Verlauf erneut.');const result=journal.previewCleanup(owner,body.selection),id=nonce(),revision=nonce();for(const [old,row]of tickets)if(row.owner===owner)tickets.delete(old);tickets.set(id,{owner,revision,privateTicket:result.ticket,expires:time+300000});return {id,revision,rows:result.rows}},
  confirm(body,{owner}={}){if(!exact(body,['id','revision','acknowledge'])||body.acknowledge!==true)throw fail('sign-history-input','Bestätige das Bereinigen ausdrücklich.');const row=ticket({id:body.id,revision:body.revision},owner);tickets.delete(body.id);return journal.confirmCleanup(row.privateTicket)},
  cancel(body,{owner}={}){ticket(body,owner);tickets.delete(body.id);return {cancelled:true}},
  retire(){retired=true;tickets.clear()},
 });
}
