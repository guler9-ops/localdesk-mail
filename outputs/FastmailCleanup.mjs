import {randomBytes} from 'node:crypto';
const failure=(code,message)=>Object.assign(new Error(message),{code});
export function fastmailCleanup({oauth,mailbox,now=Date.now}){
 const previews=new Map();
 function ownerCheck(owner){if(typeof owner!=='string'||!owner||owner.length>200)throw failure('input','Ungültige lokale Prüfung.')}
 return {
  async preview({owner,signal}={}){
   ownerCheck(owner);signal?.throwIfAborted();
   const protectedSources=await mailbox.fastmailCleanupReferences();signal?.throwIfAborted();
   const candidates=await oauth.cleanupPreview({owner,protectedSources});signal?.throwIfAborted();
   for(const [key,value] of previews)if(value.until<now())previews.delete(key);
   if(previews.size>=20)previews.delete(previews.keys().next().value);
   const ticket=randomBytes(32).toString('base64url'),entries=candidates.map(candidate=>({id:randomBytes(16).toString('hex'),candidate}));
   previews.set(ticket,{owner,until:now()+120_000,entries});
   return {ticket,expires:now()+120_000,items:entries.map(({id,candidate})=>({id,email:candidate.email,createdAt:candidate.createdAt})),localOnly:true};
  },
  async remove(input,{owner,signal}={}){
   ownerCheck(owner);signal?.throwIfAborted();
   if(!input||Object.keys(input).some(key=>!['ticket','ids','confirm'].includes(key))||input.confirm!==true||!Array.isArray(input.ids)||!input.ids.length||input.ids.length>21||input.ids.some(id=>typeof id!=='string')||new Set(input.ids).size!==input.ids.length)throw failure('input','Wählen und bestätigen Sie die Freigaben ausdrücklich.');
   const preview=previews.get(input.ticket);if(!preview||preview.owner!==owner||preview.until<now())throw failure('cleanup-stale','Diese Prüfliste ist abgelaufen. Prüfen Sie erneut.');
   const selected=input.ids.map(id=>preview.entries.find(entry=>entry.id===id)?.candidate);if(selected.some(item=>!item))throw failure('input','Die Auswahl gehört nicht zu dieser Prüfliste.');
   const protectedSources=await mailbox.fastmailCleanupReferences();signal?.throwIfAborted();
   const result=await oauth.cleanupRemove(selected,{owner,protectedSources,signal});previews.delete(input.ticket);return result;
  }
 };
}
