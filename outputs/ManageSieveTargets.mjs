import {randomBytes} from 'node:crypto';
import {publicDiscoveryDomain} from './DavDiscoveryDns.mjs';
export function createManageSieveTargets({now=Date.now}={}){
 const targets=new Map();
 const expire=()=>{for(const [key,row]of targets)if(row.expiresAt<=now())targets.delete(key)};
 return Object.freeze({
  offer(result){expire();if(result.status!=='found')return result;const domain=publicDiscoveryDomain(result.domain);if(!domain)throw new Error('Ungültiger Filterserver-Fund.');
   return {...result,candidates:result.candidates.slice(0,5).map(row=>{if(publicDiscoveryDomain(row.host)!==row.host||!Number.isInteger(row.port)||row.port<1||row.port>65535||row.security!=='starttls')throw new Error('Ungültiger Filterserver-Fund.');while(targets.size>=100)targets.delete(targets.keys().next().value);const targetTicket=randomBytes(32).toString('hex');targets.set(targetTicket,{domain,host:row.host,port:row.port,expiresAt:now()+300000});return {...row,targetTicket}})};
  },
  authorize(input){expire();const row=typeof input.targetTicket==='string'?targets.get(input.targetTicket):null,domain=typeof input.address==='string'?publicDiscoveryDomain(input.address.split('@').at(-1)):null;
   if(!row||row.domain!==domain||row.host!==input.host||row.port!==input.port)throw Object.assign(new Error('Suchen Sie den Filterserver für diese Adresse erneut und wählen Sie den angezeigten Fund.'),{code:'sieve-target'});
   return Object.freeze({...row});
  }
 });
}
