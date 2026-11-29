import {createHash} from 'node:crypto';
import {scanMailMimeEnvelope,singleMailEnvelopeFrom,classifySmimeEnvelope} from './MailMimeEnvelope.mjs';
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const fail=()=>{throw new Error('Das vorbereitete MIME-Original passt nicht zum S/MIME-Versandprofil.');};
const limit=20_000_000;
function copy(value){if(!(value instanceof Uint8Array)||!value.length||value.length>limit)fail();return Buffer.from(value);}
function headers(bytes){
 const parsed=scanMailMimeEnvelope(bytes),block=bytes.subarray(0,parsed.bodyOffset);
 const text=block.toString('latin1');
 if(!text.endsWith('\r\n\r\n')||/[\r\n]/.test(text.replaceAll('\r\n','')))fail();
 const groups=[];let start=0;
 for(let offset=0;offset<block.length-2;){
  const end=block.indexOf('\r\n',offset);if(end<0)fail();
  const next=end+2;
  if(next===block.length-2||block[next]!==32&&block[next]!==9){groups.push(block.subarray(start,next));start=next;}
  offset=next;
 }
 if(groups.length!==parsed.headerFields.length)fail();
 return {parsed,groups};
}
// Internal byte preparation only. This factory grants no key, provider or send authority.
export function createSmimeMimeSnapshot(raw,{expectedSender}={}){
 const bytes=copy(raw),{parsed,groups}=headers(bytes),from=singleMailEnvelopeFrom(parsed);
 if(typeof expectedSender!=='string'||from.status!=='single'||from.address!==expectedSender||expectedSender!==expectedSender.toLowerCase())fail();
 if(parsed.headerFields.some(field=>['bcc','resent-bcc'].includes(field.name)))fail();
 const content=[],outer=[];
 parsed.headerFields.forEach((field,index)=>(field.name.startsWith('content-')?content:outer).push(groups[index]));
 if(parsed.headerFields.filter(field=>field.name==='content-type').length!==1||parsed.headerFields.filter(field=>field.name==='mime-version').length!==1||parsed.headerFields.find(field=>field.name==='mime-version').value!=='1.0')fail();
 const outerBytes=Buffer.concat(outer),entity=Buffer.concat([...content,Buffer.from('\r\n'),bytes.subarray(parsed.bodyOffset)]);
 const record={rawSha256:digest(bytes),entitySha256:digest(entity),outerSha256:digest(outerBytes),sender:from.address};
 return Object.freeze({...record,get originalBytes(){return Buffer.from(bytes)},get entityBytes(){return Buffer.from(entity)},
  attachSealedEntity(value,{kind}={}){
   const sealed=copy(value),check=headers(sealed);
   if(!['detached','opaque-signed','encrypted'].includes(kind)||classifySmimeEnvelope(check.parsed).kind!==kind||check.parsed.headerFields.some(field=>!field.name.startsWith('content-')))fail();
   const wire=Buffer.concat([outerBytes,sealed]);
   if(wire.length>limit)fail();
   return Object.freeze({...record,kind,wireSha256:digest(wire),get wireBytes(){return Buffer.from(wire)}});
  }
 });
}
