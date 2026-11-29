// Isolated manual verification adapter. Not exposed to general mail-read APIs.
import {createSmimeVerifier} from './SmimeVerify.mjs';
export function createSmimeConfiguredVerifier({store,verifier=createSmimeVerifier(),envelopeTools=null}={}){
 const failure=code=>Object.assign(new Error('Die Zertifikatsfreigabe oder Konfiguration wurde geändert. Starten Sie die Prüfung erneut.'),{code});
 if(typeof store?.read!=='function'||typeof verifier?.verify!=='function'||envelopeTools!==null&&!['scanMailMimeEnvelope','singleMailEnvelopeFrom'].every(key=>typeof envelopeTools[key]==='function'))throw failure('configuration');
 const revision=snapshot=>snapshot.revision===null?'unconfigured':snapshot.revision;
 return Object.freeze({async verify({message,expectedSender,trustRevision,signal}={}){
  signal?.throwIfAborted();if(!(message instanceof Uint8Array)||!message.length||message.length>20_000_000||typeof expectedSender!=='string'||!(trustRevision==='unconfigured'||typeof trustRevision==='string'&&/^[a-f0-9]{64}$/.test(trustRevision)))throw failure('input');
  const bytes=new Uint8Array(message),sender=expectedSender,before=await store.read();signal?.throwIfAborted();if(revision(before)!==trustRevision)throw failure('trust-revision');
  let original=null;if(envelopeTools){try{original=envelopeTools.singleMailEnvelopeFrom(envelopeTools.scanMailMimeEnvelope(bytes))}catch{original={status:'unsupported',address:null}}if(!original||!['single','missing','ambiguous','unsupported'].includes(original.status)||(original.status==='single'?(typeof original.address!=='string'||original.address.length>254||original.address!==original.address.toLowerCase()||!/^[-A-Za-z0-9.!#$%&'*+/=?^_`{|}~]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$/.test(original.address)):original.address!==null))throw failure('envelope')}
  const result=await verifier.verify({message:bytes,expectedSender:sender,trustAnchorsPem:before.anchors.length?before.anchors.join('\n'):null,signal});signal?.throwIfAborted();
  const after=await store.read();signal?.throwIfAborted();if(revision(after)!==trustRevision)throw failure('trust-revision');
  // Final UI publication must still validate current trust/source context. These
  // checks do not claim an atomic lock over a later browser/native display.
  return {...result,trustRevision,...(original?{originalClaimedSender:original.address,originalFromStatus:original.status,signerMatchesOriginalFrom:result.integrity==='verified'&&original.status==='single'&&Array.isArray(result.signerEmails)&&result.signerEmails.includes(original.address),displaySenderMatchesOriginalFrom:original.status==='single'&&sender.toLowerCase()===original.address}:{})};
 }});
}
