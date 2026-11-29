// Isolated adapter to the canonical exact-original loader; no UI/API activation.
export function createSmimeArchiveBinding({selectedMessage,loadExactOriginal,validOriginalRef}={}){
 const fail=code=>Object.assign(new Error('Das gespeicherte Original oder die ausgewählte Nachricht wurde geändert.'),{code});
 if(![selectedMessage,loadExactOriginal,validOriginalRef].every(fn=>typeof fn==='function'))throw fail('configuration');
 const valid=ref=>{const result=validOriginalRef(ref);if(result!==true){result?.catch?.(()=>{});return false}return true};
 const stamp=ref=>JSON.stringify([ref.version,ref.digest,ref.size,ref.provenance]);
 function selection(){
  const message=selectedMessage();
  if(!message||typeof message!=='object'||typeof message.id!=='string'||!message.id||!valid(message.originalRef)||typeof message.email!=='string')throw fail('selection');
  const claimedSender=message.email.toLowerCase();
  return {handle:message,source:{kind:'archive',messageId:message.id,originalDigest:message.originalRef.digest,revision:stamp(message.originalRef),claimedSender}};
 }
 return Object.freeze({selection,async readOriginal(source,signal){
  signal?.throwIfAborted();const before=selection();
  if(JSON.stringify(before.source)!==JSON.stringify(source))throw fail('source');
  const result=await loadExactOriginal(before.handle);signal?.throwIfAborted();const after=selection();
  if(after.handle!==before.handle||JSON.stringify(after.source)!==JSON.stringify(source))throw fail('source');
  if(result?.exact!==true||!valid(result.originalRef)||stamp(result.originalRef)!==source.revision||!(result.bytes instanceof Uint8Array)||result.bytes.length!==result.originalRef.size)throw fail('original');
  // Projection equality is deliberately irrelevant: verification covers the archived
  // MIME entity and the caller must display its verified content, not edited HTML.
  return {source:{...source},bytes:new Uint8Array(result.bytes)};
 }});
}
