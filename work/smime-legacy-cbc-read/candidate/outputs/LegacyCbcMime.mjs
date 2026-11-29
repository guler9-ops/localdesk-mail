// Structural selection only; never a confidentiality/integrity/identity proof.
// Actual GCM is routed only to the frozen GCM verifier, never retried as CBC.
const failure=()=>{throw Object.assign(Error('Dieses historische Verschlüsselungsformat wird hier nicht unterstützt. Es wurde kein Inhalt freigegeben.'),{code:'legacy-mime'})};
const oid={data:'2a864886f70d010701',auth:'2a864886f70d0109100117',enveloped:'2a864886f70d010703',aes128:'608648016503040102',aes256:'60864801650304012a'};
function item(bytes,at=0){if(at+2>bytes.length)failure();const start=at,tag=bytes[at++];if((tag&31)===31)failure();let length=bytes[at++];if(length>=128){const count=length&127;if(!count||count>4||at+count>bytes.length||bytes[at]===0)failure();length=0;for(let i=0;i<count;i++)length=length*256+bytes[at++];if(length<128)failure()}if(length>24*1024*1024||length>bytes.length-at)failure();return {tag,start,end:at+length,bytes:bytes.subarray(at,at+length)}}
function children(node,tag){if(node.tag!==tag)failure();const out=[];for(let at=0;at<node.bytes.length;){if(out.length>=64)failure();const next=item(node.bytes,at);out.push(next);at=next.end}return out}
const matches=(node,hex)=>node?.tag===6&&node.bytes.toString('hex')===hex;
export function legacyCbcProfile(value){
 if(!(value instanceof Uint8Array)||!value.length||value.length>24*1024*1024)failure();const bytes=Buffer.from(value),top=item(bytes);if(top.end!==bytes.length)failure();
 const outer=children(top,48);if(outer.length!==2||!matches(outer[0],oid.enveloped))failure();const explicit=children(outer[1],160);if(explicit.length!==1)failure();const body=children(explicit[0],48);
 if(body.length!==3||body[0].tag!==2||!['00','02'].includes(body[0].bytes.toString('hex'))||body[1].tag!==49||!body[1].bytes.length)failure();
 const eci=children(body[2],48);if(eci.length!==3||!matches(eci[0],oid.data)||eci[2].tag!==128||!eci[2].bytes.length||eci[2].bytes.length%16)failure();const algorithm=children(eci[1],48);
 if(algorithm.length!==2||algorithm[1].tag!==4||algorithm[1].bytes.length!==16)failure();const profile=matches(algorithm[0],oid.aes128)?'aes-128-cbc':matches(algorithm[0],oid.aes256)?'aes-256-cbc':null;if(!profile)failure();return profile;
}
export function classifyProtectionOriginal(value,{scanMailMimeEnvelope,classifySmimeEnvelope,gcm}={}){
 if(!(value instanceof Uint8Array)||!value.length||value.length>20_000_000)failure();const original=Buffer.from(value),parsed=scanMailMimeEnvelope(original);if(classifySmimeEnvelope(parsed).kind!=='encrypted')failure();
 const fields=parsed.headerFields.filter(row=>row.name==='content-transfer-encoding');if(fields.length!==1)failure();let cms;
 if(fields[0].value.toLowerCase()==='base64'){const raw=original.subarray(parsed.bodyOffset);if(raw.some(byte=>byte>127))failure();const text=raw.toString('ascii').replace(/[\r\n\t ]/g,'');if(!text.length||text.length%4||!/^[A-Za-z0-9+/]*={0,2}$/.test(text))failure();cms=Buffer.from(text,'base64');if(cms.toString('base64')!==text)failure()}
 else if(fields[0].value.toLowerCase()==='binary')cms=Buffer.from(original.subarray(parsed.bodyOffset));else failure();
 const top=item(cms);if(top.end!==cms.length)failure();const outer=children(top,48);if(outer.length!==2)failure();
 if(matches(outer[0],oid.auth))return gcm.extractOriginal(value);
 if(!matches(outer[0],oid.enveloped))failure();const profile=legacyCbcProfile(cms);return Object.freeze({profile,legacyReadOnly:true,get cmsDER(){return Buffer.from(cms)}});
}
