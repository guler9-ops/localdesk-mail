// Structural classification only: authentication happens in the native SCM2
// worker. Never publish plaintext or claim integrity from this DER scanner.
const fail=()=>{throw Object.assign(Error('Dieses Original benötigt ein hier unterstütztes S/MIME-Profil mit authentifizierter AES-GCM-Verschlüsselung. Es wurde nichts entschlüsselt.'),{code:'protection-mime'})};
const oid={auth:'2a864886f70d0109100117',data:'2a864886f70d010701',aes128:'608648016503040106',aes256:'60864801650304012e'};
function item(bytes,offset=0){
 if(offset+2>bytes.length)fail();const start=offset,tag=bytes[offset++];if((tag&31)===31)fail();let length=bytes[offset++];
 if(length>=128){const count=length&127;if(count<1||count>4||offset+count>bytes.length||bytes[offset]===0)fail();length=0;for(let n=0;n<count;n++)length=length*256+bytes[offset++];if(length<128)fail()}
 if(length>24*1024*1024||length>bytes.length-offset)fail();return {tag,bytes:bytes.subarray(offset,offset+length),start,end:offset+length};
}
function children(node,tag){if(node.tag!==tag)fail();const output=[];for(let offset=0;offset<node.bytes.length;){if(output.length>=64)fail();const next=item(node.bytes,offset);output.push(next);offset=next.end}return output}
const matches=(node,hex)=>node?.tag===6&&node.bytes.toString('hex')===hex;
export function authEnvelopedProfile(value){
 if(!(value instanceof Uint8Array)||!value.length||value.length>24*1024*1024)fail();const bytes=Buffer.from(value),top=item(bytes);if(top.end!==bytes.length)fail();
 const outer=children(top,48);if(outer.length!==2||!matches(outer[0],oid.auth))fail();const explicit=children(outer[1],160);if(explicit.length!==1)fail();
 const body=children(explicit[0],48);if(body.length!==4||body[0].tag!==2||body[0].bytes.toString('hex')!=='00'||body[1].tag!==49||!body[1].bytes.length||body[3].tag!==4||body[3].bytes.length!==16)fail();
 const content=children(body[2],48);if(content.length!==3||!matches(content[0],oid.data)||content[2].tag!==128||!content[2].bytes.length)fail();
 const algorithm=children(content[1],48);if(algorithm.length!==2)fail();const profile=matches(algorithm[0],oid.aes128)?'aes-128-gcm':matches(algorithm[0],oid.aes256)?'aes-256-gcm':null;if(!profile)fail();
 const parameters=children(algorithm[1],48);if(parameters.length!==2||parameters[0].tag!==4||parameters[0].bytes.length!==12||parameters[1].tag!==2||parameters[1].bytes.toString('hex')!=='10')fail();return profile;
}
export function createSmimeProtectionMimeTools({scanMailMimeEnvelope,classifySmimeEnvelope}={}){
 if(typeof scanMailMimeEnvelope!=='function'||typeof classifySmimeEnvelope!=='function')throw TypeError('Actual MIME tools required');
 return Object.freeze({
  extractOriginal(value){
   if(!(value instanceof Uint8Array)||!value.length||value.length>20_000_000)fail();const original=Buffer.from(value),parsed=scanMailMimeEnvelope(original);if(classifySmimeEnvelope(parsed).kind!=='encrypted')fail();
   const transfers=parsed.headerFields.filter(field=>field.name==='content-transfer-encoding');if(transfers.length!==1)fail();let cms;
   if(transfers[0].value.toLowerCase()==='base64'){
    const body=original.subarray(parsed.bodyOffset);if(body.some(byte=>byte>127))fail();const text=body.toString('ascii').replace(/[\r\n\t ]/g,'');if(!text.length||text.length%4||!/^[A-Za-z0-9+/]*={0,2}$/.test(text))fail();cms=Buffer.from(text,'base64');if(cms.toString('base64')!==text)fail();
   }else if(transfers[0].value.toLowerCase()==='binary')cms=Buffer.from(original.subarray(parsed.bodyOffset));else fail();
   const profile=authEnvelopedProfile(cms);return Object.freeze({profile,get cmsDER(){return Buffer.from(cms)}});
  },
  encryptedEntity(cms){const profile=authEnvelopedProfile(cms);if(profile!=='aes-256-gcm')fail();const text=Buffer.from(cms).toString('base64').match(/.{1,76}/g).join('\r\n');return Buffer.from('Content-Type: application/pkcs7-mime; smime-type=authenveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\n'+text+'\r\n')}
 });
}
