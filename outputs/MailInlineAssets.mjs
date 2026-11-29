// Optional, closed local-inline-image profile. Ordinary attachment-only messages
// retain their existing validation/serialization paths. No filesystem or HTTP.
const cidPattern=/^ol-inline-[a-f0-9]{32}@outlook-local\.invalid$/;
const fail=message=>Object.assign(new Error(message||'Die eingebetteten Bilder passen nicht zum Nachrichtentext.'),{code:'inline-image',mailSendRejected:true});
const own=(v,k)=>Object.prototype.hasOwnProperty.call(v,k);
const decodeAttribute=value=>value.replace(/&#(x[0-9a-f]+|[0-9]+);?|&(colon|Tab|NewLine|amp|quot|apos|lt|gt);/gi,(all,n,named)=>{if(n){const x=n[0].toLowerCase()==='x'?parseInt(n.slice(1),16):Number(n);return x>0&&x<=0x10ffff?String.fromCodePoint(x):'\ufffd'}return({colon:':',tab:'\t',newline:'\n',amp:'&',quot:'"',apos:"'",lt:'<',gt:'>'})[named.toLowerCase()]});
export function validateInlineMailAssets(html,files){
 if(typeof html!=='string'||!Array.isArray(files))throw fail();
 const inline=files.filter(f=>own(f,'cid')||own(f,'disposition'));
 const tags=html.match(/<img\b[^>]*>/gi)||[];
 const usesCid=tags.some(tag=>{const src=tag.match(/\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);return src&&/^cid:/i.test(decodeAttribute(src[1]??src[2]??src[3]).replace(/[\x00-\x20]/g,''))});
 if(!inline.length){if(usesCid)throw fail('Für ein Bild im Nachrichtentext fehlen die zugehörigen lokalen Bilddaten.');return {inlineIds:[]};}
 if(!html||files.length>30||inline.length>30)throw fail();
 let total=0;const ids=new Set();
 for(const f of files){
  if(typeof f.content!=='string'||!/^[A-Za-z0-9+/]*={0,2}$/.test(f.content))throw fail();
  const bytes=Buffer.from(f.content,'base64');if(bytes.toString('base64')!==f.content||(total+=bytes.length)>2_000_000)throw fail('Anlagen und eingebettete Bilder dürfen zusammen höchstens 2 MB groß sein.');
  if(!own(f,'cid')&&!own(f,'disposition'))continue;
  if(f.disposition!=='inline'||typeof f.cid!=='string'||!cidPattern.test(f.cid)||ids.has(f.cid))throw fail();ids.add(f.cid);
  const png=f.type==='image/png'&&bytes.length>=8&&bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]));
  const jpeg=f.type==='image/jpeg'&&bytes.length>=5&&bytes[0]===255&&bytes[1]===216&&bytes[2]===255&&bytes[bytes.length-2]===255&&bytes[bytes.length-1]===217;
  if(!png&&!jpeg)throw fail('Als eingebettete Bilder sind nur lokale PNG- oder JPEG-Dateien mit passenden Bilddaten erlaubt.');
 }
 if((html.match(/<img\b/gi)||[]).length!==tags.length)throw fail();
 const seen=new Set();
 for(const tag of tags){
  let rest=tag.replace(/^<img\b/i,'').replace(/\/?\s*>$/,'');const attrs=new Map();
  while(rest.trim()){
   const m=rest.match(/^\s+([a-z][a-z0-9-]*)\s*=\s*(?:"([^"<>]*)"|'([^'<>]*)')/i);if(!m)throw fail();
   const key=m[1].toLowerCase(),value=m[2]??m[3];if(!['src','alt','width','height'].includes(key)||attrs.has(key)||/[\x00-\x1f\x7f]/.test(value))throw fail();attrs.set(key,value);rest=rest.slice(m[0].length);
  }
  const src=attrs.get('src');if(!src?.startsWith('cid:'))throw fail();const cid=src.slice(4);if(!ids.has(cid)||seen.has(cid))throw fail();seen.add(cid);
  const alt=decodeAttribute(attrs.get('alt')||'');if(alt.length>500||/[\x00-\x1f\x7f]/.test(alt))throw fail();
  for(const key of ['width','height'])if(attrs.has(key)&&(!/^[1-9]\d{0,3}$/.test(attrs.get(key))||Number(attrs.get(key))>4096))throw fail();
 }
 if(seen.size!==ids.size)throw fail('Ein eingebettetes Bild fehlt im Nachrichtentext oder verweist auf andere Bilddaten.');
 return {inlineIds:[...ids]};
}
