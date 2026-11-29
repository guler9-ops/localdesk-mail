import {contactPhotoDimensions} from './ContactPhotoImage.mjs';
export function createMailMimeEnvelopeTools(){
 const error=()=>new Error('Die ursprünglichen MIME-Kopfzeilen sind ungültig oder hier nicht eindeutig unterstützt.');
 const trim=value=>value.replace(/^[ \t]+|[ \t]+$/g,'');
 const token=/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
 function scanMailMimeEnvelope(bytes){
  if(!(bytes instanceof Uint8Array)||!bytes.length||bytes.length>20_000_000)throw error();
  const headerFields=[];let start=0,lines=0;
  while(start<bytes.length&&start<=256000){
   let end=start;while(end<bytes.length&&bytes[end]!==10&&end-start<=8192)end++;
   if(end===bytes.length||end-start>8192||++lines>1000||end+1>256000)throw error();
   let last=end;if(last>start&&bytes[last-1]===13)last--;
   let line='';for(let i=start;i<last;i++){const byte=bytes[i];if(byte<32&&byte!==9||byte===127)throw error();line+=String.fromCharCode(byte)}
   start=end+1;
   if(!line)return {headerFields,bodyOffset:start};
   if(/^[ \t]/.test(line)){if(!headerFields.length)throw error();headerFields[headerFields.length-1].value+=' '+trim(line);continue}
   const colon=line.indexOf(':');if(colon<1||!token.test(line.slice(0,colon)))throw error();
   headerFields.push({name:line.slice(0,colon).toLowerCase(),value:trim(line.slice(colon+1))});
  }
  throw error();
 }
 function contentType(value){
  if(typeof value!=='string'||value.length>8192)return null;
  const start=value.match(/^([!#$%&'*+.^_`|~0-9A-Za-z-]+)\/([!#$%&'*+.^_`|~0-9A-Za-z-]+)/);if(!start)return null;
  const type=(start[1]+'/'+start[2]).toLowerCase(),parameters=new Map();let offset=start[0].length;
  while(offset<value.length){
   const prefix=value.slice(offset).match(/^[ \t]*;[ \t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]*=[ \t]*/);if(!prefix)return null;offset+=prefix[0].length;const name=prefix[1].toLowerCase();if(parameters.has(name))return null;
   let result='';if(value[offset]==='"'){offset++;let closed=false;while(offset<value.length){let char=value[offset++];if(char==='"'){closed=true;break}if(char==='\\'){if(offset>=value.length)return null;char=value[offset++]}if(char.charCodeAt(0)<32||char.charCodeAt(0)>126)return null;result+=char}if(!closed)return null;
   }else{const match=value.slice(offset).match(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+/);if(!match)return null;result=match[0];offset+=result.length}
   parameters.set(name,result);const spaces=value.slice(offset).match(/^[ \t]*/)[0];offset+=spaces.length;
  }
  return {type,parameters};
 }
 function classifySmimeEnvelope(envelope){
  const values=envelope?.headerFields?.filter(field=>field.name==='content-type')||[];if(values.length>1)return {kind:'ambiguous',reason:'multiple-content-types'};if(!values.length)return {kind:'other',reason:'not-smime'};
  const parsed=contentType(values[0].value);if(!parsed)return {kind:'ambiguous',reason:'unsupported-content-type'};
  if(parsed.type==='multipart/signed'){if([...parsed.parameters.keys()].some(key=>!['protocol','boundary','micalg'].includes(key)))return {kind:'ambiguous',reason:'unsupported-signature-parameters'};const protocol=parsed.parameters.get('protocol')?.toLowerCase();if(!protocol||!parsed.parameters.get('boundary'))return {kind:'ambiguous',reason:'missing-signature-parameters'};return ['application/pkcs7-signature','application/x-pkcs7-signature'].includes(protocol)?{kind:'detached',reason:null}:{kind:'other',reason:'other-signature-protocol'}}
  if(['application/pkcs7-mime','application/x-pkcs7-mime'].includes(parsed.type)){if([...parsed.parameters.keys()].some(key=>!['smime-type','name','charset'].includes(key)))return {kind:'ambiguous',reason:'unsupported-smime-parameters'};const mode=parsed.parameters.get('smime-type')?.toLowerCase();if(mode==='signed-data')return {kind:'opaque-signed',reason:null};if(['enveloped-data','authenveloped-data'].includes(mode))return {kind:'encrypted',reason:'decryption-not-supported'};return {kind:'ambiguous',reason:'unsupported-smime-type'}}
  return {kind:'other',reason:'not-smime'};
 }
 function singleMailEnvelopeFrom(envelope){
  const values=envelope?.headerFields?.filter(field=>field.name==='from')||[];if(!values.length)return {status:'missing',address:null};if(values.length!==1)return {status:'ambiguous',address:null};
  const value=values[0].value;if(typeof value!=='string'||value.length>2048||/[^\x20-\x7e]/.test(value))return {status:'unsupported',address:null};
  let address=value;const angle=value.match(/^(.*?)<([^<>]+)>$/);
  if(angle){const display=trim(angle[1]);if(display&&!/^(?:[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~.]+(?:[ \t]+[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~.]+)*|"(?:[^"\\\x00-\x1f]|\\[\x20-\x7e])*")$/.test(display))return {status:'unsupported',address:null};address=angle[2]}
  const match=address.match(/^([A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+(?:\.[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+)*)@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$/);
  if(!match||address.length>254||match[1].length>64)return {status:'unsupported',address:null};return {status:'single',address:address.toLowerCase()};
 }
 return Object.freeze({scanMailMimeEnvelope,classifySmimeEnvelope,singleMailEnvelopeFrom});
}
export const {scanMailMimeEnvelope,classifySmimeEnvelope,singleMailEnvelopeFrom}=createMailMimeEnvelopeTools();

export function createMailInboxImageManifestTools(){
 const error=()=>Object.assign(new Error('Die Bildstruktur des Originals ist nicht eindeutig unterstützt.'),{status:409});
 const omitted=new Set('script style noscript template iframe frame object embed svg math head title form input select textarea button audio video source'.split(' ')),voidNodes=new Set('area base br col embed hr img input link meta param source track wbr frame'.split(' ')),rawText=new Set('script style title textarea iframe xmp noembed'.split(' '));
 function mailInboxImageURL(value,baseURL){
  if(typeof value!=='string'||value.length>4096||/[\x00-\x20\x7f\\]/.test(value))return null;
  if(value.startsWith('//')&&(!baseURL||baseURL==='thismessage:/'))value='https:'+value;
  try{const url=baseURL?new URL(value,baseURL):new URL(value),host=url.hostname;if(url.protocol!=='https:'||url.username||url.password||url.hash||url.port&&url.port!=='443'||host.length>253||!/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+(?:[a-z]{2,63}|xn--[a-z\d-]{1,58}[a-z\d])$/.test(host)||['localhost','local','internal','invalid','test','example','onion','home.arpa','alt','arpa'].some(suffix=>host===suffix||host.endsWith('.'+suffix)))return null;return url.href}catch{return null}
 }
 function decode(value){let result='';for(let i=0;i<value.length;){if(value[i]!=='&'){result+=value[i++];continue}const match=/^&(?:#(x[0-9a-f]+|\d+)|(amp|quot|apos|lt|gt));/i.exec(value.slice(i));if(!match){if(/^&(?:#|[a-z][a-z0-9]*;)/i.test(value.slice(i)))return null;result+='&';i++;continue}if(match[2])result+=({amp:'&',quot:'"',apos:"'",lt:'<',gt:'>'})[match[2].toLowerCase()];else{const number=match[1],cp=number[0].toLowerCase()==='x'?parseInt(number.slice(1),16):Number(number);if(cp<1||cp>0x10ffff||cp>=0xd800&&cp<=0xdfff)return null;result+=String.fromCodePoint(cp)}i+=match[0].length}return result}
 // A passive mail view selects one declared candidate; it never installs a live srcset.
 // Keep an existing src unchanged. For srcset-only images use 1x and the declared
 // pixel width (otherwise 1024 CSS pixels), identically in browser and proxy.
 function srcsetSource(value,widthValue){
  if(typeof value!=='string'||value.length>65536)return null;
  const space=c=>c!==undefined&&/[\t\n\f\r ]/.test(c),candidates=[];let p=0,count=0;
  while(p<value.length){
   while(p<value.length&&(space(value[p])||value[p]===','))p++;
   if(p===value.length)break;if(++count>100)return null;
   const start=p;while(p<value.length&&!space(value[p]))p++;let url=value.slice(start,p),descriptors=[];
   if(url.endsWith(','))url=url.replace(/,+$/,'');
   else{
    let descriptor='',state='descriptor';
    while(true){const c=value[p];
     if(state==='parens'){if(c===undefined){if(descriptor)descriptors.push(descriptor);break}descriptor+=c;p++;if(c===')')state='descriptor';continue}
     if(c===undefined||c===','){if(descriptor)descriptors.push(descriptor);if(c===',')p++;break}
     if(space(c)){if(descriptor){descriptors.push(descriptor);descriptor=''}p++;continue}
     descriptor+=c;p++;if(c==='(')state='parens';
    }
   }
   let width=null,density=null,height=null,valid=!!url;
   for(const descriptor of descriptors){
    if(/^\d+w$/.test(descriptor)){const n=Number(descriptor.slice(0,-1));if(width!==null||density!==null||!Number.isSafeInteger(n)||n===0)valid=false;else width=n}
    else if(/^-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?x$/.test(descriptor)){const n=Number(descriptor.slice(0,-1));if(width!==null||density!==null||height!==null||!Number.isFinite(n)||n<0)valid=false;else density=n}
    else if(/^\d+h$/.test(descriptor)){const n=Number(descriptor.slice(0,-1));if(height!==null||density!==null||!Number.isSafeInteger(n)||n===0)valid=false;else height=n}
    else valid=false;
   }
   if(height!==null&&width===null)valid=false;
   if(valid)candidates.push({url,width,density});
  }
  const declared=/^[1-9]\d{0,5}$/.test(widthValue||'')?Number(widthValue):1024,seen=new Set(),ranked=[];
  for(const candidate of candidates){const density=candidate.density??(candidate.width===null?1:candidate.width/declared);if(density<=0||seen.has(density))continue;seen.add(density);ranked.push({...candidate,density})}
  ranked.sort((a,b)=>a.density-b.density);return(ranked.find(candidate=>candidate.density>=1)||ranked.at(-1))?.url??null;
 }
 function backgroundDeclarations(value){
  if(typeof value!=='string'||value.length>8192||/[\\\x00-\x08\x0b\x0e-\x1f\x7f]/.test(value)||/\/\*/.test(value))return null;
  const parts=[];let start=0,quote='',depth=0;
  for(let p=0;p<=value.length;p++){
   const c=value[p];if(quote){if(c===quote)quote='';if(c===undefined)return null;continue}
   if(c==='"'||c==="'"){quote=c;continue}if(c==='('){if(++depth>1)return null;continue}if(c===')'){if(--depth<0)return null;continue}
   if(c===undefined||c===';'&&depth===0){const raw=value.slice(start,p).trim();start=p+1;if(!raw)continue;const m=/^((?:--[a-z0-9_-]+|-[a-z][a-z0-9-]*|[a-z][a-z0-9-]*))\s*:\s*(.*?)\s*$/i.exec(raw);if(!m)return null;parts.push([m[1].toLowerCase(),m[2]]);if(parts.length>100)return null}
  }
  return depth===0?parts:null;
 }
 function backgroundTokens(value){
  if(typeof value!=='string'||!value.trim()||value.length>8192||/[\\\x00-\x08\x0b\x0e-\x1f\x7f]/.test(value)||/\/\*/.test(value))return null;
  const layers=[[]];let p=0,urls=0,count=0;
  while(p<value.length){
   if(/\s/.test(value[p])){p++;continue}if(value[p]===','){if(!layers.at(-1).length||layers.length===2)return null;layers.push([]);count=0;p++;continue}
   if(/^url\(/i.test(value.slice(p))){
    p+=4;while(/\s/.test(value[p]||'')&&p<value.length)p++;let source='';const quote=value[p]==='"'||value[p]==="'"?value[p++]:'';
    if(quote){const start=p;while(p<value.length&&value[p]!==quote)p++;if(p===value.length)return null;source=value.slice(start,p++);while(/\s/.test(value[p]||'')&&p<value.length)p++;if(value[p++]!==')')return null}
    else{const start=p;while(p<value.length&&value[p]!==')')p++;if(p===value.length)return null;source=value.slice(start,p++).trim();if(/[\s"'()]/.test(source))return null}
    if(!source||source.length>4096||++urls>2)return null;layers.at(-1).push({url:source});continue;
   }
   if(value[p]==='/'){if(++count>64)return null;layers.at(-1).push('/');p++;continue}
   const start=p;while(p<value.length&&!/[\s,/()"']/.test(value[p]))p++;if(start===p||p-start>64||++count>64)return null;layers.at(-1).push(value.slice(start,p).toLowerCase());
  }
  return layers.at(-1).length?layers:null;
 }
 function backgroundScalar(value,kind){
  if(typeof value!=='string')return null;const m=/^(-?(?:0|[1-9]\d{0,3})(?:\.\d{1,3})?)(px|%)?$/.exec(value);if(!m)return null;const n=Number(m[1]),unit=m[2]||(n===0?'px':'');if(!unit||!Number.isFinite(n))return null;
  const limit=unit==='%'?100:4096;if(Math.abs(n)>limit||kind==='size'&&n<0)return null;return String(n===0?0:n)+unit;
 }
 function backgroundPosition(tokens){
  if(!Array.isArray(tokens)||tokens.length<1||tokens.length>2||tokens.some(v=>typeof v!=='string'))return null;
  const words=new Set(['left','right','top','bottom','center']),values=tokens.map(v=>words.has(v)?v:backgroundScalar(v,'position'));if(values.some(v=>v===null))return null;
  if(values.length===2){const [a,b]=values,ah=['left','right'].includes(a),av=['top','bottom'].includes(a),bh=['left','right'].includes(b),bv=['top','bottom'].includes(b);if(ah&&bh||av&&bv||av&&!words.has(b)||!words.has(a)&&bh)return null}
  return values.join(' ');
 }
 function backgroundSize(tokens){
  if(!Array.isArray(tokens)||tokens.length<1||tokens.length>2||tokens.some(v=>typeof v!=='string'))return null;if(tokens.length===1&&['auto','cover','contain'].includes(tokens[0]))return tokens[0];
  const values=tokens.map(v=>v==='auto'?'auto':backgroundScalar(v,'size'));return values.some(v=>v===null)?null:values.join(' ');
 }
 function backgroundRepeat(tokens){
  if(tokens.length===1&&['repeat','no-repeat','repeat-x','repeat-y'].includes(tokens[0]))return tokens[0];if(tokens.length!==2||tokens.some(v=>!['repeat','no-repeat'].includes(v)))return null;
  return tokens[0]===tokens[1]?tokens[0]:tokens[0]==='repeat'?'repeat-x':'repeat-y';
 }
 function backgroundColor(value){
  if(typeof value!=='string')return null;if(/^#[a-f\d]{3}$/i.test(value))return '#'+[...value.slice(1).toLowerCase()].map(c=>c+c).join('');if(/^#[a-f\d]{6}$/i.test(value))return value.toLowerCase();return value==='white'?'#ffffff':value==='black'?'#000000':value==='transparent'?'transparent':null;
 }
 function mailInboxBackgroundStyle(value){
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!['width','height','repeat','position','size','color'].includes(k)))throw error();const out={};
  for(const key of ['width','height'])if(Object.hasOwn(value,key)){if(!Number.isSafeInteger(value[key])||value[key]<1||value[key]>4096)throw error();out[key]=value[key]}
  for(const [key,parse]of [['repeat',backgroundRepeat],['position',backgroundPosition],['size',backgroundSize]])if(Object.hasOwn(value,key)){if(typeof value[key]!=='string')throw error();const parsed=parse(value[key].trim().toLowerCase().split(/\s+/));if(parsed===null)throw error();out[key]=parsed}
  if(Object.hasOwn(value,'color')){const parsed=backgroundColor(value.color);if(parsed===null)throw error();out.color=parsed}return Object.freeze(out);
 }
 function backgroundShorthand(value){
  const layers=backgroundTokens(value);if(!layers)return null;const result=[];let color='transparent';
  const isPosition=token=>typeof token==='string'&&(['left','right','top','bottom','center'].includes(token)||backgroundScalar(token,'position')!==null),isSize=token=>typeof token==='string'&&(['auto','cover','contain'].includes(token)||backgroundScalar(token,'size')!==null),isRepeat=token=>typeof token==='string'&&['repeat','no-repeat','repeat-x','repeat-y'].includes(token);
  for(let index=0;index<layers.length;index++){
   let source=null,none=false,ownColor=false,position=null,size='auto',repeat=null;const tokens=layers[index];
   for(let p=0;p<tokens.length;){
    const token=tokens[p];
    if(typeof token==='object'){if(source!==null||none)return null;source=token.url;p++;continue}
    const paint=backgroundColor(token);if(paint!==null){if(ownColor||index!==layers.length-1)return null;ownColor=true;color=paint;p++;continue}
    if(token==='none'){if(source!==null||none)return null;none=true;p++;continue}
    if(isRepeat(token)){if(repeat!==null)return null;const values=[token];p++;if(isRepeat(tokens[p]))values.push(tokens[p++]);repeat=backgroundRepeat(values);if(repeat===null)return null;continue}
    if(isPosition(token)){
     if(position!==null)return null;const values=[token];p++;if(isPosition(tokens[p]))values.push(tokens[p++]);position=backgroundPosition(values);if(position===null)return null;
     if(tokens[p]==='/'){p++;const sizes=[];while(sizes.length<2&&isSize(tokens[p]))sizes.push(tokens[p++]);size=backgroundSize(sizes);if(size===null)return null}continue;
    }
    return null;
   }
   if(layers.length>1&&source===null)return null;if(source===null&&!none&&!ownColor&&position===null&&repeat===null)return null;result.push({source,position:position||'0% 0%',size,repeat:repeat||'repeat'});
  }
  return {layers:result,color};
 }
 function backgroundSource(name,attrs){
  if(!['table','td','th'].includes(name))return null;
  const style=attrs.has('style')?decode(attrs.get('style')):'',declarations=style===null?null:backgroundDeclarations(style);if(!declarations)return null;
  let sources=attrs.has('background')?[decode(attrs.get('background'))]:[],repeat=[],position=[],size=[],color=null;
  for(const [key,value]of declarations){
   if(key==='background'){
    const parsed=backgroundShorthand(value);if(!parsed)return null;sources=parsed.layers.map(layer=>layer.source);repeat=parsed.layers.map(layer=>layer.repeat);position=parsed.layers.map(layer=>layer.position);size=parsed.layers.map(layer=>layer.size);color=parsed.color;
   }else if(key==='background-image'){
    const parsed=backgroundTokens(value);if(!parsed||parsed.some(layer=>layer.length!==1))return null;if(parsed.length===1&&parsed[0][0]==='none')sources=[];else{if(parsed.some(layer=>typeof layer[0]!=='object'))return null;sources=parsed.map(layer=>layer[0].url)}
   }else if(['background-repeat','background-position','background-size'].includes(key)){
    const parsed=backgroundTokens(value);if(!parsed)continue;const method=key==='background-repeat'?backgroundRepeat:key==='background-position'?backgroundPosition:backgroundSize,values=parsed.map(method);if(values.some(v=>v===null))continue;if(key==='background-repeat')repeat=values;else if(key==='background-position')position=values;else size=values;
   }else if(key==='background-color'){const parsed=backgroundColor(value.toLowerCase());if(parsed!==null)color=parsed}
  }
  if(!sources.length||sources.length===1&&sources[0]===null)return null;if(sources.length>2||sources.some(src=>typeof src!=='string'||!src||src.length>4096))return null;
  const sourceAllowed=src=>/^(?:https:|cid:)/i.test(src)||src.startsWith('//');if(sources.length===1&&!sourceAllowed(sources[0]))return null;
  const escape=value=>String(value).replaceAll('&','&amp;').replaceAll('"','&quot;').replaceAll('<','&lt;').replaceAll('>','&gt;');let opening='<'+name;
  for(const key of ['rowspan','colspan','align'])if(attrs.has(key)){const value=decode(attrs.get(key));if(value!==null)opening+=' '+key+'="'+escape(value)+'"'}
  const retained=new Set(['text-align','font-size','text-decoration','text-decoration-line','border-collapse','border','padding','vertical-align','color','font-weight']),safe=declarations.filter(([key,value])=>retained.has(key)&&!/[(){}<>@]/.test(value));if(color!==null)safe.push(['background-color',color]);if(safe.length)opening+=' style="'+escape(safe.map(([key,value])=>key+':'+value).join(';'))+'"';opening+='>';
  const one=key=>{const values=declarations.filter(([k])=>k===key);return values.length===1?values[0][1]:null},dimension=key=>{const raw=declarations.some(([k])=>k===key)?one(key):attrs.has(key)?decode(attrs.get(key)):null,match=/^([1-9]\d{0,3})(?:px)?$/i.exec(raw||'');return match&&Number(match[1])<=4096?Number(match[1]):null};
  return sources.map((src,index)=>({src,background:true,tag:name,opening,backgroundStyle:mailInboxBackgroundStyle({...(dimension('width')?{width:dimension('width')}:{}),...(dimension('height')?{height:dimension('height')}:{}),...(repeat.length?{repeat:repeat[index%repeat.length]}:{}),...(position.length?{position:position[index%position.length]}:{}),...(size.length?{size:size[index%size.length]}:{}),...(color!==null?{color}:{})}),...(sources.length===2?{backgroundLayer:index,backgroundLayers:2}:{}),...(!sourceAllowed(src)?{unsupported:'background-source-protocol'}:{})}));
 }
 function vmlRasterComment(html,start,end,previousToken){
  // A narrow passive raster substitute, never a VML/conditional-code interpreter.
  const comment=html.slice(start,end);if(comment.length>8192)return null;
  const block=/^<!--\[if (?:mso|gte mso 9)\]>([\s\S]*)<!\[endif\]-->$/i.exec(comment);if(!block||/[<>]!--|<!\[|\[endif\]/i.test(block[1]))return null;
  // A visible adjacent branch wins even when its resource cannot be decoded.
  // Do not deduplicate by URL: repeated ordinary images may be intentional.
  const space=value=>value!==undefined&&/\s/.test(value);
  let following=end;while(following<html.length&&space(html[following]))following++;
  let preceding=start;while(preceding>0&&space(html[preceding-1]))preceding--;
  if(/^(?:<!--|<!\[if\b|<img\b)/i.test(html.slice(following,following+16))||previousToken&&previousToken.end===preceding&&['img','comment'].includes(previousToken.kind))return null;
  function attrs(text,allowed){
   if(text.length>2048)return null;const values=new Map();let rest=text;
   while(rest.trim()){
    const a=/^\s+([a-z][a-z0-9:-]*)\s*=\s*(?:"([^"<>]*)"|'([^'<>]*)')/i.exec(rest);if(!a||values.size>=8)return null;
    const name=a[1].toLowerCase(),value=decode(a[2]??a[3]);if(!allowed.includes(name)||values.has(name)||value===null)return null;values.set(name,value);rest=rest.slice(a[0].length);
   }return values;
  }
  const rect=/^\s*<v:rect\b([^<>]*)>\s*<v:(fill|imagedata)\b([^<>]*?)\s*\/>\s*<\/v:rect\s*>\s*$/i.exec(block[1]);if(!rect)return null;
  const parent=attrs(rect[1],['xmlns:v','style','fill','stroke']),child=attrs(rect[3],rect[2].toLowerCase()==='fill'?['src','type']:['src']);
  if(!parent||!child||parent.get('xmlns:v')!=='urn:schemas-microsoft-com:vml'||!parent.has('style')||parent.has('fill')&&!/^(?:true|t)$/i.test(parent.get('fill'))||parent.has('stroke')&&!/^(?:false|f)$/i.test(parent.get('stroke'))||rect[2].toLowerCase()==='fill'&&child.get('type')!=='frame')return null;
  const dimensions=new Map();for(const declaration of parent.get('style').split(';')){
   if(!declaration.trim())continue;const match=/^\s*(width|height)\s*:\s*([1-9]\d{0,3})px\s*$/i.exec(declaration);if(!match||dimensions.has(match[1].toLowerCase())||Number(match[2])>4096)return null;dimensions.set(match[1].toLowerCase(),Number(match[2]));
  }
  if(dimensions.size!==2)return null;const src=child.get('src');if(typeof src!=='string'||src.length>4096||/[\x00-\x20\x7f\\<>"']/.test(src)||!(/^(?:cid:|https:)/i.test(src)||src.startsWith('//')))return null;
  return{start,end,src,alt:'Signaturbild',unsupported:null,vml:true,width:dimensions.get('width'),height:dimensions.get('height')};
 }
 function mailInboxImageManifest(html){
  if(typeof html!=='string'||new TextEncoder().encode(html).length>2_000_000)throw error();const images=[],suppressed=[],bases=[];let previousToken=null;
  for(let i=0;i<html.length;){const start=html.indexOf('<',i);if(start<0)break;if(html.startsWith('<!--',start)){const end=html.indexOf('-->',start+4);if(end<0)throw error();i=end+3;const vml=suppressed.length?null:vmlRasterComment(html,start,i,previousToken);previousToken={kind:'comment',end:i};if(vml){if(images.length>=100)throw error();images.push(vml)}continue}
   let end=start+1,quote='';for(;end<html.length;end++){const c=html[end];if(quote){if(c===quote)quote=''}else if(c==='"'||c==="'")quote=c;else if(c==='>')break}if(end===html.length)throw error();i=end+1;
   const tag=html.slice(start+1,end),match=/^(\/)?([a-z][a-z0-9:-]*)(?=\s|\/|$)/i.exec(tag);if(!match)continue;const name=match[2].toLowerCase();previousToken={kind:!match[1]&&name==='img'?'img':'other',end:i};
   if(match[1]){if(suppressed.at(-1)===name)suppressed.pop();continue}
   if(name==='plaintext')break;
   if(rawText.has(name)){const expression=new RegExp('</'+name+'\\s*>','ig');expression.lastIndex=i;const closing=expression.exec(html);if(!closing)break;i=expression.lastIndex;continue}
   if(omitted.has(name)){if(!voidNodes.has(name))suppressed.push(name);continue}const base=name==='base'&&suppressed.every(node=>node==='head');const backgroundContainer=['table','td','th'].includes(name);if((suppressed.length&&!base)||(name!=='img'&&!base&&!backgroundContainer))continue;
   const attrs=new Map();let rest=tag.slice(match[0].length),invalidAttributes=false;while(rest.trim()&&!/^\s*\/?\s*$/.test(rest)){const a=/^\s+([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/.exec(rest);if(!a||attrs.size>=64){if(backgroundContainer){invalidAttributes=true;break}throw error()}const key=a[1].toLowerCase();if(attrs.has(key)){if(backgroundContainer){invalidAttributes=true;break}throw error()}attrs.set(key,a[2]??a[3]??a[4]??'');rest=rest.slice(a[0].length)}if(invalidAttributes)continue;
   if(base){if(attrs.has('href')){const href=decode(attrs.get('href'));bases.push(href)}continue}
   if(backgroundContainer){const backgrounds=backgroundSource(name,attrs);if(backgrounds)for(const background of backgrounds){if(images.length>=100)throw error();images.push({start,end:end+1,alt:'Signaturbild',unsupported:null,...background})}continue}
   if(images.length>=100)throw error();let src=attrs.has('src')?decode(attrs.get('src')):'';const alt=decode(attrs.get('alt')||''),srcset=!src&&src!==null&&attrs.has('srcset')?srcsetSource(decode(attrs.get('srcset')),decode(attrs.get('width')||'')):null;if(srcset!==null)src=srcset;images.push({start,end:end+1,src:src??'',alt:[...(alt??'Bild')].slice(0,500).join(''),unsupported:src===null?'source-entity':!src&&attrs.has('srcset')?'srcset-unsupported':null});
  }
  return {images,baseHref:bases.length===1?bases[0]:null,ambiguousBase:bases.length>1||bases.some(value=>value===null)};
 }
 function mailInboxImageURLs(html,baseURL,excludedSources=[]){if(!Array.isArray(excludedSources)||excludedSources.length>100)throw error();const omittedSources=new Set(excludedSources);const urls=[];for(const image of mailInboxImageManifest(html).images){if(image.unsupported||omittedSources.has(image.src))continue;const url=mailInboxImageURL(image.src,baseURL);if(url&&!urls.includes(url)){if(urls.length>=100)throw error();urls.push(url)}}return urls}
 return Object.freeze({mailInboxImageManifest,mailInboxImageURL,mailInboxImageURLs,mailInboxBackgroundStyle});
}
const {mailInboxImageManifest,mailInboxImageURL,mailInboxImageURLs}=createMailInboxImageManifestTools();
export function createMailIncomingImageTools({scanEnvelope,rasterDimensions,htmlManifest}={}){
 const limits=Object.freeze({rawBytes:20_000_000,parts:100,depth:12,images:100,imageBytes:2*1024*1024,totalImageBytes:20_000_000,edge:4096,pixels:8_000_000,totalPixels:32_000_000});
 const fail=reason=>{throw Object.assign(new Error(reason),{imageReason:reason})};
 const latin=bytes=>{let result='';for(let p=0;p<bytes.length;p+=8192)result+=String.fromCharCode(...bytes.subarray(p,p+8192));return result};
 const octets=value=>Uint8Array.from(value,c=>c.charCodeAt(0));
 const cid=value=>{const m=/^<([\x21-\x7e]{1,998})>$/.exec(value||'');return m&&!/[<>"\\]/.test(m[1])?m[1]:null};
 function resolveMailIncomingCID(source){try{if(typeof source!=='string'||!/^cid:/i.test(source))return null;const value=decodeURIComponent(source.slice(4));return cid('<'+value+'>')}catch{return null}}
 function contentType(value){
  const m=/^([!#$%&'*+.^_`|~\w-]+\/[!#$%&'*+.^_`|~\w-]+)(.*)$/.exec(value||'text/plain');if(!m)fail('invalid-content-type');const parameters=new Map();let tail=m[2];
  while(tail.trim()){
   const p=/^[ \t]*;[ \t]*([!#$%&'*+.^_`|~\w-]+)[ \t]*=[ \t]*(?:"((?:[^"\\\r\n]|\\[\x20-\x7e])*)"|([^;\s]+))([ \t]*)(.*)$/.exec(tail);if(!p)fail('ambiguous-content-type');const key=p[1].toLowerCase(),v=p[2]!==undefined?p[2].replace(/\\(.)/g,'$1'):p[3];if(parameters.has(key)||v.length>4096||parameters.size>=20)fail('ambiguous-content-type');parameters.set(key,v);tail=p[5];
  }return{type:m[1].toLowerCase(),parameters};
 }
 function decode(bytes,encoding){
  const value=latin(bytes);if(!encoding||['7bit','8bit','binary'].includes(encoding))return bytes.slice();
  if(encoding==='base64'){const clean=value.replace(/[\r\n\t ]/g,'');if(!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(clean))fail('invalid-base64');let decoded;try{decoded=atob(clean)}catch{fail('invalid-base64')}return octets(decoded)}
  if(encoding==='quoted-printable'){let out='';for(let p=0;p<value.length;p++){if(value[p]!=='='){out+=value[p];continue}if(value.slice(p+1,p+3)==='\r\n'){p+=2;continue}if(value[p+1]==='\n'){p++;continue}if(!/^[a-f\d]{2}$/i.test(value.slice(p+1,p+3)))fail('invalid-quoted-printable');out+=String.fromCharCode(parseInt(value.slice(p+1,p+3),16));p+=2}return octets(out)}fail('unsupported-transfer-encoding');
 }
 function pngAnimationShape(bytes){
  if(bytes.length<33||![137,80,78,71,13,10,26,10].every((v,i)=>bytes[i]===v))fail('invalid-png');
  const u32=p=>((bytes[p]*0x1000000)+(bytes[p+1]<<16)+(bytes[p+2]<<8)+bytes[p+3])>>>0,chunks=[];let p=8;
  while(p<bytes.length){if(chunks.length>=4096||p+12>bytes.length)fail('invalid-apng');const n=u32(p),type=latin(bytes.subarray(p+4,p+8));if(n>bytes.length-p-12)fail('invalid-apng');chunks.push({p,n,type,start:p+8,end:p+12+n});p+=n+12}if(!chunks.some(c=>c.type==='acTL'))return null;
  const crc=(start,end)=>{let c=0xffffffff;for(let i=start;i<end;i++){c^=bytes[i];for(let j=0;j<8;j++)c=(c>>>1)^(c&1?0xedb88320:0)}return(c^0xffffffff)>>>0};
  for(const c of chunks)if(crc(c.p+4,c.start+c.n)!==u32(c.start+c.n))fail('invalid-apng-crc');
  if(chunks[0]?.type!=='IHDR'||chunks[0].n!==13||chunks.at(-1)?.type!=='IEND'||chunks.at(-1).n)fail('invalid-apng');const width=u32(16),height=u32(20);let declared=0,frames=0,sequence=0,pixels=0,sawIDAT=false,active=null,animation=false;
  for(const c of chunks){
   if(c.type==='acTL'){if(animation||sawIDAT||c.n!==8)fail('invalid-apng');animation=true;declared=u32(c.start);if(!declared||declared>100)fail('apng-frame-limit')}
   else if(c.type==='fcTL'){
    if(!animation||c.n!==26||u32(c.start)!==sequence++||active&&!active.data)fail('invalid-apng-sequence');const w=u32(c.start+4),h=u32(c.start+8),x=u32(c.start+12),y=u32(c.start+16);if(!w||!h||x+w>width||y+h>height||bytes[c.start+24]>2||bytes[c.start+25]>1||++frames>100||(pixels+=w*h)>limits.pixels)fail('apng-frame-limit');
    if(!sawIDAT&&(x||y||w!==width||h!==height))fail('invalid-apng-default-frame');active={data:false,idat:!sawIDAT};
   }else if(c.type==='IDAT'){if(!c.n||active&&!active.idat)fail('invalid-apng');sawIDAT=true;if(active)active.data=true}
   else if(c.type==='fdAT'){if(!active||active.idat||c.n<=4||u32(c.start)!==sequence++)fail('invalid-apng-sequence');active.data=true}
  }
  if(!sawIDAT||frames!==declared||!active?.data)fail('invalid-apng');const stripped=chunks.filter(c=>!['acTL','fcTL','fdAT'].includes(c.type)),length=8+stripped.reduce((sum,c)=>sum+c.end-c.p,0),plain=new Uint8Array(length);plain.set(bytes.subarray(0,8));p=8;for(const c of stripped){plain.set(bytes.subarray(c.p,c.end),p);p+=c.end-c.p}const shape=rasterDimensions(plain);return{...shape,mime:'image/png',animated:true,frames,pixels:Math.max(pixels,width*height)};
 }
 function webpAnimationShape(bytes){
  if(bytes.length<30||latin(bytes.subarray(0,4))!=='RIFF'||latin(bytes.subarray(8,12))!=='WEBP')return null;
  const u24=p=>bytes[p]|bytes[p+1]<<8|bytes[p+2]<<16,u32=p=>(bytes[p]|bytes[p+1]<<8|bytes[p+2]<<16|bytes[p+3]<<24)>>>0,u16=p=>bytes[p]|bytes[p+1]<<8;let p=12,chunks=[];
  while(p<bytes.length){if(chunks.length>=4096||p+8>bytes.length)fail('invalid-webp');const n=u32(p+4),start=p+8;if(n>bytes.length-start||n&1&&bytes[start+n]!==0)fail('invalid-webp');chunks.push({type:latin(bytes.subarray(p,p+4)),n,start,end:start+n});p=start+n+(n&1)}if(!chunks.some(c=>c.type==='ANIM'||c.type==='ANMF')&&!(chunks[0]?.type==='VP8X'&&bytes[chunks[0].start]&2))return null;
  if(u32(4)+8!==bytes.length||p!==bytes.length||chunks[0]?.type!=='VP8X'||chunks[0].n!==10||!(bytes[chunks[0].start]&2)||bytes[chunks[0].start]&0xc1)fail('invalid-animated-webp');const width=u24(chunks[0].start+4)+1,height=u24(chunks[0].start+7)+1;let animation=false,frames=0,pixels=0;
  for(const c of chunks.slice(1)){
   if(c.type==='ANIM'){if(animation||frames||c.n!==6)fail('invalid-animated-webp');animation=true}
   else if(c.type==='ANMF'){
    if(!animation||c.n<24||++frames>100)fail('invalid-webp-frame');const x=u24(c.start)*2,y=u24(c.start+3)*2,w=u24(c.start+6)+1,h=u24(c.start+9)+1;if(x+w>width||y+h>height||bytes[c.start+15]&0xfc||(pixels+=w*h)>limits.pixels)fail('webp-frame-limit');let q=c.start+16,data=false,alpha=false;
    while(q<c.end){if(q+8>c.end)fail('invalid-webp-frame');const type=latin(bytes.subarray(q,q+4)),n=u32(q+4),start=q+8;if(n>c.end-start||n&1&&bytes[start+n]!==0)fail('invalid-webp-frame');
     if(type==='ALPH'){if(alpha||data||!n)fail('invalid-webp-frame');alpha=true}
     else if(type==='VP8 '){if(data||n<10||bytes[start+3]!==157||bytes[start+4]!==1||bytes[start+5]!==42||(u16(start+6)&16383)!==w||(u16(start+8)&16383)!==h)fail('invalid-webp-frame');data=true}
     else if(type==='VP8L'){const dw=1+((bytes[start+1]|bytes[start+2]<<8)&16383),dh=1+((bytes[start+2]>>6|bytes[start+3]<<2|bytes[start+4]<<10)&16383);if(alpha||data||n<5||bytes[start]!==47||bytes[start+4]&0xe0||dw!==w||dh!==h)fail('invalid-webp-frame');data=true}else fail('invalid-webp-frame');q=start+n+(n&1);
    }if(!data||q!==c.end)fail('invalid-webp-frame');
   }else if(!['ICCP','EXIF','XMP '].includes(c.type))fail('invalid-animated-webp');
  }if(!frames||!width||!height||width>limits.edge||height>limits.edge||width*height>limits.pixels)fail('webp-frame-limit');return{mime:'image/webp',width,height,animated:true,frames,pixels:Math.max(pixels,width*height)};
 }
 function imageShape(bytes,mime){
  if(!bytes.length||bytes.length>limits.imageBytes)fail('image-byte-limit');
  if(mime==='image/png'||mime==='image/apng'){const animated=pngAnimationShape(bytes);if(animated)return {...animated,mime};if(mime==='image/apng')fail('invalid-apng')}
  if(mime==='image/webp'){const animated=webpAnimationShape(bytes);if(animated)return animated}
  if(mime==='image/png'||mime==='image/jpeg'){const shape=rasterDimensions(bytes);if(shape.mime!==mime)fail('image-type-mismatch');return shape}
  const u16=p=>bytes[p]|bytes[p+1]<<8,u24=p=>bytes[p]|bytes[p+1]<<8|bytes[p+2]<<16,u32=p=>(bytes[p]|bytes[p+1]<<8|bytes[p+2]<<16|bytes[p+3]<<24)>>>0;let width=0,height=0,frames=0,pixels=0;
  if(mime==='image/gif'){
   if(bytes.length<14||!['GIF87a','GIF89a'].includes(latin(bytes.subarray(0,6))))fail('invalid-gif');width=u16(6);height=u16(8);let p=13+((bytes[10]&128)?3*(1<<((bytes[10]&7)+1)):0),end=false;
   const blocks=()=>{let count=0;while(p<bytes.length){const n=bytes[p++];if(!n)return;if(++count>16384||p+n>bytes.length)fail('invalid-gif');p+=n}fail('invalid-gif')};
   while(p<bytes.length){const marker=bytes[p++];if(marker===59){if(p!==bytes.length)fail('invalid-gif');end=true;break}if(marker===33){if(p>=bytes.length)fail('invalid-gif');p++;blocks();continue}if(marker!==44||p+9>bytes.length)fail('invalid-gif');const x=u16(p),y=u16(p+2),w=u16(p+4),h=u16(p+6),flags=bytes[p+8];if(!w||!h||x+w>width||y+h>height||++frames>100||(pixels+=w*h)>limits.pixels)fail('gif-frame-limit');p+=9;if(flags&128)p+=3*(1<<((flags&7)+1));if(p>=bytes.length||bytes[p]<2||bytes[p]>8)fail('invalid-gif');p++;blocks()}
   if(!end||!frames)fail('invalid-gif');
  }else if(mime==='image/webp'){
   if(bytes.length<20||latin(bytes.subarray(0,4))!=='RIFF'||latin(bytes.subarray(8,12))!=='WEBP'||u32(4)+8!==bytes.length)fail('invalid-webp');let p=12,sawData=false;
   while(p<bytes.length){if(p+8>bytes.length)fail('invalid-webp');const type=latin(bytes.subarray(p,p+4)),n=u32(p+4),start=p+8;if(n>bytes.length-start)fail('invalid-webp');
    if(type==='VP8X'){if(width||n!==10||bytes[start]&0xc3)fail('unsupported-animated-webp');width=u24(start+4)+1;height=u24(start+7)+1}
    else if(type==='VP8 '){if(sawData||n<10||bytes[start+3]!==157||bytes[start+4]!==1||bytes[start+5]!==42)fail('invalid-webp');const w=u16(start+6)&16383,h=u16(start+8)&16383;if(width&&(width!==w||height!==h))fail('invalid-webp');width=w;height=h;sawData=true}
    else if(type==='VP8L'){if(sawData||n<5||bytes[start]!==47||bytes[start+4]&0xe0)fail('invalid-webp');const w=1+((bytes[start+1]|bytes[start+2]<<8)&16383),h=1+((bytes[start+2]>>6|bytes[start+3]<<2|bytes[start+4]<<10)&16383);if(width&&(width!==w||height!==h))fail('invalid-webp');width=w;height=h;sawData=true}
    else if(!['ALPH','ICCP','EXIF','XMP '].includes(type))fail('unsupported-webp-chunk');p=start+n+(n&1);if(p>bytes.length)fail('invalid-webp');
   }if(!sawData)fail('invalid-webp');
  }else fail('unsupported-image-type');
  if(!width||!height||width>limits.edge||height>limits.edge||width*height>limits.pixels)fail('image-pixel-limit');return{mime,width,height,pixels:Math.max(pixels,width*height)};
 }
 function locationURI(value,base='thismessage:/'){
  if(typeof value!=='string'||!value||value.length>4096||/[\x00-\x20\x7f\\]/.test(value)||/%(?![a-f\d]{2})/i.test(value)||/(?:^|\/)(?=[^/?#]*%2e)(?:\.|%2e){1,2}(?:\/|[?#]|$)/i.test(value))return null;
  try{const url=new URL(value.startsWith('//')&&base==='thismessage:/'?'https:'+value:value,base);if(!['http:','https:','file:','thismessage:'].includes(url.protocol)||url.username||url.password)return null;return url.href}catch{return null}
 }
 function mimeBase(node){
  for(let current=node;current;current=current.parent){if(current.location&&!/^cid:/i.test(current.location)&&/^[a-z][a-z\d+.-]*:/i.test(current.location)){const absolute=locationURI(current.location);if(!absolute)fail('unsupported-mime-location-base');return absolute}}return 'thismessage:/';
 }
 function htmlLocationContext(node,source){
  if(typeof htmlManifest!=='function')fail('missing-shared-html-manifest');const manifest=htmlManifest(source);if(!Object.hasOwn(manifest,'baseHref')||typeof manifest.ambiguousBase!=='boolean')fail('missing-html-base-contract');if(manifest.ambiguousBase)fail('ambiguous-html-base');const inherited=mimeBase(node),baseURL=manifest.baseHref==null?inherited:locationURI(manifest.baseHref,inherited);if(!baseURL)fail('unsupported-html-base');return {manifest,baseURL};
 }
 function parseMailIncomingImages(bytes){
  if(!(bytes instanceof Uint8Array)||!bytes.length||bytes.length>limits.rawBytes)return{kind:'unsupported',html:'',images:[],baseURL:'thismessage:/',embeddedSources:[],unsupportedReasons:['mime-byte-limit'],unsupportedContentLocations:[]};
  let parts=0,smime=false;const unsupportedReasons=new Set();
  function part(data,depth=0,parent=null){
   if(++parts>limits.parts||depth>limits.depth)fail('mime-structure-limit');const envelope=scanEnvelope(data),fields=envelope.headerFields;
   const one=name=>{const matches=fields.filter(row=>row.name===name);if(matches.length>1)fail('ambiguous-'+name);return matches[0]?.value||''};
   const {type,parameters}=contentType(one('content-type')),encoding=one('content-transfer-encoding').toLowerCase(),idValue=one('content-id'),id=idValue?cid(idValue):null;if(idValue&&!id)fail('invalid-content-id');
   const node={parent,type,parameters,cid:id,location:one('content-location'),disposition:one('content-disposition').split(';',1)[0].trim().toLowerCase(),encoding,body:data.subarray(envelope.bodyOffset),children:[]};
   if(type==='multipart/signed'||/^(?:application\/(?:x-)?pkcs7-(?:mime|signature))$/.test(type))smime=true;
   if(type.startsWith('multipart/')){
    if(encoding&&!['7bit','8bit','binary'].includes(encoding))fail('encoded-multipart');const boundary=parameters.get('boundary');if(!boundary||boundary.length>70||/[\x00-\x20\x7f]/.test(boundary))fail('invalid-boundary');
    const raw=latin(node.body),escape=boundary.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),re=new RegExp('(?:^|\\r\\n|\\n)--'+escape+'(--)?[ \\t]*(?:\\r\\n|\\n|$)','g');let start=null,closed=false,match;
    while((match=re.exec(raw))){if(start!==null)node.children.push(part(octets(raw.slice(start,match.index)),depth+1,node));if(match[1]){closed=true;break}start=re.lastIndex}if(!closed||!node.children.length)fail('incomplete-multipart');
   }return node;
  }
  function html(node){
   if(node.type==='message/rfc822'||node.disposition==='attachment')return null;
   if(node.type==='text/html'){let decoded;try{decoded=new TextDecoder(node.parameters.get('charset')||'utf-8',{fatal:true}).decode(decode(node.body,node.encoding))}catch{fail('unsupported-html-encoding')}const context=htmlLocationContext(node,decoded);return{html:decoded,images:[],unsupportedContentLocations:[],scoped:false,baseURL:context.baseURL,manifest:context.manifest}}
   if(node.type==='multipart/alternative'){for(const child of node.children.slice().reverse()){const value=html(child);if(value)return value}return null}
   if(node.type==='multipart/related'){
    const start=node.parameters.get('start'),root=start?node.children.find(child=>child.cid===cid(start)):node.children[0];if(!root||start&&!cid(start))fail('ambiguous-related-root');
    const ids=node.children.map(child=>child.cid).filter(Boolean);if(new Set(ids).size!==ids.length)fail('ambiguous-related-cid');const value=html(root);if(!value||value.scoped)return value;
    const images=[],unsupportedLocations=[],locationSeen=new Set();let totalBytes=0,totalPixels=0;
    for(const child of node.children){if(child===root||!child.type.startsWith('image/'))continue;const locationLabel=/^cid:/i.test(child.location)?'':child.location,location=locationLabel?locationURI(locationLabel,mimeBase(child)):null;
     if(locationLabel){if(!location){unsupportedLocations.push(child.location);unsupportedReasons.add('unsupported-content-location')}else if(locationSeen.has(location))fail('ambiguous-related-location');else locationSeen.add(location)}
     if(!child.cid&&!location){unsupportedReasons.add(locationLabel?'unsupported-content-location':'missing-image-reference');continue}
     try{if(!['image/png','image/apng','image/jpeg','image/gif','image/webp'].includes(child.type))fail('unsupported-image-type');const raw=decode(child.body,child.encoding),shape=imageShape(raw,child.type);if(images.length>=limits.images)fail('image-count-limit');if((totalBytes+=raw.length)>limits.totalImageBytes||(totalPixels+=shape.pixels||shape.width*shape.height)>limits.totalPixels)fail('image-portfolio-limit');images.push({cid:child.cid,mime:child.type,bytes:raw,width:shape.width,height:shape.height,location})}catch(error){unsupportedReasons.add(error.imageReason||'invalid-image-bytes');if(child.location&&!unsupportedLocations.includes(child.location))unsupportedLocations.push(child.location)}
    }return{...value,images,unsupportedContentLocations:unsupportedLocations,scoped:true};
   }
   if(node.type.startsWith('multipart/')){const first=node.children.find(child=>child.disposition!=='attachment'&&child.type!=='message/rfc822');return first?html(first):null}return null;
  }
  try{const tree=part(bytes);if(smime)return{kind:'smime',html:'',images:[],baseURL:'thismessage:/',embeddedSources:[],unsupportedReasons:[],unsupportedContentLocations:[]};const value=html(tree),images=value?.images||[],embeddedSources=[];for(const item of value?.manifest?.images||[]){if(item.unsupported)continue;const id=resolveMailIncomingCID(item.src),location=id?null:locationURI(item.src,value.baseURL),matches=images.flatMap((image,index)=>(id?image.cid===id:location&&image.location===location)?[index]:[]);if(matches.length>1)fail('ambiguous-embedded-source');if(matches.length===1&&!embeddedSources.some(row=>row.src===item.src))embeddedSources.push({src:item.src,imageIndex:matches[0]})}return{kind:'ordinary',html:value?.html||'',images,baseURL:value?.baseURL||'thismessage:/',embeddedSources,unsupportedReasons:[...unsupportedReasons],unsupportedContentLocations:value?.unsupportedContentLocations||[]}}catch(error){return{kind:smime?'smime':'unsupported',html:'',images:[],baseURL:'thismessage:/',embeddedSources:[],unsupportedReasons:[error.imageReason||'invalid-mime'],unsupportedContentLocations:[]}}
 }
 function validateMailIncomingImage(bytes,mime){try{return bytes instanceof Uint8Array?imageShape(bytes,mime):null}catch{return null}}
 return Object.freeze({parseMailIncomingImages,validateMailIncomingImage,resolveMailIncomingCID,limits});
}
export const {parseMailIncomingImages,validateMailIncomingImage,resolveMailIncomingCID}=createMailIncomingImageTools({scanEnvelope:scanMailMimeEnvelope,rasterDimensions:contactPhotoDimensions,htmlManifest:mailInboxImageManifest});

export function createMailAddressTools(){
 const utf8Length=value=>new TextEncoder().encode(value).length;
 function canonicalMailAddress(value){
  if(typeof value!=='string')return '';const parts=value.split('@');if(parts.length!==2)return '';const [local,domain]=parts;
  if(!local||/^\.|\.$|\.\./.test(local)||/[\s\u0000-\u001f\u007f<>,;():"\\]/u.test(local)||/\p{Surrogate}/u.test(local)||!domain||!/^[\p{L}\p{M}\p{N}.\-。．｡]+$/u.test(domain))return '';
  let host=domain.toLowerCase();if(/[^\x00-\x7f]/.test(host)||/(?:^|\.)xn--/.test(host)){try{host=new URL('https://'+host).hostname}catch{return ''}}
  if(!/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+(?:[a-z]{2,63}|xn--[a-z\d-]{1,58}[a-z\d])$/i.test(host))return '';
  const eai=/[^\x00-\x7f]/.test(local);
  if(eai&&(/\p{Control}/u.test(local)||utf8Length(local)>64||utf8Length(local+'@'+host)>254))return '';
  if(!eai&&(!/^[\x21-\x7e]+$/.test(local)||local.length+1+host.length>254))return '';
  return local+'@'+host;
 }
 const mailAddressRequiresUtf8=value=>typeof value==='string'&&/[^\x00-\x7f]/.test(value);
 const mailAddressKey=value=>{const address=canonicalMailAddress(value);return address?(mailAddressRequiresUtf8(address)?address:address.toLowerCase()):''};
 const mailAddressEqual=(left,right)=>{const a=mailAddressKey(left),b=mailAddressKey(right);return !!a&&a===b};
 return Object.freeze({canonicalMailAddress,mailAddressRequiresUtf8,mailAddressKey,mailAddressEqual});
}
export const {canonicalMailAddress,mailAddressRequiresUtf8,mailAddressKey,mailAddressEqual}=createMailAddressTools();
