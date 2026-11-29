/** Local RFC2369 metadata only. This neither verifies DKIM nor performs RFC8058 POSTs. */
export function createMailListHeaderTools({canonicalAddress}={}){
 const fail=()=>new Error('Die Abmeldeangaben dieser Nachricht sind nicht eindeutig oder werden hier nicht unterstützt.');
 if(typeof canonicalAddress!=='function')throw fail();
 function fields(text){
  if(typeof text!=='string'||!text||text.length>256000||/\x00/.test(text))throw fail();
  const lines=text.replace(/\r\n/g,'\n').split('\n');if(lines.length>1000)throw fail();
  const rows=[];
  for(let i=0;i<lines.length;i++){
   const line=lines[i];if(line.length>8192||/[\x00-\x08\x0b-\x1f\x7f]/.test(line))throw fail();
   if(!line){if(lines.slice(i).some(value=>value!==''))throw fail();break}
   if(/^[ \t]/.test(line)){if(!rows.length)throw fail();rows.at(-1).value+=' '+line.trim();continue}
   const match=line.match(/^([!#$%&'*+.^_`|~0-9A-Za-z-]+):(.*)$/);if(!match)throw fail();
   rows.push({name:match[1].toLowerCase(),value:match[2].trim()});
  }
  return rows;
 }
 function urls(value){
  if(typeof value!=='string'||value.length>8192)throw fail();
  const out=[];let p=0;
  function space(){while(p<value.length){if(/[ \t]/.test(value[p])){p++;continue}if(value[p]!=='(')break;let depth=1;p++;while(p<value.length&&depth){const c=value[p++];if(c==='\\'){if(p>=value.length)throw fail();p++}else if(c==='('){if(++depth>8)throw fail()}else if(c===')')depth--}if(depth)throw fail()}}
  space();
  while(p<value.length){
   if(value[p++]!=='<')throw fail();const begin=p;while(p<value.length&&value[p]!=='>')p++;if(p>=value.length)throw fail();
   const raw=value.slice(begin,p++).replace(/[ \t]/g,'');if(!raw||raw.length>4096||!/^[\x21-\x7e]+$/.test(raw)||/[<>\\]/.test(raw))throw fail();out.push(raw);if(out.length>10)throw fail();space();if(p===value.length)break;if(value[p++]!==',')throw fail();space();if(p===value.length)throw fail();
  }
  if(!out.length)throw fail();return out;
 }
 function method(raw){
  if(/^https?:/i.test(raw)){
   let u;try{u=new URL(raw)}catch{throw fail()}
   // Plain HTTP may be displayed as unsupported, never silently upgraded.
   if(!/^https:\/\//i.test(raw)||u.protocol!=='https:'||u.username||u.password||u.port&&u.port!=='443'||!u.hostname.includes('.')||u.hostname.endsWith('.')||u.hostname.startsWith('[')||/^\d+(?:\.\d+){3}$/.test(u.hostname)||/(?:^|\.)(?:localhost|local|internal|test|invalid|example|onion)$/.test(u.hostname))return null;
   return {kind:'web',url:u.href,host:u.hostname};
  }
  if(!/^mailto:/i.test(raw))return null;
  const input=raw.slice(7);if(input.includes('#'))throw fail();const q=input.indexOf('?'),path=q<0?input:input.slice(0,q),query=q<0?'':input.slice(q+1);
  let address;try{address=decodeURIComponent(path)}catch{throw fail()}
  if(!address||!canonicalAddress(address)||/[\x00-\x20\x7f]/.test(address))throw fail();address=canonicalAddress(address);
  const values={subject:'',body:''};const seen=new Set();
  if(query){for(const item of query.split('&')){
   const equals=item.indexOf('=');if(equals<1)throw fail();let key,value;
   try{key=decodeURIComponent(item.slice(0,equals)).toLowerCase();value=decodeURIComponent(item.slice(equals+1))}catch{throw fail()}
   if(!['subject','body'].includes(key)||seen.has(key)||value.length>(key==='body'?20000:998)||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value)||key==='subject'&&/[\r\n]/.test(value)||key==='body'&&/\r(?!\n)/.test(value))throw fail();seen.add(key);values[key]=value;
  }}
  return {kind:'mail',to:address,...values};
 }
 function inspect(rows){
  if(!Array.isArray(rows)||rows.length>1000||rows.some(row=>!row||typeof row.name!=='string'||typeof row.value!=='string'))throw fail();
  const values=rows.filter(row=>row.name.toLowerCase()==='list-unsubscribe'),post=rows.filter(row=>row.name.toLowerCase()==='list-unsubscribe-post');
  if(values.length>1||post.length>1)throw fail();if(!values.length)return {present:false,methods:[],oneClick:false};
  const raw=urls(values[0].value),methods=[],seen=new Set();for(const item of raw){const m=method(item);if(m){const key=JSON.stringify(m);if(!seen.has(key)){methods.push(m);seen.add(key)}}}
  return {present:true,methods,oneClick:false,oneClickAdvertised:post.length===1&&post[0].value==='List-Unsubscribe=One-Click',unsupported:raw.length-methods.length};
 }
 return Object.freeze({fields,urls,method,inspect,fromText:text=>inspect(fields(text))});
}
