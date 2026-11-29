const fail=code=>Object.assign(Error('Invalid private signing frame'),{code});
export function parseSigningJSON(bytes){
 const s=new TextDecoder('utf8',{fatal:true}).decode(bytes);let p=0,tokens=0;
 function ws(){while(/[\x20\t\r\n]/.test(s[p]||'!'))p++}
 function str(){ws();const start=p;if(s[p++]!=='"')throw fail('storage-protocol');let escaped=false;while(p<s.length){const c=s[p++];if(!escaped&&c==='"'){const value=JSON.parse(s.slice(start,p));if(/\p{Cs}/u.test(value))throw fail('storage-protocol');return value}if(c.charCodeAt(0)<32)throw fail('storage-protocol');if(escaped)escaped=false;else if(c==='\\')escaped=true}throw fail('storage-protocol')}
 function value(depth=0){ws();if(depth>20||++tokens>40000)throw fail('storage-protocol');const c=s[p];
  if(c==='"')return str();if(c==='{'){p++;const o=Object.create(null);ws();if(s[p]==='}'){p++;return o}for(;;){const k=str();ws();if(Object.hasOwn(o,k)||s[p++]!==':')throw fail('storage-protocol');o[k]=value(depth+1);ws();if(s[p]==='}'){p++;return o}if(s[p++]!==',')throw fail('storage-protocol')}}
  if(c==='['){p++;const a=[];ws();if(s[p]===']'){p++;return a}for(;;){a.push(value(depth+1));ws();if(s[p]===']'){p++;return a}if(s[p++]!==',')throw fail('storage-protocol')}}
  for(const [word,v]of [['true',true],['false',false],['null',null]])if(s.startsWith(word,p)){p+=word.length;return v}
  const n=/^(?:0|[1-9][0-9]*)/.exec(s.slice(p));if(!n)throw fail('storage-protocol');p+=n[0].length;const v=Number(n[0]);if(!Number.isSafeInteger(v))throw fail('storage-protocol');return v;
 }
 const result=value();ws();if(p!==s.length)throw fail('storage-protocol');return result;
}
