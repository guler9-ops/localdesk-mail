const maxBytes=500_000;
const utf8=new TextEncoder();
const names={email:'EMAIL',phone:'TEL'};

function fail(code){
 throw Object.assign(new Error('CardDAV-Feld: '+code),{code});
}

function property(line){
 let quoted=false,split=-1;
 for(let index=0;index<line.length;index++){
  if(line[index]==='"')quoted=!quoted;
  if(line[index]===':'&&!quoted){split=index;break}
 }
 if(split<1)fail('settings');
 const head=line.slice(0,split);
 const parts=head.match(/(?:"[^"]*"|[^;"])+/g);
 const name=parts?.[0]?.match(/^(?:[a-z0-9-]+\.)?([a-z0-9-]+)$/i)?.[1]?.toUpperCase();
 if(!name||parts.join(';')!==head)fail('settings');
 const params=new Map();
 for(const parameter of parts.slice(1)){
  const entry=parameter.match(/^([a-z0-9-]+)=(.+)$/i);
  if(!entry)fail('settings');
  const key=entry[1].toUpperCase();
  const values=params.get(key)||[];
  values.push(entry[2].replace(/^"([^"]*)"$/,'$1'));
  params.set(key,values);
 }
 return {name,head,value:line.slice(split+1),params};
}

function logicalLines(data){
 const physical=[...data.matchAll(/([^\r\n]*)(\r\n|\n|\r|$)/g)].filter(row=>row[0]);
 const lines=[];
 for(let i=0;i<physical.length;i++){
  const first=physical[i];
  if(!first[1]||/^[ \t]/.test(first[1]))fail('settings');
  let value=first[1];
  while(/^[ \t]/.test(physical[i+1]?.[1]||''))value+=physical[++i][1].slice(1);
  let field=property(value);
  if(field.params.get('ENCODING')?.some(parameter=>parameter.toUpperCase()==='QUOTED-PRINTABLE')){
   while(field.value.endsWith('=')){
    const next=physical[++i];
    if(!next||/^(?:[a-z0-9-]+\.)?[a-z0-9-]+[;:]/i.test(next[1]))fail('settings');
    value=value.slice(0,-1)+next[1];
    while(/^[ \t]/.test(physical[i+1]?.[1]||''))value+=physical[++i][1].slice(1);
    field=property(value);
   }
  }
  lines.push({...field,start:first.index,end:physical[i].index+physical[i][0].length,
   newline:first[2],tail:physical[i][2]});
 }
 return lines;
}

function parse(data){
 if(typeof data!=='string'||!data||data.length>maxBytes||utf8.encode(data).length>maxBytes||
    /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|[\uD800-\uDFFF]/u.test(data))fail('settings');
 const lines=logicalLines(data);
 if(lines[0]?.head.toUpperCase()!=='BEGIN'||lines[0].value.toUpperCase()!=='VCARD'||
    lines.at(-1).head.toUpperCase()!=='END'||lines.at(-1).value.toUpperCase()!=='VCARD')fail('settings');
 const records=lines.slice(1,-1);
 if(records.some(field=>['BEGIN','END'].includes(field.name)||field.name==='KIND'&&field.value.toLowerCase()==='group'))
  fail('settings');
 const versions=records.filter(field=>field.name==='VERSION');
 const uids=records.filter(field=>field.name==='UID');
 if(versions.length!==1||versions[0].params.size||!['3.0','4.0'].includes(versions[0].value)||
    uids.length!==1||!uids[0].value.trim()||uids[0].value.length>1024||
    uids[0].params.has('ENCODING')||!records.some(field=>field.name==='FN'&&field.value.trim()))fail('settings');
 return {version:versions[0].value,uid:uids[0].value,records,end:lines.at(-1).start,newline:lines[0].newline||'\r\n'};
}

function rank(field,version){
 const pref=field.params.get('PREF');
 const legacy=field.params.get('TYPE')?.some(value=>value.split(',')
  .some(type=>type.trim().replace(/^"|"$/g,'').toLowerCase()==='pref'));
 if(version==='3.0')return pref?null:legacy?1:Infinity;
 if(legacy||pref&&(pref.length!==1||!/^([0-9]{1,2}|100)$/.test(pref[0])||Number(pref[0])===0))return null;
 return pref?Number(pref[0]):Infinity;
}

function simpleEmail(value){
 if(value.length>254||/[^!-~]|[<>,;():"\\]/.test(value))return false;
 const [user,domain,...rest]=value.split('@');
 return rest.length===0&&user&&user.length<=64&&!user.startsWith('.')&&!user.endsWith('.')&&!user.includes('..')&&
  /^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z][a-z\d-]{1,62}$/i.test(domain||'')&&
  !domain.endsWith('-');
}

function normalPhone(value){
 if(value.length>60||!/^\+?[0-9 .()/\-]+$/.test(value))return '';
 const normalized=value.replace(/[ .()/\-]/g,'');
 return /^\+?[0-9]{2,25}$/.test(normalized)?normalized:'';
}

function telephoneUri(value){
 const match=value.match(/^(tel:)(\+?[\d().-]+)((?:;[a-z0-9-]+(?:=[a-z\d.!$&'()*+_~:%-]+)?)*)$/i);
 if(!match||!normalPhone(match[2]))return null;
 const parameters=new Map();
 for(const item of match[3].split(';').slice(1)){
  const [name,value='']=item.split('=');
  const key=name.toLowerCase();
  if(parameters.has(key)||/%(?![0-9a-f]{2})/i.test(value))return null;
  parameters.set(key,value);
 }
 const context=parameters.get('phone-context');
 if(match[2].startsWith('+')===Boolean(context)||parameters.has('phone-context')&&
    (!context||!(/^[a-z0-9]+(?:[.-][a-z0-9]+)*\.?$/i.test(context)||context.startsWith('+')&&normalPhone(context)))||
    parameters.has('ext')&&!/^[\d().-]*\d[\d().-]*$/.test(parameters.get('ext'))||
    parameters.has('isub')&&(!parameters.get('isub')||parameters.has('ext')))return null;
 return {prefix:match[1],number:match[2],tail:match[3],context};
}

function selected(card,kind){
 const options=card.records.filter(field=>field.name===names[kind]);
 if(!options.length)return {state:'missing'};
 const ranked=options.map(field=>({field,rank:rank(field,card.version)}));
 if(ranked.some(item=>item.rank===null))return {state:'ambiguous'};
 const preference=Math.min(...ranked.map(item=>item.rank));
 const first=ranked.filter(item=>item.rank===preference);
 if(first.length!==1)return {state:'ambiguous'};
 const {field}=first[0];
 const format=field.params.get('VALUE')||[];
 if(field.params.has('ENCODING')||field.params.has('CHARSET')||field.params.has('ALTID')||format.length>1)
  return {state:'unsupported'};
 const type=format[0]?.toLowerCase();
 if(kind==='email'){
  if((type&&type!=='text')||!simpleEmail(field.value))return {state:'unsupported'};
  return {state:'ready',value:field.value,type:'text',field};
 }
 if(card.version==='4.0'&&(type==='uri'||!type&&/^tel:/i.test(field.value))){
  const uri=telephoneUri(field.value);
  return uri?{state:'ready',value:uri.number,type:'tel-uri',field,uri}:{state:'unsupported'};
 }
 if((type&&type!=='text')||!normalPhone(field.value))return {state:'unsupported'};
 return {state:'ready',value:field.value,type:'text',field};
}

function fold(line,newline){
 const rows=[];
 let buffer='',bytes=0;
 for(const character of line){
  const count=utf8.encode(character).length;
  if(bytes+count>75){rows.push(buffer);buffer=' ';bytes=1}
  buffer+=character;
  bytes+=count;
 }
 return [...rows,buffer].join(newline);
}

export function readDavVcardPrimaryFields(data){
 const card=parse(data);
 const fields=Object.fromEntries(Object.keys(names).map(kind=>{
  const {state,value,type}=selected(card,kind);
  return [kind,state==='ready'?{state,value,type}:{state}];
 }));
 return {version:card.version,uid:card.uid,fields};
}

export function rewriteDavVcardPrimaryField(data,{field,value}={}){
 if(!Object.hasOwn(names,field)||value!==null&&(typeof value!=='string'||/[^ -~]/.test(value)))fail('settings');
 const card=parse(data),target=selected(card,field);
 if(value===null){
  if(target.state!=='ready')fail(target.state);
  return {data:data.slice(0,target.field.start)+data.slice(target.field.end),uid:card.uid,
   value:null,previousValue:target.value,changed:true};
 }
 const requested=value.trim();
 if(!['ready','missing'].includes(target.state))fail(target.state);
 let replacement=requested,revised=requested;
 if(field==='email'){
  if(!simpleEmail(requested))fail('settings');
 }else{
  const number=normalPhone(requested);
  if(!number)fail('settings');
  if(target.type==='tel-uri'){
   if(number.startsWith('+')===Boolean(target.uri.context))fail('settings');
   if(number===normalPhone(target.value))
    return {data,uid:card.uid,previousValue:target.value,value:target.value,changed:false};
   revised=number;
   replacement=target.uri.prefix+number+target.uri.tail;
  }
 }
 if(target.state==='missing'){
  let name=names[field];
  if(field==='phone'&&card.version==='4.0'){
   const number=normalPhone(requested);
   name+=number.startsWith('+')?';VALUE=uri':';VALUE=text';
   revised=number;
   replacement=number.startsWith('+')?'tel:'+number:number;
  }
  return {data:insertField(data,card,name+':'+replacement),uid:card.uid,previousValue:'',value:revised,changed:true};
 }
 if(replacement===target.field.value)return {data,uid:card.uid,previousValue:target.value,value:revised,changed:false};
 return {data:replaceField(data,target.field,replacement),uid:card.uid,previousValue:target.value,value:revised,changed:true};
}


function insertField(data,card,line){
 const result=data.slice(0,card.end)+fold(line,card.newline)+card.newline+data.slice(card.end);
 if(utf8.encode(result).length>maxBytes)fail('limit');
 return result;
}

function replaceField(data,field,value){
 const {head,start,end,newline,tail}=field;
 const result=data.slice(0,start)+fold(head+':'+value,newline||'\r\n')+tail+data.slice(end);
 if(utf8.encode(result).length>maxBytes)fail('limit');
 return result;
}

const postalParts=['street','city','region','postalCode','country'];
function postalTarget(card){
 const ranked=card.records.filter(field=>field.name==='ADR').map(field=>({field,rank:rank(field,card.version)}));
 if(!ranked.length)return {state:'missing'};
 if(ranked.some(item=>item.rank===null))return {state:'ambiguous'};
 const preferred=Math.min(...ranked.map(item=>item.rank));
 let choices=ranked.filter(item=>item.rank===preferred);
 if(choices.length>1&&preferred===Infinity){
  const work=choices.filter(({field})=>field.params.get('TYPE')?.some(value=>
   value.split(',').some(type=>type.replaceAll('"','').trim().toLowerCase()==='work')));
  if(work.length===1)choices=work;
 }
 if(choices.length!==1)return {state:'ambiguous'};
 const {field}=choices[0];
 const type=field.params.get('VALUE')||[];
 if(type.length>1||type[0]&&type[0].toLowerCase()!=='text'||
    ['ENCODING','CHARSET','ALTID','LABEL','GEO','TZ','LANGUAGE'].some(name=>field.params.has(name)))
  return {state:'unsupported'};
 // Preserve the first two structured components and reject multivalued components.
 const components=[''];
 for(const token of field.value.match(/\\.|[^\\;,]+|[\\;,]/g)||[]){
  if(token===';')components.push('');
  else if(token===','||token==='\\')return {state:'unsupported'};
  else components[components.length-1]+=token;
 }
 if(components.length!==7)return {state:'unsupported'};
 const decode=value=>value.replace(/\\([nN,;\\])/g,(_,char)=>/[nN]/.test(char)?'\n':char);
 const address=Object.fromEntries(postalParts.map((key,index)=>[key,decode(components[index+2])]));
 if(components.some(part=>!/^(?:[^\\]|\\[nN,;\\])*$/.test(part)))return {state:'unsupported'};
 return {state:'ready',field,address,components};
}

export function readDavVcardPostalAddress(data){
 const {state,address}=postalTarget(parse(data));
 return {state,...(state==='ready'?{address}:{})};
}

export function rewriteDavVcardPostalAddress(data,address){
 const card=parse(data),target=postalTarget(card);
 if(address===null){
  if(target.state!=='ready')fail(target.state);
  return {data:data.slice(0,target.field.start)+data.slice(target.field.end),uid:card.uid,
   changed:true,value:null,previousAddress:target.address};
 }
 if(!address||typeof address!=='object'||Array.isArray(address)||
    Object.keys(address).length!==postalParts.length||
    !postalParts.every(key=>typeof address[key]==='string'&&address[key].length<=(key==='street'?500:160)&&
     !/[\p{Cs}\p{Cc}]/u.test(key==='street'?address[key].replaceAll('\n',''):address[key])))fail('settings');
 if(!['ready','missing'].includes(target.state))fail(target.state);
 const value=Object.fromEntries(postalParts.map(key=>[key,address[key].trim()]));
 if(!Object.values(value).some(Boolean))fail('settings');
 const encode=value=>value.replace(/[\\,;\n]/g,char=>'\\'+(char==='\n'?'n':char));
 if(target.state==='missing'){
  const property='ADR:;;'+postalParts.map(key=>encode(value[key])).join(';');
  return {data:insertField(data,card,property),uid:card.uid,changed:true,value};
 }
 const components=postalParts.map((key,index)=>value[key]===target.address[key]?target.components[index+2]:encode(value[key]));
 const replacement=[...target.components.slice(0,2),...components].join(';');
 const changed=replacement!==target.field.value;
 return {data:changed?replaceField(data,target.field,replacement):data,uid:card.uid,changed,value};
}
