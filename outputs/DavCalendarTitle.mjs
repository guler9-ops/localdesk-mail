const maxBytes=500_000;
const encode=new TextEncoder();
const bad=()=>{throw Object.assign(new Error('Diese Kalenderdatei kann nicht eindeutig bearbeitet werden.'),{code:'settings'})};

function contentLine(line){
 let quoted=false,separator=-1;
 for(let i=0;i<line.length;i++){
  if(line[i]==='"')quoted=!quoted;
  if(line[i]===':'&&!quoted){separator=i;break}
 }
 if(separator<1)bad();
 const prefix=line.slice(0,separator);
 const parts=prefix.match(/(?:"[^"]*"|[^;"])+/g);
 if(!parts||parts.join(';')!==prefix||!/^[A-Za-z0-9-]+$/.test(parts[0]))bad();
 const options=new Map();
 for(const parameter of parts.slice(1)){
  const entry=parameter.match(/^([A-Za-z0-9-]+)=(.*)$/);
  if(!entry)bad();
  const key=entry[1].toUpperCase();
  if(options.has(key)&&['ENCODING','CHARSET'].includes(key))bad();
  options.set(key,entry[2].replace(/^"([^"]*)"$/,'$1'));
 }
 return {name:parts[0].toUpperCase(),prefix,parameters:prefix.slice(parts[0].length),
  value:line.slice(separator+1),options};
}

function contentLines(text){
 const physical=[];
 for(const match of text.matchAll(/([^\r\n]*)(\r\n|\n|\r|$)/g)){
  if(match[0])physical.push({value:match[1],newline:match[2],start:match.index,end:match.index+match[0].length});
 }
 const logical=[];
 for(let i=0;i<physical.length;i++){
  const head=physical[i];
  if(!head.value||/^[ \t]/.test(head.value))bad();
  let value=head.value;
  while(/^[ \t]/.test(physical[i+1]?.value||''))value+=physical[++i].value.slice(1);
  let property=contentLine(value);
  if(property.options.get('ENCODING')?.toUpperCase()==='QUOTED-PRINTABLE'){
   while(property.value.endsWith('=')){
    const continuation=physical[++i];
    if(!continuation||/^[A-Za-z0-9-]+(?:[;:])/.test(continuation.value))bad();
    value=value.slice(0,-1)+continuation.value;
    while(/^[ \t]/.test(physical[i+1]?.value||''))value+=physical[++i].value.slice(1);
    property=contentLine(value);
   }
  }
  logical.push({...property,start:head.start,end:physical[i].end,newline:head.newline,tail:physical[i].newline});
 }
 return logical;
}

function textFormat(line){
 const encoding=line?.options.get('ENCODING')?.toUpperCase()||'8BIT';
 if(!['8BIT','QUOTED-PRINTABLE'].includes(encoding))bad();
 const charset=line?.options.get('CHARSET')?.toUpperCase()||'UTF-8';
 if(encoding==='QUOTED-PRINTABLE'&&!['UTF-8','ISO-8859-1'].includes(charset))bad();
 if(encoding==='8BIT'&&charset!=='UTF-8')bad();
 return {quotedPrintable:encoding==='QUOTED-PRINTABLE',charset};
}

function decodeText(line){
 if(!line)return '';
 const {quotedPrintable,charset}=textFormat(line);
 let decoded=line.value;
 if(quotedPrintable){
  const bytes=[];
  for(let i=0;i<line.value.length;i++){
   const char=line.value[i],code=char.charCodeAt(0);
   if(char==='='){
    const hex=line.value.slice(i+1,i+3);
    if(!/^[0-9A-Fa-f]{2}$/.test(hex))bad();
    bytes.push(Number.parseInt(hex,16));i+=2;
   }else{
    if(code>126||code<32&&code!==9)bad();
    bytes.push(code);
   }
  }
  try{
   decoded=charset==='UTF-8'?new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(bytes)):
    bytes.map(byte=>String.fromCharCode(byte)).join('');
  }catch{bad()}
 }
 if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(decoded))bad();
 return decoded.replace(/\\([nN,;\\])/g,(_,char)=>/[nN]/.test(char)?'\n':char);
}

function calendarTargets(data,property='SUMMARY'){
 if(typeof data!=='string'||!data||data.length>maxBytes||encode.encode(data).length>maxBytes||
    /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|[\uD800-\uDFFF]/u.test(data))bad();
 const lines=contentLines(data);
 if(lines[0]?.name!=='BEGIN'||lines[0].value.toUpperCase()!=='VCALENDAR')bad();
 const stack=[],entries=[],identities=new Set();
 let event=null,version=false,expectedUid;
 for(const [index,line] of lines.entries()){
  const component=line.value.toUpperCase();
  if(line.name==='BEGIN'){
   if(!/^[A-Z0-9-]+$/.test(component)||line.parameters||(!stack.length&&index!==0))bad();
   if(stack.length===1&&component==='VEVENT')event={uid:null,recurrence:null,text:null,begin:line};
   stack.push(component);
  }else if(line.name==='END'){
   if(line.parameters||stack.at(-1)!==component||(stack.length===1&&index!==lines.length-1))bad();
   if(event&&stack.length===2&&component==='VEVENT'){
    if(!event.uid||expectedUid&&event.uid!==expectedUid)bad();
    expectedUid=event.uid;
    const recurrenceId=event.recurrence&&{value:event.recurrence.value,parameters:event.recurrence.parameters};
    const identity=recurrenceId?JSON.stringify([recurrenceId.value,event.recurrence.options.get('TZID')?.toLowerCase()]):'';
    if(identities.has(identity))bad();
    identities.add(identity);
    entries.push({...event,recurrenceId,end:line});
    event=null;
   }
   stack.pop();
  }else if(stack.length===1&&line.name==='VERSION'){
   if(version||line.value!=='2.0')bad();
   version=true;
  }else if(stack.length===1&&line.name==='METHOD')bad();
  else if(event&&stack.length===2){
   if(line.name==='UID'){
    if(event.uid!==null||!line.value.trim()||line.value.length>1024)bad();
    event.uid=line.value;
   }
   if(line.name==='RECURRENCE-ID'){
    if(event.recurrence||!/^\d{8}(?:T\d{6}Z?)?$/.test(line.value))bad();
    event.recurrence=line;
   }
   if(line.name===property){
    if(event.text)bad();
    event.text=line;
   }
  }
 }
 if(stack.length||!version||!entries.length)bad();
 return {entries,newline:lines[0].newline||'\r\n'};
}

function fold(tokens,newline){
 let line='',size=0;
 const lines=[];
 for(const token of tokens){
  const bytes=encode.encode(token).length;
  if(size+bytes>75){lines.push(line);line=' ';size=1}
  line+=token;size+=bytes;
 }
 return [...lines,line].join(newline);
}

function serializeText(title,line,fallbackNewline,property){
 const escaped=title.replace(/[\\,;\n]/g,char=>'\\'+(char==='\n'?'n':char));
 const {quotedPrintable,charset}=textFormat(line);
 let tokens=[...escaped];
 if(quotedPrintable){
  let bytes=encode.encode(escaped);
  if(charset==='ISO-8859-1'){
   bytes=tokens.map(char=>char.codePointAt(0));
   if(bytes.some(byte=>byte>255))bad();
  }
  tokens=Array.from(bytes,byte=>'='+byte.toString(16).toUpperCase().padStart(2,'0'));
 }
 return fold([...(line?.prefix||property),':',...tokens],line?.newline||fallbackNewline);
}

// Read-only single-event text projection; existing tokenizer/decoder remain authoritative.
export function readDavCalendarSingleTextFields(data,uid){
 const content=davCalendarEditContent(data);if(!content||(content.match(/^BEGIN:VEVENT[ \t]*$/gim)||[]).length!==1||/^(?:[a-z0-9-]+\.)?(?:RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|METHOD|ORGANIZER|ATTENDEE)(?:[;:])/im.test(content))bad();
 const classes=content.split(/\r\n|\n|\r/).filter(x=>/^(?:[a-z0-9-]+\.)?CLASS(?:[;:])/i.test(x));if(classes.length>1||classes.length===1&&!/^CLASS:PUBLIC[ \t]*$/i.test(classes[0]))bad();
 const values={};for(const [field,property]of Object.entries({title:'SUMMARY',location:'LOCATION',notes:'DESCRIPTION'})){
  const found=calendarTargets(data,property).entries;if(found.length!==1||found[0].uid!==uid||found[0].recurrenceId)bad();const text=found[0].text;
  if(text){const valueType=text.options.get('VALUE');if(valueType&&valueType.toUpperCase()!=='TEXT'||text.options.has('ALTREP'))bad();}
  const value=decodeText(text);if(typeof value!=='string'||(field==='notes'?value.length>2000||/[\x00-\x09\x0b-\x1f\x7f]|[\uD800-\uDFFF]/u.test(value):[...value].length>120||/[\p{Cc}\p{Cs}]/u.test(value)))bad();
  if(encode.encode(value).length>(field==='notes'?6000:480))bad();values[field]=value;
 }
 return values;
}

export function readDavCalendarTitleTargets(data){
 return calendarTargets(data).entries.map(({uid,recurrenceId,text})=>({uid,recurrenceId,title:decodeText(text)}));
}

export function rewriteDavCalendarTitle(data,{uid,recurrenceId=null,title}={}){
 return rewriteText(data,'SUMMARY',uid,recurrenceId,title);
}

export function rewriteDavCalendarLocation(data,{uid,location}={}){
 return rewriteText(data,'LOCATION',uid,null,location);
}

export function rewriteDavCalendarNotes(data,{uid,notes}={}){
 return rewriteText(data,'DESCRIPTION',uid,null,notes);
}

function rewriteText(data,property,uid,recurrenceId,value,instanceOnly=false){
 const optional=property!=='SUMMARY';
 const multiline=property==='DESCRIPTION';
 const invalidCharacters=multiline?/[\x00-\x09\x0b-\x1f\x7f]|[\uD800-\uDFFF]/u:/[\x00-\x1f\x7f]|[\uD800-\uDFFF]/u;
 if(typeof uid!=='string'||!uid||typeof value!=='string'||!optional&&!value.trim()||value.length>(multiline?2000:300)||
    invalidCharacters.test(value))bad();
 const {entries,newline}=calendarTargets(data,property);
 const found=entries.find(entry=>entry.uid===uid&&(recurrenceId?
  entry.recurrenceId?.value===recurrenceId.value&&entry.recurrenceId?.parameters===recurrenceId.parameters:
  !entry.recurrenceId));
 if(!found||found.recurrence?.options.has('RANGE')||optional&&!instanceOnly&&entries.length!==1)bad();
 const line=found.text;
 const type=line?.options.get('VALUE');
 if(optional&&(line?.options.has('ALTREP')||type&&type.toUpperCase()!=='TEXT'))bad();
 if(decodeText(line)===value)return {data,uid,changed:false};
 let next;
 if(optional&&!value){
  next=data.slice(0,line.start)+data.slice(line.end);
 }else{
  const rendered=serializeText(value,line,newline,property);
  next=line?data.slice(0,line.start)+rendered+line.tail+data.slice(line.end):
   data.slice(0,found.end.start)+rendered+newline+data.slice(found.end.start);
 }
 if(encode.encode(next).length>maxBytes)bad();
 return {data:next,uid,changed:true};
}

export function davCalendarEditContent(data){
 if(typeof data!=='string')return null;
 const stack=[],result=[];
 let rootSeen=false;
 for(const line of data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').split(/\r\n|\r|\n/)){
  if(!line.trim())continue;
  const marker=/^(BEGIN|END):([A-Z0-9-]+)[ \t]*$/i.exec(line);
  if(marker){
   const component=marker[2].toUpperCase();
   if(marker[1].toUpperCase()==='BEGIN'){
    if(!stack.length){
     if(rootSeen||component!=='VCALENDAR')return null;
     rootSeen=true;
    }else if(component==='VCALENDAR'||component==='VTIMEZONE'&&stack.length!==1)return null;
    if(stack.includes('VTIMEZONE')&&!(stack.at(-1)==='VTIMEZONE'&&['STANDARD','DAYLIGHT'].includes(component)))return null;
    stack.push(component);
   }else if(stack.at(-1)!==component)return null;
   if(!stack.includes('VTIMEZONE'))result.push(line);
   if(marker[1].toUpperCase()==='END')stack.pop();
  }else{
   if(!stack.length)return null;
   if(!stack.includes('VTIMEZONE'))result.push(line);
  }
 }
 return stack.length||!rootSeen?null:result.join('\r\n');
}

function utcCalendarInstant(value){
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/.test(value)||
    !Number.isFinite(Date.parse(value))||new Date(value).toISOString()!==value)bad();
 return value;
}
export function rewriteDavCalendarUtcTime(data,{uid,start,end}={}){
 utcCalendarInstant(start);utcCalendarInstant(end);
 if(end<=start)bad();
 const scope=davCalendarEditContent(data);
 if(!scope||/^(?:RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|DURATION|ORGANIZER|ATTENDEE)(?:[;:])/im.test(scope))bad();
 const edits=[];
 for(const property of ['DTSTART','DTEND']){
  const {entries}=calendarTargets(data,property);
  const entry=entries[0],line=entry.text;
  if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!line||
     [...line.options].some(([key,value])=>key!=='VALUE'||value.toUpperCase()!=='DATE-TIME')||
     !/^\d{8}T\d{6}Z$/.test(line.value))bad();
  const previous=line.value.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/,'$1-$2-$3T$4:$5:$6.000Z');
  utcCalendarInstant(previous);
  const value=property==='DTSTART'?start:end;
  edits.push({line,text:line.prefix+':'+value.replace(/[-:]/g,'').replace('.000','')+line.tail});
 }
 let next=data;
 for(const {line,text} of edits.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end);
 if(encode.encode(next).length>maxBytes)bad();
 return {data:next,uid,changed:next!==data};
}

export function davNamedTimeInstant(value,zone){
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(value))return null;
 const wall=Date.parse(value+'.000Z');
 if(!Number.isFinite(wall)||new Date(wall).toISOString()!==value+'.000Z')return null;
 try{
  const format=new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
  const local=instant=>{
   const p=Object.fromEntries(format.formatToParts(new Date(instant)).map(({type,value})=>[type,value]));
   return Date.parse(p.year.padStart(4,'0')+'-'+p.month+'-'+p.day+'T'+p.hour+':'+p.minute+':'+p.second+'.000Z');
  };
  const offsets=new Set([-172800000,-86400000,0,86400000,172800000].map(delta=>local(wall+delta)-(wall+delta)));
  const matches=[...offsets].map(offset=>wall-offset).filter(instant=>local(instant)===wall);
  return matches.length===1?matches[0]:null;
 }catch{return null}
}
export function davCalendarNamedTiming(data){
 const content=davCalendarEditContent(data);
 if(!content)return null;
 const stack=[],values={};
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):(.+)$/i.exec(line);
  if(marker){
   if(marker[1].toUpperCase()==='BEGIN'){
    const component=marker[2].toUpperCase();
    if(component==='VEVENT'&&stack.at(-1)!=='VCALENDAR'||component==='VALARM'&&stack.at(-1)!=='VEVENT')return null;
    stack.push(component);
   }else stack.pop();
   continue;
  }
  if(stack.length!==2||stack[1]!=='VEVENT')continue;
  if(/^DURATION(?:[;:])/i.test(line))return null;
  if(!/^DT(?:START|END)(?:[;:])/i.test(line))continue;
  const match=/^(DTSTART|DTEND)((?:;(?:TZID=(?:"[A-Za-z0-9_+/-]+"|[A-Za-z0-9_+/-]+)|VALUE=DATE-TIME)){1,2}):(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/i.exec(line);
  if(!match||values[match[1].toUpperCase()])return null;
  const parameters=match[2].slice(1).split(';');
  if(new Set(parameters.map(p=>p.split('=')[0].toUpperCase())).size!==parameters.length)return null;
  const zone=/;TZID=("[^"]+"|[^;]+)/i.exec(match[2])?.[1].replace(/^"|"$/g,'');
  if(!davCalendarKnownIanaZone(zone))return null;
  const value=match[3]+'-'+match[4]+'-'+match[5]+'T'+match[6]+':'+match[7]+':'+match[8];
  if(davNamedTimeInstant(value,zone)===null)return null;
  values[match[1].toUpperCase()]={zone,value};
 }
 const start=values.DTSTART,end=values.DTEND;
 if(!start||!end||start.zone!==end.zone||davNamedTimeInstant(end.value,end.zone)<=davNamedTimeInstant(start.value,start.zone))return null;
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').replace(/\r\n?|\n/g,'\n');
 const zones=[...unfolded.matchAll(/^BEGIN:VTIMEZONE[ \t]*\n([\s\S]*?)^END:VTIMEZONE[ \t]*$/gim)];
 if(zones.length){
  if(zones.length!==1||start.zone!=='Europe/Berlin'||start.value<'1996-'||end.value<'1996-')return null;
  const zoneLines=zones[0][1].split(/\r\n|\r|\n/),seen=new Set();let component=null,props={};
  const required={STANDARD:{TZOFFSETFROM:'+0200',TZOFFSETTO:'+0100',RRULE:'FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU'},DAYLIGHT:{TZOFFSETFROM:'+0100',TZOFFSETTO:'+0200',RRULE:'FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU'}};
  let tzidCount=0;
  for(const line of zoneLines){
   if(!line)continue;
   const split=line.indexOf(':');if(split<1)return null;
   const key=line.slice(0,split).toUpperCase(),value=line.slice(split+1);
   if(key==='BEGIN'){
    if(component||!required[value]||seen.has(value))return null;
    component=value;props={};
   }else if(key==='END'){
    const expected=required[component]||{};
    const sameRule=(a,b)=>typeof a==='string'&&a.toUpperCase().split(';').sort().join(';')===b.split(';').sort().join(';');
    if(value!==component||!Object.entries(expected).every(([k,v])=>k==='RRULE'?sameRule(props[k],v):props[k]===v)||!/^\d{8}T\d{6}$/.test(props.DTSTART||'')||props.DTSTART>'19960101T000000')return null;
    const onset=props.DTSTART,month=component==='STANDARD'?'10':'03',clock=component==='STANDARD'?'030000':'020000';
    const date=new Date(onset.slice(0,4)+'-'+onset.slice(4,6)+'-'+onset.slice(6,8)+'T00:00:00.000Z');
    if(onset.slice(4,6)!==month||onset.slice(9)!==clock||!Number.isFinite(+date)||date.toISOString().slice(0,10).replace(/-/g,'')!==onset.slice(0,8)||date.getUTCDay()!==0||new Date(+date+7*86400000).getUTCMonth()===date.getUTCMonth())return null;
    seen.add(component);component=null;
   }else if(component){
    if(!['DTSTART','TZOFFSETFROM','TZOFFSETTO','RRULE','TZNAME','COMMENT'].includes(key)||props[key]!==undefined)return null;
    props[key]=value;
   }else if(key==='TZID'){
    if(++tzidCount!==1||value!==start.zone)return null;
   }else if(!['LAST-MODIFIED','TZURL','X-LIC-LOCATION'].includes(key))return null;
  }
  if(component||tzidCount!==1||seen.size!==2)return null;
 }
 return {zone:start.zone,start:start.value,end:end.value};
}

export function rewriteDavCalendarNamedTime(data,{uid,start,end,zone}={}){
 const source=davCalendarNamedTiming(data);
 const a=davNamedTimeInstant(start,zone),b=davNamedTimeInstant(end,zone);
 if(!source||zone!==source.zone||a===null||b===null||b<=a)bad();
 const scope=davCalendarEditContent(data);
 if(/^(?:RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|DURATION|ORGANIZER|ATTENDEE)(?:[;:])/im.test(scope))bad();
 if(/^BEGIN:VTIMEZONE[ \t]*$/im.test(data.replace(/(?:\r\n|\r|\n)[ \t]/g,''))&&(start<'1996-'||end<'1996-'))bad();
 const edits=[];
 for(const property of ['DTSTART','DTEND']){
  const {entries}=calendarTargets(data,property),entry=entries[0];
  if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!entry.text)bad();
  const line=entry.text,value=property==='DTSTART'?start:end;
  edits.push({line,text:line.prefix+':'+value.replace(/[-:]/g,'')+line.tail});
 }
 let next=data;
 for(const {line,text} of edits.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end);
 if(encode.encode(next).length>maxBytes)bad();
 return {data:next,uid,changed:next!==data};
}

export function davCalendarDateValue(value){
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(value))return null;
 const date=new Date(value+'T00:00:00.000Z');
 return Number.isFinite(+date)&&date.toISOString()===value+'T00:00:00.000Z'?+date:null;
}
function davCalendarDateShift(value,days){
 const instant=davCalendarDateValue(value);
 if(instant===null)return null;
 const shifted=new Date(instant+days*86400000).toISOString().slice(0,10);
 return davCalendarDateValue(shifted)===null?null:shifted;
}
export function davCalendarDateTiming(data){
 const content=davCalendarEditContent(data);
 if(!content)return null;
 const stack=[],values={};let count=0;
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):(.+)$/i.exec(line);
  if(marker){
   if(marker[1].toUpperCase()==='BEGIN'){
    const component=marker[2].toUpperCase();
    if(component==='VEVENT'){if(stack.length!==1||++count!==1)return null}
    if(component==='VALARM'&&stack.at(-1)!=='VEVENT')return null;
    stack.push(component);
   }else stack.pop();
   continue;
  }
  if(stack.length!==2||stack[1]!=='VEVENT')continue;
  if(/^(?:RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|DURATION|ORGANIZER|ATTENDEE)(?:[;:])/i.test(line))return null;
  if(!/^DT(?:START|END)(?:[;:])/i.test(line))continue;
  const match=/^(DTSTART|DTEND);VALUE=DATE:(\d{4})(\d{2})(\d{2})$/i.exec(line);
  if(!match||values[match[1].toUpperCase()])return null;
  const value=match[2]+'-'+match[3]+'-'+match[4];
  if(davCalendarDateValue(value)===null)return null;
  values[match[1].toUpperCase()]=value;
 }
 return values.DTSTART&&values.DTEND&&values.DTEND>values.DTSTART?{start:values.DTSTART,end:values.DTEND}:null;
}

export function rewriteDavCalendarDateTime(data,{uid,start,end}={}){
 if(!davCalendarDateTiming(data)||davCalendarDateValue(start)===null||davCalendarDateValue(end)===null||end<=start)bad();
 const edits=[];
 for(const property of ['DTSTART','DTEND']){
  const {entries}=calendarTargets(data,property),entry=entries[0];
  if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!entry.text)bad();
  const line=entry.text,value=property==='DTSTART'?start:end;
  edits.push({line,text:line.prefix+':'+value.replace(/-/g,'')+line.tail});
 }
 let next=data;
 for(const {line,text} of edits.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end);
 if(encode.encode(next).length>maxBytes)bad();
 return {data:next,uid,changed:next!==data};
}

export function davCalendarDurationEnd(timing,start){
 let instant;
 if(timing.type==='date')instant=davCalendarDateValue(start);
 else{
  if(typeof start!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/.test(start))return null;
  instant=Date.parse(start);
  if(!Number.isFinite(instant)||new Date(instant).toISOString()!==start)return null;
 }
 if(instant===null)return null;
 const endInstant=instant+timing.durationMs;
 if(!Number.isSafeInteger(endInstant)||!Number.isFinite(+new Date(endInstant)))return null;
 const end=new Date(endInstant).toISOString();
 if(!/^\d{4}-/.test(end))return null;
 return timing.type==='date'?end.slice(0,10):end;
}
export function davCalendarDurationTiming(data){
 const content=davCalendarEditContent(data);
 if(!content)return null;
 const stack=[];let startLine=null,duration=null,count=0;
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):(.+)$/i.exec(line);
  if(marker){
   if(marker[1].toUpperCase()==='BEGIN'){
    const component=marker[2].toUpperCase();
    if(component==='VEVENT'){if(stack.length!==1||++count!==1)return null}
    if(component==='VALARM'&&stack.at(-1)!=='VEVENT')return null;
    stack.push(component);
   }else stack.pop();
   continue;
  }
  if(stack.length!==2||stack[1]!=='VEVENT')continue;
  if(/^(?:DTEND|RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID|ORGANIZER|ATTENDEE)(?:[;:])/i.test(line))return null;
  if(/^DTSTART(?:[;:])/i.test(line)){if(startLine)return null;startLine=line}
  if(/^DURATION(?:[;:])/i.test(line)){
   if(duration!==null||!/^DURATION:/i.test(line))return null;
   duration=line.slice(line.indexOf(':')+1);
  }
 }
 if(!startLine||!duration)return null;
 const match=/^\+?P(?:(\d+)W|(?:(\d+)D)?(?:T(?=\d)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?)$/i.exec(duration);
 if(!match)return null;
 const [weeks,days,hours,minutes,seconds]=match.slice(1).map(value=>Number(value||0));
 if(![weeks,days,hours,minutes,seconds].every(Number.isSafeInteger))return null;
 const durationMs=((weeks*7+days)*86400+hours*3600+minutes*60+seconds)*1000;
 if(!Number.isSafeInteger(durationMs)||durationMs<=0)return null;
 let type,start;
 const date=/^DTSTART;VALUE=DATE:(\d{4})(\d{2})(\d{2})$/i.exec(startLine);
 const utc=/^DTSTART(?:;VALUE=DATE-TIME)?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/i.exec(startLine);
 if(date){
  if(!/^\+?P\d+[DW]$/i.test(duration))return null;
  type='date';start=date[1]+'-'+date[2]+'-'+date[3];
 }else if(utc){type='utc';start=utc[1]+'-'+utc[2]+'-'+utc[3]+'T'+utc[4]+':'+utc[5]+':'+utc[6]+'.000Z'}
 else return null;
 const result={type,start,duration,durationMs};
 const end=davCalendarDurationEnd(result,start);
 return end?{...result,end}:null;
}

export function rewriteDavCalendarDurationStart(data,{uid,start}={}){
 const timing=davCalendarDurationTiming(data);
 if(!timing)bad();
 const end=davCalendarDurationEnd(timing,start);
 if(!end)bad();
 const {entries}=calendarTargets(data,'DTSTART'),entry=entries[0];
 if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!entry.text)bad();
 const line=entry.text,rendered=line.prefix+':'+start.replace(/[-:]/g,'').replace('.000','')+line.tail;
 const next=data.slice(0,line.start)+rendered+data.slice(line.end);
 if(encode.encode(next).length>maxBytes)bad();
 return {data:next,uid,changed:next!==data,timing:{...timing,start,end}};
}

export function rewriteDavCalendarDurationValue(data,{uid,duration}={}){
 const previous=davCalendarDurationTiming(data);
 if(!previous||typeof duration!=='string'||duration.length>100||/[\r\n]/.test(duration))bad();
 const {entries}=calendarTargets(data,'DURATION'),entry=entries[0];
 if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!entry.text)bad();
 const line=entry.text,rendered=line.prefix+':'+duration+line.tail;
 const next=data.slice(0,line.start)+rendered+data.slice(line.end);
 if(encode.encode(next).length>maxBytes)bad();
 const timing=davCalendarDurationTiming(next);
 if(!timing||timing.start!==previous.start)bad();
 if(timing.durationMs===previous.durationMs)return {data,uid,changed:false,timing:previous};
 return {data:next,uid,changed:true,timing,previousDuration:previous.duration};
}

export function davCalendarWeeklySeriesTiming(data,{throwOnLimit=false}={}){
 const content=davCalendarEditContent(data);
 if(!content||/^METHOD(?:[;:])/im.test(content))return null;
 const stack=[],records=[];let fields=null;
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):(.+)$/i.exec(line);
  if(marker){
   const component=marker[2].toUpperCase();
   if(marker[1].toUpperCase()==='BEGIN'){
    if(component==='VEVENT'){if(stack.length!==1)return null;fields=[]}
    if(component==='VALARM'&&stack.at(-1)!=='VEVENT')return null;
    stack.push(component);
   }else{
    if(component==='VEVENT'&&stack.length===2){records.push(fields);fields=null}
    stack.pop();
   }
   continue;
  }
  if(fields&&stack.length===2)fields.push(line);
 }
 if(!records.length||records.length>53)return null;
 const one=(record,key)=>{const matches=record.filter(line=>new RegExp('^'+key+'(?:[;:])','i').test(line));return matches.length===1?matches[0]:null};
 const utc=line=>{
  const match=/^[A-Z-]+(?:;VALUE=DATE-TIME)?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/i.exec(line||'');
  if(!match)return null;
  const value=match[1]+'-'+match[2]+'-'+match[3]+'T'+match[4]+':'+match[5]+':'+match[6]+'.000Z';
  return Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value?value:null;
 };
 const master=records.filter(record=>!record.some(line=>/^RECURRENCE-ID(?:[;:])/i.test(line)));
 if(master.length!==1)return null;
 const record=master[0],start=utc(one(record,'DTSTART')),end=utc(one(record,'DTEND'));
 const ruleLine=one(record,'RRULE'),uidLine=one(record,'UID');
 if(!start||!end||end<=start||!uidLine||!/^UID:[^\r\n]+$/i.test(uidLine)||!ruleLine||!/^RRULE:/i.test(ruleLine))return null;
 const rule=new Map();
 for(const piece of ruleLine.slice(6).toUpperCase().split(';')){
  const match=/^(FREQ|COUNT|UNTIL|INTERVAL|BYDAY|BYMONTH|BYMONTHDAY|BYSETPOS|WKST)=([^=]+)$/.exec(piece);
  if(!match||rule.has(match[1]))return null;rule.set(match[1],match[2]);
 }
 const count=rule.has('COUNT')?Number(rule.get('COUNT')):undefined,until=rule.has('UNTIL')?utc('UNTIL:'+rule.get('UNTIL')):undefined,interval=Number(rule.get('INTERVAL')||'1'),frequency=rule.get('FREQ');
 const weekdays=['SU','MO','TU','WE','TH','FR','SA'],weekday=new Date(start).getUTCDay();
 if(rule.has('COUNT')===rule.has('UNTIL')||rule.has('COUNT')&&!/^\d+$/.test(rule.get('COUNT')||'')||rule.has('UNTIL')&&!until||!/^\d+$/.test(rule.get('INTERVAL')||'1')||
  rule.has('WKST')&&(!['WEEKLY','MONTHLY','YEARLY'].includes(frequency)||!weekdays.includes(rule.get('WKST'))))return null;
 const calendarOptions=davCalendarRuleCalendarOptions(frequency,rule.get('BYDAY'),rule.get('BYMONTHDAY'),rule.get('BYSETPOS'),rule.get('WKST'),weekday,rule.get('BYMONTH'));
 if(!calendarOptions)return null;
 const plan=davCalendarFiniteUtcPlan(start,{frequency,count,until,interval,...calendarOptions});
 if(plan.startMismatch){
  if(throwOnLimit)throw Object.assign(new Error('DTSTART passt nicht zum Serienmuster (BYMONTH/BYDAY/BYMONTHDAY/BYSETPOS). Diese nach RFC uneindeutige Serie wird nicht teilweise bearbeitet.'),{code:'seriesStart'});
  return null;
 }
 if(plan.limitExceeded){
  if(throwOnLimit)throw Object.assign(new Error('Die Serie umfasst mehr als 52 gültige Vorkommen. Eine unvollständige Vorschau wird nicht angeboten.'),{code:'seriesLimit'});
  return null;
 }
 const generated=plan.instances;
 if(!generated?.length)return null;
 const identities=new Set(generated),excluded=new Set(),overrides=[];
 for(const item of records){
  if(one(item,'UID')!==uidLine||item.some(line=>/^(?:DURATION|RDATE|EXRULE)(?:[;:])/i.test(line)||/^STATUS(?:;[^:]*)?:CANCELLED[ \t]*$/i.test(line)))return null;
  if(item!==record&&item.some(line=>/^(?:RRULE|EXDATE)(?:[;:])/i.test(line)))return null;
  for(const line of item.filter(line=>/^EXDATE(?:[;:])/i.test(line))){
   if(!/^EXDATE(?:;VALUE=DATE-TIME)?:/i.test(line))return null;
   for(const value of line.slice(line.indexOf(':')+1).split(',')){
    const stamp=utc('EXDATE:'+value);
    if(!stamp||!identities.has(stamp)||excluded.has(stamp))return null;
    excluded.add(stamp);
   }
  }
  if(item===record)continue;
  const recurrenceLine=one(item,'RECURRENCE-ID');
  if(!/^RECURRENCE-ID:/i.test(recurrenceLine||''))return null;
  const recurrenceId=utc(recurrenceLine),a=utc(one(item,'DTSTART')),b=utc(one(item,'DTEND'));
  if(!recurrenceId||!identities.has(recurrenceId)||!a||!b||b<=a||overrides.some(previous=>previous.recurrenceId===recurrenceId))return null;
  overrides.push({recurrenceId,start:a,end:b});
 }
 if(overrides.some(item=>excluded.has(item.recurrenceId)))return null;
 const durationMs=Date.parse(end)-Date.parse(start);
 const affected=generated.filter(value=>!excluded.has(value)&&!overrides.some(item=>item.recurrenceId===value));
 return {series:true,type:'utc',uid:uidLine.slice(4),start,end,durationMs,duration:'PT'+durationMs/1000+'S',frequency,count:generated.length,until,interval,affected,excluded:[...excluded],overrides};
}

export function rewriteDavCalendarWeeklySeriesDuration(data,{uid,duration}={}){
 const source=davCalendarWeeklySeriesTiming(data,{throwOnLimit:true});
 if(!source||!source.affected.length||source.uid!==uid||typeof duration!=='string'||duration.length>100||/[\r\n]/.test(duration))bad();
 const sample=['BEGIN:VCALENDAR','VERSION:2.0','BEGIN:VEVENT','UID:sample',
  'DTSTART:'+source.start.replace(/[-:]/g,'').replace('.000',''),'DURATION:'+duration,'END:VEVENT','END:VCALENDAR',''].join('\r\n');
 const timing=davCalendarDurationTiming(sample);
 if(!timing)bad();
 const affected=source.affected.map(start=>({start,before:davCalendarDurationEnd(source,start),end:davCalendarDurationEnd(timing,start)}));
 if(affected.some(item=>!item.before||!item.end))bad();
 const {entries}=calendarTargets(data,'DTEND'),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);
 if(!entry?.text)bad();
 const line=entry.text,rendered=line.prefix+':'+timing.end.replace(/[-:]/g,'').replace('.000','')+line.tail;
 const next=data.slice(0,line.start)+rendered+data.slice(line.end);
 if(encode.encode(next).length>maxBytes)bad();
 const preview=[affected.length+' Vorkommen erhalten eine neue Dauer. Beginn und Wiederholungsregel bleiben unverändert.',
  'Neue Dauer: '+duration+' (bisher '+source.duration+')',
  ...affected.map(item=>item.start+': Ende '+item.before+' → '+item.end),
  ...source.excluded.map(start=>'Ausgeschlossen (unverändert): '+start),
  ...source.overrides.map(item=>'Einzelausnahme (unverändert): '+item.recurrenceId+' → '+item.start+' – '+item.end)];
 return {data:timing.durationMs===source.durationMs?data:next,uid,changed:timing.durationMs!==source.durationMs,preview};
}

// Shared byte-preserving detached-component assembly for all existing instance adapters.
function materializeDavCalendarInstance(data,{first,replacements,recurrenceLine,newline}){
 const begin=first.begin.start,finish=first.end.end,lines=contentLines(data),changes=[...replacements];let depth=0;
 for(const line of lines.filter(line=>line.start>=begin&&line.start<finish)){
  if(line.name==='BEGIN')depth++;else if(line.name==='END')depth--;
  else if(depth===1&&['RRULE','EXDATE'].includes(line.name))changes.push({line,text:''});
 }
 changes.push({line:{start:first.end.start,end:first.end.start},text:recurrenceLine+(first.end.newline||newline)});
 let detached=data.slice(begin,finish);
 for(const {line,text}of changes.sort((a,b)=>b.line.start-a.line.start))detached=detached.slice(0,line.start-begin)+text+detached.slice(line.end-begin);
 const insertion=lines.at(-1).start;return data.slice(0,insertion)+detached+data.slice(insertion);
}

export function rewriteDavCalendarWeeklyInstanceTime(data,{uid,recurrenceId,start,end}={}){
 utcCalendarInstant(recurrenceId);utcCalendarInstant(start);utcCalendarInstant(end);
 const source=davCalendarWeeklySeriesTiming(data,{throwOnLimit:true});
 if(!source||source.uid!==uid||end<=start)bad();
 if(source.excluded.includes(recurrenceId))throw Object.assign(new Error('Dieses Vorkommen ist durch EXDATE ausgeschlossen. Es wird nicht automatisch wiederhergestellt.'),{code:'excluded'});
 const previous=source.overrides.find(item=>item.recurrenceId===recurrenceId);
 if(!previous&&!source.affected.includes(recurrenceId))bad();
 const before=previous||{start:recurrenceId,end:davCalendarDurationEnd(source,recurrenceId)};
 if(before.start===start&&before.end===end)return {data,uid,changed:false};
 const compact=value=>value.replace(/[-:]/g,'').replace('.000','');
 const sourceStart=calendarTargets(data,'DTSTART'),sourceEnd=calendarTargets(data,'DTEND');
 const match=entry=>entry.uid===uid&&(previous?entry.recurrenceId?.value===compact(recurrenceId):!entry.recurrenceId);
 const first=sourceStart.entries.find(match),last=sourceEnd.entries.find(match);
 if(!first?.text||!last?.text)bad();
 const replacements=[{line:first.text,text:first.text.prefix+':'+compact(start)+first.text.tail},
  {line:last.text,text:last.text.prefix+':'+compact(end)+last.text.tail}];
 let next;
 if(previous){
  next=data;
  for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end);
 }else{next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:'RECURRENCE-ID:'+compact(recurrenceId),newline:sourceStart.newline})}
 if(encode.encode(next).length>maxBytes||!davCalendarWeeklySeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Nur dieses Vorkommen: '+recurrenceId,
  'Beginn: '+before.start+' → '+start,
  'Ende: '+before.end+' → '+end,
  previous?'Bestehende Einzelausnahme aktualisieren.':'Neue Einzelausnahme aus den Seriendaten anlegen; Inhalt und Alarme werden übernommen.',
  'Serienmaster, Wiederholungsregel, Ausschlüsse und alle anderen Ausnahmen bleiben unverändert.'
 ]};
}

export function rewriteDavCalendarWeeklyInstanceReset(data,{uid,recurrenceId}={}){
 utcCalendarInstant(recurrenceId);
 const source=davCalendarWeeklySeriesTiming(data,{throwOnLimit:true});
 if(!source||source.uid!==uid)bad();
 if(source.excluded.includes(recurrenceId))throw Object.assign(new Error('Dieses Vorkommen ist durch EXDATE ausgeschlossen. Es wird nicht automatisch wiederhergestellt.'),{code:'excluded'});
 const previous=source.overrides.find(item=>item.recurrenceId===recurrenceId);
 if(!previous)bad();
 const standardEnd=davCalendarDurationEnd(source,recurrenceId);
 if(!standardEnd)bad();
 const compact=recurrenceId.replace(/[-:]/g,'').replace('.000','');
 const {entries}=calendarTargets(data),entry=entries.find(item=>item.uid===uid&&item.recurrenceId?.value===compact);
 if(!entry?.begin||!entry.end)bad();
 const next=data.slice(0,entry.begin.start)+data.slice(entry.end.end);
 if(!davCalendarWeeklySeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche Instanzkennung: '+recurrenceId,
  'Aktueller Einzeltermin: '+previous.start+' – '+previous.end,
  'Serientermin nach dem Zurücksetzen: '+recurrenceId+' – '+standardEnd,
  'Nur diese Einzelausnahme entfernen. Ihre eigenen Inhalte, Anlagenverweise und Alarme werden verworfen; anschließend gelten die Seriendaten.',
  'Serienmaster, Ausschlüsse und alle anderen Ausnahmen bleiben unverändert.'
 ]};
}

export function davCalendarRuleCalendarOptions(frequency,byDay,byMonthDay,bySetPos,wkst,weekday,byMonth){
 const names=['SU','MO','TU','WE','TH','FR','SA'];
 const result={weekdays:[weekday],weekStart:1,months:null,monthDays:null,monthWeekdays:null,setPositions:null};
 const present=value=>value!==undefined&&value!==null;
 if(present(wkst)){if(!names.includes(wkst))return null;result.weekStart=names.indexOf(wkst)}
 if(!['MONTHLY','YEARLY'].includes(frequency)){
  if(present(byMonth)||present(byMonthDay)||present(bySetPos)||present(byDay)&&frequency!=='WEEKLY')return null;
  if(present(byDay)){
   result.weekdays=byDay.split(',').map(day=>names.indexOf(day));
   if(!result.weekdays.length||result.weekdays.some(day=>day<0)||new Set(result.weekdays).size!==result.weekdays.length)return null;
  }
  return result;
 }
 if(frequency==='MONTHLY'&&present(byMonth))return null;
 if(frequency==='YEARLY'){
  if(present(byMonth)){
   const tokens=byMonth.split(',');if(tokens.some(value=>! /^\d{1,2}$/.test(value)||Number(value)<1||Number(value)>12))return null;
   result.months=tokens.map(Number);if(new Set(result.months).size!==result.months.length)return null;
  }else if(present(byDay)||present(byMonthDay)||present(bySetPos))return null;
 }
 const numbers=(value,maximum,digits=3)=>{
  const parts=value.split(',');if(parts.some(part=>! /^[+-]?\d{1,3}$/.test(part)||part.replace(/^[+-]/,'').length>digits))return null;
  const values=parts.map(Number);return values.some(value=>!value||Math.abs(value)>maximum)||new Set(values).size!==values.length?null:values;
 };
 if(present(byMonthDay)){result.monthDays=numbers(byMonthDay,31,2);if(!result.monthDays)return null}
 if(present(byDay)){
  result.monthWeekdays=[];
  for(const part of byDay.split(',')){
   const match=/^([+-]?\d{1,2})?(SU|MO|TU|WE|TH|FR|SA)$/.exec(part);if(!match||match[1]&&(!Number(match[1])||Math.abs(Number(match[1]))>5))return null;
   const item={ordinal:match[1]?Number(match[1]):null,day:names.indexOf(match[2])};
   if(result.monthWeekdays.some(previous=>previous.ordinal===item.ordinal&&previous.day===item.day))return null;
   result.monthWeekdays.push(item);
  }
 }
 if(present(bySetPos)){
  if(!present(byDay)&&!present(byMonthDay)&&!present(byMonth))return null;
  result.setPositions=numbers(bySetPos,frequency==='YEARLY'?366:31);if(!result.setPositions)return null;
 }
 return result;
}
export function davCalendarMonthWalls(anchor,baseDay,time,rule){
 const dayMs=86400000,last=new Date(+anchor);last.setUTCMonth(last.getUTCMonth()+1);last.setUTCDate(0);
 const length=last.getUTCDate(),candidates=[];
 for(let date=1;date<=length;date++){
  if(rule.monthDays&&!rule.monthDays.some(day=>(day>0?day:length+day+1)===date))continue;
  const instant=+anchor+(date-1)*dayMs;
  if(rule.monthWeekdays&&!rule.monthWeekdays.some(item=>new Date(instant).getUTCDay()===item.day&&
   (item.ordinal===null||(item.ordinal>0?Math.floor((date-1)/7)+1:-(Math.floor((length-date)/7)+1))===item.ordinal)))continue;
  if(!rule.monthDays&&!rule.monthWeekdays&&date!==baseDay)continue;
  candidates.push(instant+time);
 }
 return candidates;
}
export function davCalendarSelectPositions(candidates,positions){
 if(!positions)return candidates;
 return [...new Set(positions.map(position=>candidates[position>0?position-1:candidates.length+position]).filter(value=>value!==undefined))].sort((a,b)=>a-b);
}
export function davCalendarPeriodWalls(startWall,rule,step){
 const dayMs=86400000,wallDay=value=>Math.floor(value/dayMs)*dayMs;
 const time=startWall-wallDay(startWall),base=new Date(startWall),stride=step*rule.interval;
 if(rule.frequency==='DAILY')return [startWall+stride*dayMs];
 if(rule.frequency==='WEEKLY'){
  const first=wallDay(startWall)-((base.getUTCDay()+7-rule.weekStart)%7)*dayMs+stride*7*dayMs;
  return rule.weekdays.map(day=>first+(day+7-rule.weekStart)%7*dayMs+time).sort((a,b)=>a-b);
 }
 const anchor=new Date(wallDay(startWall));
 if(rule.frequency==='MONTHLY'){
  anchor.setUTCDate(1);anchor.setUTCMonth(base.getUTCMonth()+stride);
  return davCalendarSelectPositions(davCalendarMonthWalls(anchor,base.getUTCDate(),time,rule),rule.setPositions);
 }
 if(!rule.months){
  anchor.setUTCFullYear(anchor.getUTCFullYear()+stride);
  return anchor.getUTCDate()===base.getUTCDate()?[+anchor+time]:[];
 }
 const candidates=[];anchor.setUTCDate(1);anchor.setUTCFullYear(base.getUTCFullYear()+stride);
 for(const month of [...rule.months].sort((a,b)=>a-b)){
  const first=new Date(+anchor);first.setUTCMonth(month-1);
  candidates.push(...davCalendarMonthWalls(first,base.getUTCDate(),time,rule));
 }
 return davCalendarSelectPositions([...new Set(candidates)].sort((a,b)=>a-b),rule.setPositions);
}
export function davCalendarFiniteUtcPlan(start,rule){
 const invalid=()=>({instances:null,limitExceeded:false});
 const utc=value=>typeof value==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/.test(value)&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value;
 if(!utc(start)||!['DAILY','WEEKLY','MONTHLY','YEARLY'].includes(rule?.frequency)||!Number.isInteger(rule.interval)||rule.interval<1||rule.interval>52)return invalid();
 const counted=rule.count!==undefined&&rule.count!==null,limited=rule.until!==undefined&&rule.until!==null;
 if(counted===limited||counted&&(!Number.isInteger(rule.count)||rule.count<1)||limited&&(!utc(rule.until)||rule.until<start))return invalid();
 if(counted&&rule.count>52)return {instances:null,limitExceeded:true};
 const first=Date.parse(start),last=limited?Date.parse(rule.until):Infinity,weekday=new Date(first).getUTCDay();
 if(rule.frequency==='WEEKLY'){
  if(!Array.isArray(rule.weekdays)||!rule.weekdays.length||rule.weekdays.length>7||rule.weekdays.some(day=>!Number.isInteger(day)||day<0||day>6)||new Set(rule.weekdays).size!==rule.weekdays.length||!Number.isInteger(rule.weekStart)||rule.weekStart<0||rule.weekStart>6)return invalid();
  if(!rule.weekdays.includes(weekday))return {instances:null,limitExceeded:false,startMismatch:true};
 }
 if(['MONTHLY','YEARLY'].includes(rule.frequency)&&!davCalendarPeriodWalls(first,rule,0).includes(first))return {instances:null,limitExceeded:false,startMismatch:true};
 const instances=[];
 for(let step=0;step<5000;step++){
  for(const wall of davCalendarPeriodWalls(first,rule,step)){
   if(wall<first)continue;
   if(!Number.isFinite(wall))return invalid();
   if(wall>last)return {instances,limitExceeded:false};
   const stamp=new Date(wall).toISOString();
   if(!/^\d{4}-/.test(stamp))return invalid();
   instances.push(stamp);
   if(instances.length>52)return {instances:null,limitExceeded:true};
   if(counted&&instances.length===rule.count)return {instances,limitExceeded:false};
  }
 }
 return invalid();
}
export function davCalendarFiniteUtcInstances(start,rule){return davCalendarFiniteUtcPlan(start,rule).instances}

export function davCalendarKnownIanaZone(zone){
 if(typeof zone!=='string'||!/^[A-Za-z][A-Za-z0-9_+/-]{0,99}$/.test(zone))return false;
 try{new Intl.DateTimeFormat('en',{timeZone:zone}).format(0);return true}catch{return false}
}
export function davCalendarZonedProperty(line){
 const match=/^(DTSTART|DTEND|EXDATE|RECURRENCE-ID)((?:;(?:TZID=(?:"[A-Za-z0-9_+/-]+"|[A-Za-z0-9_+/-]+)|VALUE=DATE-TIME)){1,2}):(.+)$/i.exec(line);
 if(!match)return null;
 const keys=match[2].slice(1).split(';').map(value=>value.split('=')[0].toUpperCase());
 if(!keys.includes('TZID')||new Set(keys).size!==keys.length)return null;
 const zone=/;TZID=("[^"]+"|[^;]+)/i.exec(match[2])[1].replace(/^"|"$/g,'');
 const values=match[3].split(',');
 if(!davCalendarKnownIanaZone(zone)||match[1].toUpperCase()!=='EXDATE'&&values.length!==1)return null;
 return {name:match[1].toUpperCase(),zone,values};
}

export function davNamedTimeWall(value,zone){
 try{
  const instant=new Date(value);if(!Number.isFinite(+instant))return null;
  const format=new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
  const p=Object.fromEntries(format.formatToParts(instant).map(({type,value})=>[type,value]));
  const wall=p.year.padStart(4,'0')+'-'+p.month+'-'+p.day+'T'+p.hour+':'+p.minute+':'+p.second;
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(wall)?wall:null;
 }catch{return null}
}
export function davCalendarBerlinSeriesTiming(data,{throwOnLimit=false}={}){
 let checkedZone='der Terminzone';
 const rejectTime=()=>{if(throwOnLimit)throw Object.assign(new Error('Eine Serienzeit in '+checkedZone+' ist nicht vorhanden oder mehrdeutig. Diese Serie wird nicht teilweise geändert.'),{code:'zoneTime',zone:checkedZone});return null};
 if(!davCalendarEditContent(data))return null;
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').replace(/\r\n?|\n/g,'\n');
 const pattern=/^BEGIN:VEVENT[ \t]*\n[\s\S]*?^END:VEVENT[ \t]*$/gim;
 const blocks=[...unfolded.matchAll(pattern)].map(match=>match[0]);
 const masters=blocks.filter(block=>!/^RECURRENCE-ID(?:[;:])/im.test(block));
 if(masters.length!==1)return null;
 const masterOnly=unfolded.replace(pattern,block=>block===masters[0]?block:'');
 for(const line of masters[0].split('\n')){
  const property=davCalendarZonedProperty(line);
  if(!property||!['DTSTART','DTEND'].includes(property.name))continue;
  checkedZone=property.zone;
  const m=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(property.values[0]);
  if(m&&davNamedTimeInstant(m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6],checkedZone)===null)return rejectTime();
 }
 const named=davCalendarNamedTiming(masterOnly);
 if(!named||!davCalendarKnownIanaZone(named.zone)||named.start<'1996-'||named.end<'1996-')return null;
 let invalid=false,timeInvalid=false,originalUntil;
 const normalized=unfolded.replace(pattern,block=>{
  let depth=0;
  return block.split('\n').map(line=>{
   if(/^BEGIN:/i.test(line)){depth++;return line}
   if(/^END:/i.test(line)){depth--;return line}
   if(depth!==1)return line;
   if(/^(?:DTSTART|DTEND|EXDATE|RECURRENCE-ID)(?:[;:])/i.test(line)){
    const property=davCalendarZonedProperty(line);
    if(!property||property.zone!==named.zone){invalid=true;return line}
    const values=property.values;
    for(const value of values){
     const m=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(value);
     if(!m){invalid=true;continue}
     const wall=m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6];
     if(wall<'1996-'||davNamedTimeInstant(wall,named.zone)===null)timeInvalid=true;
    }
    return property.name+':'+values.map(value=>value+'Z').join(',');
   }
   if(/^RRULE:/i.test(line))return line.replace(/(RRULE:|;)UNTIL=([^;]+)/i,(part,prefix,value)=>{
    const m=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(value);
    if(!m){invalid=true;return part}
    const stamp=m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6]+'.000Z';
    if(!Number.isFinite(Date.parse(stamp))||new Date(stamp).toISOString()!==stamp){invalid=true;return part}
    const wall=davNamedTimeWall(stamp,named.zone);
    if(!wall||davNamedTimeInstant(wall,named.zone)!==Date.parse(stamp)){timeInvalid=true;return part}
    originalUntil=stamp;
    return prefix+'UNTIL='+wall.replace(/[-:]/g,'')+'Z';
   });
   return line;
  }).join('\n');
 });
 if(invalid)return null;if(timeInvalid)return rejectTime();
 const source=davCalendarWeeklySeriesTiming(normalized,{throwOnLimit});
 if(!source)return null;
 const local=value=>value.slice(0,19);
 const generated=[...source.affected,...source.excluded,...source.overrides.map(item=>item.recurrenceId)];
 if(generated.some(value=>local(value)<'1996-'||davNamedTimeInstant(local(value),named.zone)===null))return rejectTime();
 const durationMs=davNamedTimeInstant(named.end,named.zone)-davNamedTimeInstant(named.start,named.zone);
 return {...source,type:'zonedSeries',zone:named.zone,start:named.start,end:named.end,durationMs,duration:'PT'+durationMs/1000+'S',until:originalUntil,
  affected:source.affected.map(local),excluded:source.excluded.map(local),overrides:source.overrides.map(item=>({recurrenceId:local(item.recurrenceId),start:local(item.start),end:local(item.end)}))};
}

export function rewriteDavCalendarBerlinSeriesDuration(data,{uid,duration,zone}={}){
 const source=davCalendarBerlinSeriesTiming(data,{throwOnLimit:true});
 if(!source||source.uid!==uid||source.zone!==zone||!source.affected.length||typeof duration!=='string'||duration.length>100||/[\r\n]/.test(duration))bad();
 const sample=['BEGIN:VCALENDAR','VERSION:2.0','BEGIN:VEVENT','UID:sample','DTSTART:'+source.start.replace(/[-:]/g,'')+'Z','DURATION:'+duration,'END:VEVENT','END:VCALENDAR',''].join('\r\n');
 const timing=davCalendarDurationTiming(sample);
 if(!timing)bad();
 const endFor=(start,ms)=>davNamedTimeWall(davNamedTimeInstant(start,source.zone)+ms,source.zone);
 const end=endFor(source.start,timing.durationMs);
 const affected=source.affected.map(start=>({start,before:endFor(start,source.durationMs),end:endFor(start,timing.durationMs)}));
 if(!end||davNamedTimeInstant(end,source.zone)===null||affected.some(item=>!item.before||!item.end||davNamedTimeInstant(item.before,source.zone)===null||davNamedTimeInstant(item.end,source.zone)===null))throw Object.assign(new Error('Eine Serienzeit ist nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 const {entries}=calendarTargets(data,'DTEND'),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);
 if(!entry?.text)bad();
 const line=entry.text,rendered=line.prefix+':'+end.replace(/[-:]/g,'')+line.tail;
 const next=data.slice(0,line.start)+rendered+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarBerlinSeriesTiming(next))bad();
 return {data:timing.durationMs===source.durationMs?data:next,uid,changed:timing.durationMs!==source.durationMs,preview:[
  affected.length+' Vorkommen: lokale Startzeiten in '+source.zone+' bleiben unverändert, auch bei Zeitumstellung.',
  'Neue tatsächliche Dauer: '+duration+' (bisher '+source.duration+'). Ein Tag entspricht 24 verstrichenen Stunden.',
  ...affected.map(item=>item.start+' '+source.zone+': Ende '+item.before+' → '+item.end+' (UTC '+new Date(davNamedTimeInstant(item.end,source.zone)).toISOString()+')'),
  ...source.excluded.map(start=>'Ausgeschlossen (unverändert): '+start+' '+source.zone),
  ...source.overrides.map(item=>'Einzelausnahme (unverändert): '+item.recurrenceId+' '+source.zone+' → '+item.start+' – '+item.end),
  'TZID, Wiederholungsregel, ursprüngliche EXDATE/RECURRENCE-ID-Felder und alle anderen Komponenten bleiben unverändert.'
 ]};
}

export function davCalendarBerlinOccurrence(source,recurrenceId,recurrenceWall){
 if(!davCalendarKnownIanaZone(source?.zone)||typeof recurrenceId!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/.test(recurrenceId)||!Number.isFinite(Date.parse(recurrenceId))||new Date(recurrenceId).toISOString()!==recurrenceId)return null;
 const wall=davNamedTimeWall(recurrenceId,source.zone);
 if(!wall||wall!==recurrenceWall||davNamedTimeInstant(wall,source.zone)!==Date.parse(recurrenceId))return null;
 return wall;
}

function berlinOccurrenceSource(data,uid,recurrenceId,recurrenceWall,zone){
 const source=davCalendarBerlinSeriesTiming(data,{throwOnLimit:true});
 if(!source||source.uid!==uid||source.zone!==zone)bad();
 const wall=davCalendarBerlinOccurrence(source,recurrenceId,recurrenceWall);
 if(!wall)bad();
 if(source.excluded.includes(wall))throw Object.assign(new Error('Dieses Vorkommen ist durch EXDATE ausgeschlossen.'),{code:'excluded'});
 const previous=source.overrides.find(item=>item.recurrenceId===wall);
 if(!previous&&!source.affected.includes(wall))bad();
 const standardEnd=davNamedTimeWall(davNamedTimeInstant(wall,source.zone)+source.durationMs,source.zone);
 if(!standardEnd||davNamedTimeInstant(standardEnd,source.zone)===null)throw Object.assign(new Error('Die ursprüngliche Serienzeit ist mehrdeutig.'),{code:'zoneTime'});
 return {source,wall,previous,standardEnd};
}
export function rewriteDavCalendarBerlinInstanceTime(data,{uid,recurrenceId,recurrenceWall,start,end,zone}={}){
 const {source,wall,previous,standardEnd}=berlinOccurrenceSource(data,uid,recurrenceId,recurrenceWall,zone);
 if(typeof start!=='string'||typeof end!=='string'||start<'1996-'||end<'1996-')bad();
 const a=davNamedTimeInstant(start,source.zone),b=davNamedTimeInstant(end,source.zone);
 if(a===null||b===null)throw Object.assign(new Error('Die eingegebene Ortszeit ist nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 if(b<=a)bad();
 const before=previous||{start:wall,end:standardEnd};
 if(before.start===start&&before.end===end)return {data,uid,changed:false};
 const compact=value=>value.replace(/[-:]/g,'');
 const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND');
 const match=entry=>entry.uid===uid&&(previous?entry.recurrenceId?.value===compact(wall):!entry.recurrenceId);
 const first=starts.entries.find(match),last=ends.entries.find(match);
 if(!first?.text||!last?.text)bad();
 const replacements=[{line:first.text,text:first.text.prefix+':'+compact(start)+first.text.tail},{line:last.text,text:last.text.prefix+':'+compact(end)+last.text.tail}];
 let next;
 if(previous){
  next=data;
  for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end);
 }else{next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:first.text.prefix.replace(/^DTSTART/i,'RECURRENCE-ID')+':'+compact(wall),newline:starts.newline})}
 if(encode.encode(next).length>maxBytes||!davCalendarBerlinSeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche Instanz: '+wall+' '+source.zone+' (Projektor-ID '+recurrenceId+')',
  'Beginn: '+before.start+' → '+start+' '+source.zone+' (UTC '+new Date(a).toISOString()+')',
  'Ende: '+before.end+' → '+end+' '+source.zone+' (UTC '+new Date(b).toISOString()+')',
  previous?'Bestehende Einzelausnahme aktualisieren; ursprüngliche RECURRENCE-ID mit TZID bleibt erhalten.':'Neue Einzelausnahme mit ursprünglicher lokaler RECURRENCE-ID und originalem TZID anlegen; Inhalt und Alarme werden übernommen.',
  'Serienmaster, EXDATE und alle anderen Ausnahmen bleiben unverändert.'
 ]};
}
export function rewriteDavCalendarBerlinInstanceReset(data,{uid,recurrenceId,recurrenceWall,zone}={}){
 const {source,wall,previous,standardEnd}=berlinOccurrenceSource(data,uid,recurrenceId,recurrenceWall,zone);
 if(!previous)bad();
 const {entries}=calendarTargets(data),entry=entries.find(item=>item.uid===uid&&item.recurrenceId?.value===wall.replace(/[-:]/g,''));
 if(!entry?.begin||!entry.end)bad();
 const next=data.slice(0,entry.begin.start)+data.slice(entry.end.end);
 if(!davCalendarBerlinSeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche Instanz: '+wall+' '+source.zone+' (Projektor-ID '+recurrenceId+')',
  'Aktueller Einzeltermin: '+previous.start+' – '+previous.end+' '+source.zone,
  'Serientermin danach: '+wall+' – '+standardEnd+' '+source.zone,
  'Nur diese Einzelausnahme entfernen. Eigene Inhalte, Anlagenverweise und Alarme entfallen; danach gelten die Seriendaten.',
  'Serienmaster, EXDATE, originale TZID-Felder und alle anderen Ausnahmen bleiben unverändert.'
 ]};
}

// Compatibility names above remain aliases of the same IANA implementation.
export {davCalendarBerlinSeriesTiming as davCalendarNamedSeriesTiming,
 davCalendarBerlinOccurrence as davCalendarNamedOccurrence,
 rewriteDavCalendarBerlinSeriesDuration as rewriteDavCalendarNamedSeriesDuration,
 rewriteDavCalendarBerlinInstanceTime as rewriteDavCalendarNamedInstanceTime,
 rewriteDavCalendarBerlinInstanceReset as rewriteDavCalendarNamedInstanceReset};

export function davCalendarDateSeriesTiming(data,{throwOnLimit=false}={}){
 if(!davCalendarEditContent(data))return null;
 let invalid=false;
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').replace(/\r\n?|\n/g,'\n');
 const normalized=unfolded.replace(/^BEGIN:VEVENT[ \t]*\n[\s\S]*?^END:VEVENT[ \t]*$/gim,block=>{
  let depth=0;
  return block.split('\n').map(line=>{
   if(/^BEGIN:/i.test(line)){depth++;return line}if(/^END:/i.test(line)){depth--;return line}
   if(depth!==1)return line;
   if(/^(?:DTSTART|DTEND|RECURRENCE-ID|EXDATE)(?:[;:])/i.test(line)){
    const match=/^(DTSTART|DTEND|RECURRENCE-ID|EXDATE);VALUE=DATE:(.+)$/i.exec(line);
    if(!match){invalid=true;return line}
    const values=match[2].split(',');if(match[1].toUpperCase()!=='EXDATE'&&values.length!==1){invalid=true;return line}
    for(const value of values){const m=/^(\d{4})(\d{2})(\d{2})$/.exec(value);if(!m||davCalendarDateValue(m[1]+'-'+m[2]+'-'+m[3])===null)invalid=true}
    return match[1]+':'+values.map(value=>value+'T000000Z').join(',');
   }
   if(/^RRULE:/i.test(line))return line.replace(/(RRULE:|;)UNTIL=([^;]+)/i,(part,prefix,value)=>{
    const m=/^(\d{4})(\d{2})(\d{2})$/.exec(value);if(!m||davCalendarDateValue(m[1]+'-'+m[2]+'-'+m[3])===null){invalid=true;return part}
    return prefix+'UNTIL='+value+'T000000Z';
   });
   return line;
  }).join('\n');
 });
 if(invalid)return null;
 const source=davCalendarWeeklySeriesTiming(normalized,{throwOnLimit});if(!source)return null;
 const days=source.durationMs/86400000;if(!Number.isSafeInteger(days)||days<=0)return null;
 const date=value=>value.slice(0,10);
 return {...source,type:'date',dateSeries:true,start:date(source.start),end:date(source.end),durationDays:days,duration:'P'+days+'D',until:source.until?date(source.until):undefined,
  affected:source.affected.map(date),excluded:source.excluded.map(date),overrides:source.overrides.map(item=>({recurrenceId:date(item.recurrenceId),start:date(item.start),end:date(item.end)}))};
}

function dateSeriesEnd(start,days){
 try{return davCalendarDateShift(start,days)}catch{return null}
}
function dateOccurrenceSource(data,uid,recurrenceId){
 const source=davCalendarDateSeriesTiming(data,{throwOnLimit:true});
 if(!source||source.uid!==uid||davCalendarDateValue(recurrenceId)===null)bad();
 if(source.excluded.includes(recurrenceId))throw Object.assign(new Error('Dieses DATE-Vorkommen ist durch EXDATE ausgeschlossen.'),{code:'excluded'});
 const previous=source.overrides.find(item=>item.recurrenceId===recurrenceId);
 if(!previous&&!source.affected.includes(recurrenceId))bad();
 const standardEnd=dateSeriesEnd(recurrenceId,source.durationDays);if(!standardEnd)bad();
 return {source,previous,standardEnd};
}
export function rewriteDavCalendarDateSeriesDuration(data,{uid,duration}={}){
 const source=davCalendarDateSeriesTiming(data,{throwOnLimit:true});
 const match=typeof duration==='string'&&duration.length<=100&&/^\+?P(\d+)(D|W)$/i.exec(duration);
 const days=match?Number(match[1])*(match[2].toUpperCase()==='W'?7:1):0;
 if(!source||source.uid!==uid||!source.affected.length||!Number.isSafeInteger(days)||days<=0)bad();
 const end=dateSeriesEnd(source.start,days);if(!end||source.affected.some(start=>!dateSeriesEnd(start,days)))bad();
 const {entries}=calendarTargets(data,'DTEND'),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);if(!entry?.text)bad();
 const line=entry.text,rendered=line.prefix+':'+end.replace(/-/g,'')+line.tail;
 const next=data.slice(0,line.start)+rendered+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarDateSeriesTiming(next))bad();
 return {data:days===source.durationDays?data:next,uid,changed:days!==source.durationDays,preview:[
  source.affected.length+' ganztägige Vorkommen: '+days+' Kalendertag(e), zuvor '+source.durationDays+'.',
  ...source.affected.map(start=>start+': bis einschließlich '+dateSeriesEnd(start,source.durationDays-1)+' → '+dateSeriesEnd(start,days-1)+' (DTEND ausschließlich '+dateSeriesEnd(start,days)+')'),
  ...source.excluded.map(date=>'Ausgeschlossen (unverändert): '+date),
  ...source.overrides.map(item=>'Einzelausnahme (unverändert): '+item.recurrenceId+' → '+item.start+' bis einschließlich '+dateSeriesEnd(item.end,-1)),
  'DATE-Typen, Serienbeginn, RRULE, EXDATE und RECURRENCE-ID-Komponenten bleiben unverändert.'
 ]};
}
export function rewriteDavCalendarDateInstanceTime(data,{uid,recurrenceId,start,end}={}){
 const {source,previous,standardEnd}=dateOccurrenceSource(data,uid,recurrenceId);
 if(davCalendarDateValue(start)===null||davCalendarDateValue(end)===null||end<=start)bad();
 const before=previous||{start:recurrenceId,end:standardEnd};if(before.start===start&&before.end===end)return {data,uid,changed:false};
 const compact=value=>value.replace(/-/g,'');
 const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND');
 const match=entry=>entry.uid===uid&&(previous?entry.recurrenceId?.value===compact(recurrenceId):!entry.recurrenceId);
 const first=starts.entries.find(match),last=ends.entries.find(match);if(!first?.text||!last?.text)bad();
 const replacements=[{line:first.text,text:first.text.prefix+':'+compact(start)+first.text.tail},{line:last.text,text:last.text.prefix+':'+compact(end)+last.text.tail}];let next;
 if(previous){next=data;for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end)}
 else{next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:first.text.prefix.replace(/^DTSTART/i,'RECURRENCE-ID')+':'+compact(recurrenceId),newline:starts.newline})}
 if(encode.encode(next).length>maxBytes||!davCalendarDateSeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliches DATE-Vorkommen: '+recurrenceId,
  'Bisher: '+before.start+' bis einschließlich '+dateSeriesEnd(before.end,-1),
  'Neu: '+start+' bis einschließlich '+dateSeriesEnd(end,-1)+' (DTEND ausschließlich '+end+')',
  previous?'Bestehende DATE-Ausnahme aktualisieren.':'Neue DATE-Ausnahme mit ursprünglicher DATE-RECURRENCE-ID anlegen; Inhalt und Alarme werden übernommen.',
  'Serienmaster, DATE-EXDATE und alle anderen Ausnahmen bleiben unverändert. Keine Zeitzonenumdeutung.'
 ]};
}
export function rewriteDavCalendarDateInstanceReset(data,{uid,recurrenceId}={}){
 const {previous,standardEnd}=dateOccurrenceSource(data,uid,recurrenceId);if(!previous)bad();
 const {entries}=calendarTargets(data),entry=entries.find(item=>item.uid===uid&&item.recurrenceId?.value===recurrenceId.replace(/-/g,''));if(!entry?.begin||!entry.end)bad();
 const next=data.slice(0,entry.begin.start)+data.slice(entry.end.end);if(!davCalendarDateSeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliches DATE-Vorkommen: '+recurrenceId,
  'Aktuelle Ausnahme: '+previous.start+' bis einschließlich '+dateSeriesEnd(previous.end,-1),
  'Serientermin danach: '+recurrenceId+' bis einschließlich '+dateSeriesEnd(standardEnd,-1)+' (DTEND ausschließlich '+standardEnd+')',
  'Nur diese DATE-Ausnahme entfernen. Eigene Inhalte, Anlagenverweise und Alarme entfallen; danach gelten die Seriendaten.',
  'Serienmaster, ursprüngliche DATE-Typen, EXDATE und andere Ausnahmen bleiben unverändert.'
 ]};
}

export function davCalendarStoredDurationSeriesTiming(data,{throwOnLimit=false}={}){
 if(!davCalendarEditContent(data))return null;
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').replace(/\r\n?|\n/g,'\n');
 let invalid=false,masterDuration=null;
 const normalized=unfolded.replace(/^BEGIN:VEVENT[ \t]*\n[\s\S]*?^END:VEVENT[ \t]*$/gim,block=>{
  let depth=0;const fields=[];
  for(const line of block.split('\n')){
   if(/^BEGIN:/i.test(line))depth++;else if(/^END:/i.test(line))depth--;
   else if(depth===1)fields.push(line);
  }
  const durations=fields.filter(line=>/^DURATION(?:[;:])/i.test(line));
  const detached=fields.some(line=>/^RECURRENCE-ID(?:[;:])/i.test(line));
  if(!durations.length){if(!detached)invalid=true;return block}
  const starts=fields.filter(line=>/^DTSTART(?:[;:])/i.test(line));
  if(durations.length!==1||starts.length!==1||fields.some(line=>/^DTEND(?:[;:])/i.test(line))){invalid=true;return block}
  const sample=['BEGIN:VCALENDAR','VERSION:2.0','BEGIN:VEVENT','UID:duration-sample',starts[0],durations[0],'END:VEVENT','END:VCALENDAR'].join('\n');
  const timing=davCalendarDurationTiming(sample);if(!timing){invalid=true;return block}
  if(!detached){if(masterDuration)invalid=true;masterDuration=timing}
  const endLine=timing.type==='date'?'DTEND;VALUE=DATE:'+timing.end.replace(/-/g,''):'DTEND:'+timing.end.replace(/[-:]/g,'').replace('.000','');
  depth=0;
  return block.split('\n').map(line=>{
   if(/^BEGIN:/i.test(line))depth++;else if(/^END:/i.test(line))depth--;
   return depth===1&&/^DURATION(?:[;:])/i.test(line)?endLine:line;
  }).join('\n');
 });
 if(invalid||!masterDuration)return null;
 const source=masterDuration.type==='date'?davCalendarDateSeriesTiming(normalized,{throwOnLimit}):davCalendarWeeklySeriesTiming(normalized,{throwOnLimit});
 return source?{...source,storedDuration:true,duration:masterDuration.duration,durationMs:masterDuration.durationMs}:null;
}

export function rewriteDavCalendarStoredSeriesDuration(data,{uid,duration}={}){
 const source=davCalendarStoredDurationSeriesTiming(data,{throwOnLimit:true});
 if(!source||source.uid!==uid||!source.affected.length||typeof duration!=='string'||duration.length>100||/[\r\n]/.test(duration))bad();
 const startLine=source.type==='date'?'DTSTART;VALUE=DATE:'+source.start.replace(/-/g,''):'DTSTART:'+source.start.replace(/[-:]/g,'').replace('.000','');
 const sample=['BEGIN:VCALENDAR','VERSION:2.0','BEGIN:VEVENT','UID:duration-sample',startLine,'DURATION:'+duration,'END:VEVENT','END:VCALENDAR'].join('\r\n');
 const timing=davCalendarDurationTiming(sample);if(!timing||timing.type!==source.type)bad();
 const affected=source.affected.map(start=>({start,before:davCalendarDurationEnd(source,start),end:davCalendarDurationEnd(timing,start)}));
 if(affected.some(item=>!item.before||!item.end))bad();
 const {entries}=calendarTargets(data,'DURATION'),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);if(!entry?.text)bad();
 const line=entry.text,next=data.slice(0,line.start)+line.prefix+':'+duration+line.tail+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarStoredDurationSeriesTiming(next))bad();
 const label=value=>source.type==='date'?dateSeriesEnd(value,-1):value;
 const endLabel=source.type==='date'?'bis einschließlich ':'Ende ';
 return {data:timing.durationMs===source.durationMs?data:next,uid,changed:timing.durationMs!==source.durationMs,preview:[
  affected.length+' reguläre Vorkommen: gespeicherte DURATION ändern. Beginn und Wiederholungsregel bleiben unverändert.',
  'Neue Dauer: '+duration+' (zuvor '+source.duration+'). '+(source.type==='date'?'Ganztägige Kalendertage, ohne Zeitzonenumdeutung.':'Alle Zeiten in UTC.'),
  ...affected.map(item=>item.start+': '+endLabel+label(item.before)+' → '+label(item.end)+(source.type==='date'?' (DTEND-Äquivalent ausschließlich '+item.end+')':'')),
  ...source.excluded.map(start=>'Ausgeschlossen (unverändert): '+start),
  ...source.overrides.map(item=>'Einzelausnahme (unverändert): '+item.recurrenceId+' → '+item.start+' – '+label(item.end)),
  'Allein die gespeicherte Master-DURATION wird ersetzt; kein DTEND wird eingefügt. Ausnahmen, Ausschlüsse und Alarmbezüge bleiben bytegenau erhalten.'
 ]};
}

function storedDurationOccurrence(data,uid,recurrenceId){
 const source=davCalendarStoredDurationSeriesTiming(data,{throwOnLimit:true});if(!source||source.uid!==uid)bad();
 if(source.type==='date'){if(davCalendarDateValue(recurrenceId)===null)bad()}else utcCalendarInstant(recurrenceId);
 if(source.excluded.includes(recurrenceId))throw Object.assign(new Error('Dieses Vorkommen ist durch EXDATE ausgeschlossen. Es wird nicht automatisch wiederhergestellt.'),{code:'excluded'});
 const previous=source.overrides.find(item=>item.recurrenceId===recurrenceId);if(!previous&&!source.affected.includes(recurrenceId))bad();
 const standardEnd=davCalendarDurationEnd(source,recurrenceId);if(!standardEnd)bad();
 return {source,previous,standardEnd};
}
export function rewriteDavCalendarStoredDurationInstance(data,{uid,recurrenceId,start,end}={}){
 const {source,previous,standardEnd}=storedDurationOccurrence(data,uid,recurrenceId),date=source.type==='date';
 if(date){if(davCalendarDateValue(start)===null||davCalendarDateValue(end)===null)bad()}else{utcCalendarInstant(start);utcCalendarInstant(end)}
 if(end<=start)bad();const before=previous||{start:recurrenceId,end:standardEnd};
 if(before.start===start&&before.end===end)return {data,uid,changed:false};
 const instant=value=>date?davCalendarDateValue(value):Date.parse(value),durationMs=instant(end)-instant(start),beforeDuration=instant(before.end)-instant(before.start);
 const duration=date?'P'+durationMs/86400000+'D':'PT'+durationMs/1000+'S',compact=value=>value.replace(/[-:]/g,'').replace('.000','');
 const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND'),durations=calendarTargets(data,'DURATION');
 const match=entry=>entry.uid===uid&&(previous?entry.recurrenceId?.value===compact(recurrenceId):!entry.recurrenceId);
 const first=starts.entries.find(match),last=ends.entries.find(match),stored=durations.entries.find(match);
 if(!first?.text||Boolean(last?.text)===Boolean(stored?.text))bad();
 const replacements=[{line:first.text,text:first.text.prefix+':'+compact(start)+first.text.tail}];
 if(last?.text)replacements.push({line:last.text,text:last.text.prefix+':'+compact(end)+last.text.tail});
 else if(durationMs!==beforeDuration)replacements.push({line:stored.text,text:stored.text.prefix+':'+duration+stored.text.tail});
 let next;
 if(previous){next=data;for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end)}
 else{next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:(date?first.text.prefix.replace(/^DTSTART/i,'RECURRENCE-ID'):'RECURRENCE-ID')+':'+compact(recurrenceId),newline:starts.newline})}
 if(encode.encode(next).length>maxBytes||!davCalendarStoredDurationSeriesTiming(next))bad();
 const label=value=>date?dateSeriesEnd(value,-1):value;
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche Instanzkennung'+(date?' (DATE)':' (UTC)')+': '+recurrenceId,
  'Bisher: '+before.start+' – '+label(before.end),
  'Neu: '+start+(date?' bis einschließlich ':' – ')+label(end)+(date?' (Ende ausschließlich '+end+')':' (UTC)'),
  last?.text?'Die bestehende Ausnahme behält ihr DTEND.':durationMs===beforeDuration?'Gespeicherte DURATION bleibt bytegenau erhalten.':'DURATION dieser Ausnahme wird ausdrücklich auf '+duration+' geändert.',
  previous?'Bestehende Einzelausnahme aktualisieren.':'Neue Ausnahme aus dem Master mit ursprünglicher Instanzkennung; Inhalt und Alarme werden übernommen.',
  'Serienmaster, EXDATE und alle anderen Ausnahmen bleiben bytegenau unverändert.'
 ]};
}
export function rewriteDavCalendarStoredDurationReset(data,{uid,recurrenceId}={}){
 const {source,previous,standardEnd}=storedDurationOccurrence(data,uid,recurrenceId);if(!previous)bad();
 const compact=recurrenceId.replace(/[-:]/g,'').replace('.000','');
 const {entries}=calendarTargets(data),entry=entries.find(item=>item.uid===uid&&item.recurrenceId?.value===compact);if(!entry?.begin||!entry.end)bad();
 const next=data.slice(0,entry.begin.start)+data.slice(entry.end.end);if(!davCalendarStoredDurationSeriesTiming(next))bad();
 const label=value=>source.type==='date'?dateSeriesEnd(value,-1):value;
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche Instanzkennung'+(source.type==='date'?' (DATE)':' (UTC)')+': '+recurrenceId,
  'Aktuelle Ausnahme: '+previous.start+' – '+label(previous.end),
  'Serientermin danach: '+recurrenceId+(source.type==='date'?' bis einschließlich ':' – ')+label(standardEnd),
  'Master-DURATION bleibt '+source.duration+'. Nur diese Ausnahme entfernen; eigene Inhalte, Anlagenverweise und Alarme entfallen.',
  'Master, EXDATE und alle anderen Ausnahmen bleiben bytegenau unverändert.'
 ]};
}

export function davCalendarNominalDuration(duration){
 if(typeof duration!=='string'||duration.length>100||/[\r\n]/.test(duration))return null;
 const sample=['BEGIN:VCALENDAR','VERSION:2.0','BEGIN:VEVENT','UID:nominal','DTSTART:20000101T000000Z','DURATION:'+duration,'END:VEVENT','END:VCALENDAR'].join('\n');
 const timing=davCalendarDurationTiming(sample);if(!timing)return null;
 const match=/^\+?P(?:(\d+)W|(?:(\d+)D)?(?:T(?=\d)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?)$/i.exec(duration);
 if(!match)return null;
 const [weeks,days,hours,minutes,seconds]=match.slice(1).map(value=>Number(value||0));
 return {days:weeks*7+days,milliseconds:(hours*3600+minutes*60+seconds)*1000,durationMs:timing.durationMs};
}
export function davCalendarNamedNominalEnd(start,zone,duration){
 const parts=davCalendarNominalDuration(duration),begin=davNamedTimeInstant(start,zone);if(!parts||begin===null)return null;
 const wall=Date.parse(start+'.000Z')+parts.days*86400000;
 if(!Number.isFinite(wall)||!Number.isFinite(+new Date(wall)))return null;
 const dayWall=new Date(wall).toISOString().slice(0,19);if(!/^\d{4}-/.test(dayWall))return null;
 const dayInstant=davNamedTimeInstant(dayWall,zone);if(dayInstant===null)return null;
 const instant=dayInstant+parts.milliseconds,end=davNamedTimeWall(instant,zone);
 if(!end||end<'1996-'||davNamedTimeInstant(end,zone)!==instant)return null;
 return {end,instant,days:parts.days,milliseconds:parts.milliseconds};
}
export function davCalendarNamedStoredDurationSeriesTiming(data,{throwOnLimit=false}={}){
 if(!davCalendarEditContent(data))return null;
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').replace(/\r\n?|\n/g,'\n');
 let invalid=false,timeInvalid=false,master=null,problemZone='der Terminzone';const overrideDurations=[];
 const normalized=unfolded.replace(/^BEGIN:VEVENT[ \t]*\n[\s\S]*?^END:VEVENT[ \t]*$/gim,block=>{
  let depth=0;const fields=[];
  for(const line of block.split('\n')){
   if(/^BEGIN:/i.test(line))depth++;else if(/^END:/i.test(line))depth--;
   else if(depth===1)fields.push(line);
  }
  const durations=fields.filter(line=>/^DURATION(?:[;:])/i.test(line)),detached=fields.some(line=>/^RECURRENCE-ID(?:[;:])/i.test(line));
  if(!durations.length){if(!detached)invalid=true;return block}
  const starts=fields.filter(line=>/^DTSTART(?:[;:])/i.test(line));
  if(durations.length!==1||!/^DURATION:/i.test(durations[0])||starts.length!==1||fields.some(line=>/^DTEND(?:[;:])/i.test(line))){invalid=true;return block}
  const property=davCalendarZonedProperty(starts[0]),duration=durations[0].slice(9),parts=davCalendarNominalDuration(duration);
  if(!property||!parts){invalid=true;return block}problemZone=property.zone;
  const match=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(property.values[0]);
  if(!match){invalid=true;return block}
  const start=match[1]+'-'+match[2]+'-'+match[3]+'T'+match[4]+':'+match[5]+':'+match[6];
  const finish=davCalendarNamedNominalEnd(start,property.zone,duration);if(start<'1996-'||!finish){timeInvalid=true;return block}
  if(!detached){if(master)invalid=true;master={zone:property.zone,start,duration,parts}}
  else{const rid=davCalendarZonedProperty(fields.find(line=>/^RECURRENCE-ID(?:[;:])/i.test(line))||'');const value=rid?.values?.[0];if(value&&/^\d{8}T\d{6}$/.test(value))overrideDurations.push({recurrenceWall:value.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/,'$1-$2-$3T$4:$5:$6'),duration})}
  const endLine=starts[0].slice(0,starts[0].indexOf(':')).replace(/^DTSTART/i,'DTEND')+':'+finish.end.replace(/[-:]/g,'');
  depth=0;return block.split('\n').map(line=>{
   if(/^BEGIN:/i.test(line))depth++;else if(/^END:/i.test(line))depth--;
   return depth===1&&/^DURATION(?:[;:])/i.test(line)?endLine:line;
  }).join('\n');
 });
 const rejectTime=()=>{if(throwOnLimit)throw Object.assign(new Error('Eine nominale Dauer führt in '+problemZone+' zu einer nicht vorhandenen oder mehrdeutigen Ortszeit.'),{code:'zoneTime',zone:problemZone});return null};
 if(invalid||!master&&!timeInvalid)return null;if(timeInvalid)return rejectTime();
 const source=davCalendarBerlinSeriesTiming(normalized,{throwOnLimit});if(!source)return null;
 problemZone=source.zone;
 if(source.affected.some(start=>!davCalendarNamedNominalEnd(start,source.zone,master.duration)))return rejectTime();
 return {...source,type:'namedDurationSeries',overrideDurations,storedDuration:true,nominalDuration:true,duration:master.duration,durationMs:master.parts.durationMs,nominalDays:master.parts.days,exactMilliseconds:master.parts.milliseconds};
}

export function rewriteDavCalendarNamedStoredSeriesDuration(data,{uid,zone,duration}={}){
 const source=davCalendarNamedStoredDurationSeriesTiming(data,{throwOnLimit:true}),parts=davCalendarNominalDuration(duration);
 if(!source||source.uid!==uid||source.zone!==zone||!source.affected.length||!parts)bad();
 const affected=source.affected.map(start=>({start,before:davCalendarNamedNominalEnd(start,zone,source.duration),after:davCalendarNamedNominalEnd(start,zone,duration)}));
 if(!davCalendarNamedNominalEnd(source.start,zone,duration)||affected.some(item=>!item.before||!item.after))throw Object.assign(new Error('Die nominale Dauer führt zu einer nicht vorhandenen oder mehrdeutigen Ortszeit.'),{code:'zoneTime'});
 const {entries}=calendarTargets(data,'DURATION'),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);if(!entry?.text)bad();
 const line=entry.text,next=data.slice(0,line.start)+line.prefix+':'+duration+line.tail+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarNamedStoredDurationSeriesTiming(next))bad();
 const same=parts.days===source.nominalDays&&parts.milliseconds===source.exactMilliseconds;
 return {data:same?data:next,uid,changed:!same,preview:[
  affected.length+' reguläre Vorkommen: gespeicherte nominale DURATION in '+zone+' ändern.',
  'Neu: '+duration+' (zuvor '+source.duration+'). Zuerst '+parts.days+' Kalendertag(e) in der Terminzone, danach '+parts.milliseconds/1000+' verstrichene Sekunden.',
  ...affected.map(item=>item.start+' '+zone+': Ende '+item.before.end+' → '+item.after.end+' (UTC '+new Date(item.after.instant).toISOString()+', tatsächlich '+(item.after.instant-davNamedTimeInstant(item.start,zone))/1000+' Sekunden)'),
  ...source.excluded.map(start=>'Ausgeschlossen (unverändert): '+start+' '+zone),
  ...source.overrides.map(item=>'Einzelausnahme (unverändert): '+item.recurrenceId+' '+zone+' → '+item.start+' – '+item.end),
  'Nur Master-DURATION ersetzen. DTSTART, Original-TZID, EXDATE, RECURRENCE-ID, andere Komponenten und Alarmbezüge bleiben bytegenau; kein DTEND und keine UTC-Rebase.'
 ]};
}

export function davCalendarNamedStoredOccurrenceTiming(source,wall){
 if(!source?.nominalDuration||!source.zone)return null;
 const previous=source.overrides.find(item=>item.recurrenceId===wall);
 if(!previous&&!source.affected.includes(wall))return null;
 const standard=davCalendarNamedNominalEnd(wall,source.zone,source.duration);if(!previous&&!standard)return null;
 const before=previous||{start:wall,end:standard.end};
 const stored=previous?source.overrideDurations.find(item=>item.recurrenceWall===wall)?.duration:source.duration;
 const elapsed=davNamedTimeInstant(before.end,source.zone)-davNamedTimeInstant(before.start,source.zone);
 if(!Number.isSafeInteger(elapsed)||elapsed<=0)return null;
 return {...before,zone:source.zone,duration:stored||'PT'+elapsed/1000+'S',storedEnd:!stored,standardEnd:standard?.end||null};
}

function namedStoredDurationOccurrence(data,uid,zone,recurrenceId,recurrenceWall){
 const source=davCalendarNamedStoredDurationSeriesTiming(data,{throwOnLimit:true});if(!source||source.uid!==uid||source.zone!==zone)bad();
 const wall=davCalendarBerlinOccurrence(source,recurrenceId,recurrenceWall);if(!wall)bad();
 if(source.excluded.includes(wall))throw Object.assign(new Error('Dieses Vorkommen ist durch EXDATE ausgeschlossen.'),{code:'excluded'});
 const timing=davCalendarNamedStoredOccurrenceTiming(source,wall);if(!timing)bad();
 return {source,wall,timing,previous:source.overrides.find(item=>item.recurrenceId===wall)};
}
export function rewriteDavCalendarNamedStoredDurationInstance(data,{uid,zone,recurrenceId,recurrenceWall,start,end,preserveDuration}={}){
 const {source,wall,timing,previous}=namedStoredDurationOccurrence(data,uid,zone,recurrenceId,recurrenceWall);
 if(typeof preserveDuration!=='boolean'||preserveDuration&&end!==undefined||typeof start!=='string'||start<'1996-')bad();
 const begin=davNamedTimeInstant(start,zone);if(begin===null)throw Object.assign(new Error('Die Startzeit ist nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 let finish,duration;
 if(preserveDuration){finish=davCalendarNamedNominalEnd(start,zone,timing.duration);duration=timing.duration}
 else{
  if(typeof end!=='string'||end<'1996-')bad();const instant=davNamedTimeInstant(end,zone);
  if(instant!==null&&instant>begin){finish={end,instant};duration='PT'+(instant-begin)/1000+'S'}
 }
 if(!finish)throw Object.assign(new Error('Die gewählte Dauer/Endzeit führt zu einer nicht vorhandenen, mehrdeutigen oder ungültigen Ortszeit.'),{code:'zoneTime'});
 const priorParts=davCalendarNominalDuration(timing.duration),nextParts=davCalendarNominalDuration(duration);
 if(!priorParts||!nextParts)bad();
 const sameDuration=priorParts.days===nextParts.days&&priorParts.milliseconds===nextParts.milliseconds;
 if(start===timing.start&&finish.end===timing.end&&(timing.storedEnd||sameDuration))return {data,uid,changed:false};
 const compact=value=>value.replace(/[-:]/g,'');
 const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND'),durations=calendarTargets(data,'DURATION');
 const match=entry=>entry.uid===uid&&(previous?entry.recurrenceId?.value===compact(wall):!entry.recurrenceId);
 const first=starts.entries.find(match),last=ends.entries.find(match),stored=durations.entries.find(match);if(!first?.text||Boolean(last?.text)===Boolean(stored?.text))bad();
 const replacements=[{line:first.text,text:first.text.prefix+':'+compact(start)+first.text.tail}];
 if(last?.text)replacements.push({line:last.text,text:last.text.prefix+':'+compact(finish.end)+last.text.tail});
 else if(!preserveDuration&&!sameDuration)replacements.push({line:stored.text,text:stored.text.prefix+':'+duration+stored.text.tail});
 let next;
 if(previous){next=data;for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end)}
 else{next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:first.text.prefix.replace(/^DTSTART/i,'RECURRENCE-ID')+':'+compact(wall),newline:starts.newline})}
 if(encode.encode(next).length>maxBytes||!davCalendarNamedStoredDurationSeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche Instanz: '+wall+' '+zone+' (Projektor-ID '+recurrenceId+')',
  'Bisher: '+timing.start+' – '+timing.end+' '+zone,
  'Neu: '+start+' – '+finish.end+' '+zone+' (UTC '+new Date(begin).toISOString()+' – '+new Date(finish.instant).toISOString()+')',
  preserveDuration?(timing.storedEnd?'Bestehendes DTEND beibehalten; ursprüngliche tatsächliche Dauer '+timing.duration+'.':'Gespeicherte DURATION '+timing.duration+' nominal/real bytegenau beibehalten.'):(timing.storedEnd?'Bestehende Ausnahme behält DTEND.':'Dauer dieser Ausnahme ausdrücklich als verstrichene Zeit '+duration+' festlegen; keine stillschweigende Kalendertagannahme.'),
  'Tatsächlich '+(finish.instant-begin)/1000+' Sekunden. '+(previous?'Vorhandene Ausnahme ändern.':'Neue Ausnahme aus dem Master, Inhalt und Alarme übernehmen.'),
  'Master, ursprüngliche lokale RECURRENCE-ID/TZID, EXDATE und alle anderen Ausnahmen bleiben bytegenau unverändert.'
 ]};
}
export function rewriteDavCalendarNamedStoredDurationReset(data,{uid,zone,recurrenceId,recurrenceWall}={}){
 const {wall,timing,previous,source}=namedStoredDurationOccurrence(data,uid,zone,recurrenceId,recurrenceWall);if(!previous)bad();
 const finish=davCalendarNamedNominalEnd(wall,zone,source.duration);if(!finish)throw Object.assign(new Error('Der ursprüngliche Serientermin führt zu einer nicht vorhandenen oder mehrdeutigen Endzeit.'),{code:'zoneTime'});
 const {entries}=calendarTargets(data),entry=entries.find(item=>item.uid===uid&&item.recurrenceId?.value===wall.replace(/[-:]/g,''));if(!entry?.begin||!entry.end)bad();
 const next=data.slice(0,entry.begin.start)+data.slice(entry.end.end);if(!davCalendarNamedStoredDurationSeriesTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche Instanz: '+wall+' '+zone+' (Projektor-ID '+recurrenceId+')',
  'Aktuelle Ausnahme: '+timing.start+' – '+timing.end+' '+zone,
  'Serientermin danach: '+wall+' – '+finish.end+' '+zone+' (UTC-Ende '+new Date(finish.instant).toISOString()+')',
  'Master-DURATION '+source.duration+' mit ursprünglicher nominaler/realer Bedeutung. Nur diese Ausnahme entfernen; eigene Inhalte, Anlagenverweise und Alarme entfallen.',
  'Master, Original-TZID, EXDATE und alle anderen Ausnahmen bleiben bytegenau unverändert.'
 ]};
}

export function davCalendarFloatingValue(value){
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(value))return null;
 const reference=Date.parse(value+'.000Z');
 return Number.isFinite(reference)&&new Date(reference).toISOString()===value+'.000Z'?reference:null;
}
export function davCalendarFloatingTiming(data){
 const content=davCalendarEditContent(data);if(!content||/^METHOD(?:[;:])/im.test(content))return null;
 const stack=[],values={};let count=0;
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):(.+)$/i.exec(line);
  if(marker){
   if(marker[1].toUpperCase()==='BEGIN'){const component=marker[2].toUpperCase();if(component==='VEVENT'&&(stack.length!==1||++count!==1))return null;stack.push(component)}
   else stack.pop();continue;
  }
  if(stack.length!==2||stack[1]!=='VEVENT')continue;
  if(/^(?:DURATION|RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID)(?:[;:])/i.test(line))return null;
  if(/^STATUS(?:;[^:]*)?:CANCELLED[ \t]*$/i.test(line))return null;
  if(!/^DT(?:START|END)(?:[;:])/i.test(line))continue;
  const match=/^(DTSTART|DTEND)(?:;VALUE=DATE-TIME)?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/i.exec(line);
  if(!match||values[match[1].toUpperCase()])return null;
  const value=match[2]+'-'+match[3]+'-'+match[4]+'T'+match[5]+':'+match[6]+':'+match[7];
  if(davCalendarFloatingValue(value)===null)return null;values[match[1].toUpperCase()]=value;
 }
 return count===1&&values.DTSTART&&values.DTEND&&values.DTEND>values.DTSTART?{type:'floating',start:values.DTSTART,end:values.DTEND}:null;
}

export function rewriteDavCalendarFloatingTime(data,{uid,start,end,viewZone}={}){
 const source=davCalendarFloatingTiming(data);
 if(!source||davCalendarFloatingValue(start)===null||davCalendarFloatingValue(end)===null||end<=start||!davCalendarKnownIanaZone(viewZone))bad();
 const begin=davNamedTimeInstant(start,viewZone),finish=davNamedTimeInstant(end,viewZone);
 if(begin===null||finish===null||finish<=begin)throw Object.assign(new Error('Eine Ziel-Ortszeit ist in der aktuellen Prüfzone nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 const replacements=[];
 for(const name of ['DTSTART','DTEND']){
  const {entries}=calendarTargets(data,name),entry=entries[0];if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!entry.text)bad();
  const line=entry.text,value=name==='DTSTART'?start:end;replacements.push({line,text:line.prefix+':'+value.replace(/[-:]/g,'')+line.tail});
 }
 let next=data;for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarFloatingTiming(next))bad();
 return {data:source.start===start&&source.end===end?data:next,uid,changed:source.start!==start||source.end!==end,preview:[
  'Ortszeiten ohne feste Zeitzone (floating): '+start+' – '+end,
  'Prüfzone nur für diese Vorschau: '+viewZone+' (aktuelle Darstellung).',
  'In dieser Prüfzone: UTC '+new Date(begin).toISOString()+' – '+new Date(finish).toISOString(),
  'Beim Wechsel der Anzeigezone bleiben die gespeicherten Ortszeiten gleich; ihre UTC-Zeitpunkte können sich ändern.',
  'Nur DTSTART/DTEND-Werte ersetzen. Kein Z/TZID einfügen; VALUE-Parameter, übrige Inhalte und Alarme bleiben bytegleich.'
 ]};
}

export function davCalendarFloatingDurationTiming(data){
 const content=davCalendarEditContent(data);if(!content||/^METHOD(?:[;:])/im.test(content))return null;
 const stack=[];let count=0,startLine=null,durationLine=null;
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):(.+)$/i.exec(line);
  if(marker){if(marker[1].toUpperCase()==='BEGIN'){const component=marker[2].toUpperCase();if(component==='VEVENT'&&(stack.length!==1||++count!==1))return null;stack.push(component)}else stack.pop();continue}
  if(stack.length!==2||stack[1]!=='VEVENT')continue;
  if(/^(?:DTEND|RRULE|EXRULE|RDATE|EXDATE|RECURRENCE-ID)(?:[;:])/i.test(line)||/^STATUS(?:;[^:]*)?:CANCELLED[ \t]*$/i.test(line))return null;
  if(/^DTSTART(?:[;:])/i.test(line)){if(startLine)return null;startLine=line}
  if(/^DURATION(?:[;:])/i.test(line)){if(durationLine||!/^DURATION:/i.test(line))return null;durationLine=line}
 }
 const match=/^DTSTART(?:;VALUE=DATE-TIME)?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/i.exec(startLine||'');
 if(count!==1||!match||!durationLine)return null;
 const start=match[1]+'-'+match[2]+'-'+match[3]+'T'+match[4]+':'+match[5]+':'+match[6],duration=durationLine.slice(9),parts=davCalendarNominalDuration(duration);
 if(davCalendarFloatingValue(start)===null||start<'1996-'||!parts||parts.days>10000||parts.milliseconds>86400000*10000)return null;
 return {type:'floatingDuration',floatingDuration:true,nominalDuration:true,start,duration,durationMs:parts.durationMs,nominalDays:parts.days,exactMilliseconds:parts.milliseconds};
}

function floatingDurationPreview(source,start,duration,viewZone){
 if(!davCalendarKnownIanaZone(viewZone)||davCalendarFloatingValue(start)===null||start<'1996-')bad();
 const finish=davCalendarNamedNominalEnd(start,viewZone,duration);if(!finish)throw Object.assign(new Error('Die lokale Start-, Zwischen- oder Endzeit ist in der Prüfzone nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 return [
  'Floating-Ortsbeginn: '+start+'; gespeicherte DURATION '+duration,
  'Kalendertage zuerst in der jeweiligen Ortszone, danach präzise verstrichene Zeit. Kein Z/TZID wird gespeichert.',
  'Prüfzone nur für diese Vorschau: '+viewZone+'; Ende dort '+finish.end+' (UTC '+new Date(finish.instant).toISOString()+')',
  'In dieser Prüfzone tatsächlich '+(finish.instant-davNamedTimeInstant(start,viewZone))/1000+' Sekunden. Beim Zonenwechsel bleiben Floating-Beginn und DURATION erhalten; das Ortsende kann bei präzisen Stunden über DST abweichen.',
  'Nur das gewählte Feld ändern. Andere Inhalte und Alarmbezüge bleiben bytegleich; kein DTEND wird eingefügt.'
 ];
}
export function rewriteDavCalendarFloatingDurationStart(data,{uid,start,viewZone}={}){
 const source=davCalendarFloatingDurationTiming(data);if(!source)bad();const preview=floatingDurationPreview(source,start,source.duration,viewZone);
 const {entries}=calendarTargets(data,'DTSTART'),entry=entries[0];if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!entry.text)bad();
 const line=entry.text,next=data.slice(0,line.start)+line.prefix+':'+start.replace(/[-:]/g,'')+line.tail+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarFloatingDurationTiming(next))bad();
 return {data:source.start===start?data:next,uid,changed:source.start!==start,preview:['Ursprüngliche DURATION '+source.duration+' bleibt bytegenau; Beginn '+source.start+' → '+start,...preview]};
}
export function rewriteDavCalendarFloatingDurationValue(data,{uid,duration,viewZone}={}){
 const source=davCalendarFloatingDurationTiming(data),parts=davCalendarNominalDuration(duration);if(!source||!parts||parts.days>10000||parts.milliseconds>86400000*10000)bad();
 const preview=floatingDurationPreview(source,source.start,duration,viewZone);
 const {entries}=calendarTargets(data,'DURATION'),entry=entries[0];if(entries.length!==1||entry.uid!==uid||entry.recurrenceId||!entry.text)bad();
 const line=entry.text,next=data.slice(0,line.start)+line.prefix+':'+duration+line.tail+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarFloatingDurationTiming(next))bad();
 const same=parts.days===source.nominalDays&&parts.milliseconds===source.exactMilliseconds;
 return {data:same?data:next,uid,changed:!same,preview:['Beginn '+source.start+' unverändert; DURATION '+source.duration+' → '+duration,...preview]};
}

export function davCalendarFloatingDurationSeriesTiming(data,{throwOnLimit=false}={}){
 if(!davCalendarEditContent(data))return null;
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').replace(/\r\n?|\n/g,'\n');
 let invalid=false;const componentDurations=[];
 const normalized=unfolded.replace(/^BEGIN:VEVENT[ \t]*\n[\s\S]*?^END:VEVENT[ \t]*$/gim,block=>{
  let depth=0,recurrenceWall=null,duration=null;
  const result=block.split('\n').map(line=>{
   if(/^BEGIN:/i.test(line)){depth++;return line}if(/^END:/i.test(line)){depth--;return line}
   if(depth!==1)return line;
   if(/^DURATION:/i.test(line)){duration=line.slice(9);const parts=davCalendarNominalDuration(duration);if(!parts||parts.days>10000||parts.milliseconds>86400000*10000)invalid=true}
   if(/^(?:DTSTART|DTEND|RECURRENCE-ID|EXDATE)(?:[;:])/i.test(line)){
    const match=/^(DTSTART|DTEND|RECURRENCE-ID|EXDATE)(?:;VALUE=DATE-TIME)?:(.+)$/i.exec(line);if(!match){invalid=true;return line}
    const values=match[2].split(',');if(match[1].toUpperCase()!=='EXDATE'&&values.length!==1)invalid=true;
    const walls=values.map(value=>{const m=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(value);const wall=m&&m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6];if(!wall||davCalendarFloatingValue(wall)===null||wall<'1996-')invalid=true;return wall});
    if(match[1].toUpperCase()==='RECURRENCE-ID')recurrenceWall=walls[0];
    return match[1]+':'+values.map(value=>value+'Z').join(',');
   }
   if(/^RRULE:/i.test(line))return line.replace(/(RRULE:|;)UNTIL=([^;]+)/i,(part,prefix,value)=>{
    const m=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(value);const wall=m&&m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6];
    if(!wall||davCalendarFloatingValue(wall)===null){invalid=true;return part}return prefix+'UNTIL='+value+'Z';
   });
   return line;
  }).join('\n');
  if(duration)componentDurations.push({recurrenceWall,duration});return result;
 });
 if(invalid)return null;
 const source=davCalendarStoredDurationSeriesTiming(normalized,{throwOnLimit});if(!source||source.type!=='utc')return null;
 const local=value=>value.slice(0,19),parts=davCalendarNominalDuration(source.duration);if(!parts)return null;
 return {...source,type:'floatingDurationSeries',floatingDuration:true,floatingSeriesDuration:true,nominalDuration:true,start:local(source.start),end:undefined,until:source.until?local(source.until):undefined,
  durationMs:parts.durationMs,nominalDays:parts.days,exactMilliseconds:parts.milliseconds,affected:source.affected.map(local),excluded:source.excluded.map(local),
  overrides:source.overrides.map(item=>{const duration=componentDurations.find(record=>record.recurrenceWall===local(item.recurrenceId))?.duration;return {recurrenceId:local(item.recurrenceId),start:local(item.start),end:duration?undefined:local(item.end),duration}})};
}

export function rewriteDavCalendarFloatingSeriesDuration(data,{uid,duration,viewZone}={}){
 const source=davCalendarFloatingDurationSeriesTiming(data,{throwOnLimit:true}),parts=davCalendarNominalDuration(duration);
 if(!source||source.uid!==uid||!source.affected.length||!parts||parts.days>10000||parts.milliseconds>86400000*10000||!davCalendarKnownIanaZone(viewZone))bad();
 const invalidTime=()=>{throw Object.assign(new Error('Ein generierter Floating-Beginn oder ein Dauerende ist in der Prüfzone nicht vorhanden oder mehrdeutig. Keine unvollständige Vorschau.'),{code:'zoneTime'})};
 const view=davCalendarFloatingSeriesTimingView(source,viewZone);if(!view)invalidTime();
 const affected=view.affected.map(item=>({start:item.start,before:item.end,after:davCalendarNamedNominalEnd(item.start,viewZone,duration)}));
 if(affected.some(item=>!item.after))invalidTime();
 const {entries}=calendarTargets(data,'DURATION'),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);if(!entry?.text)bad();
 const line=entry.text,next=data.slice(0,line.start)+line.prefix+':'+duration+line.tail+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarFloatingDurationSeriesTiming(next))bad();
 const same=parts.days===source.nominalDays&&parts.milliseconds===source.exactMilliseconds;
 return {data:same?data:next,uid,changed:!same,preview:[
  affected.length+' reguläre Floating-Vorkommen: DURATION '+source.duration+' → '+duration,
  'Prüfzone nur für diese vollständige Vorschau: '+viewZone+'. Keine Zeitzone wird in der Datei gespeichert.',
  'Zuerst '+parts.days+' lokale Kalendertag(e), danach '+parts.milliseconds/1000+' verstrichene Sekunden.',
  ...affected.map(item=>item.start+': Ende '+item.before.end+' → '+item.after.end+' (UTC '+new Date(item.after.instant).toISOString()+', tatsächlich '+(item.after.instant-davNamedTimeInstant(item.start,viewZone))/1000+' Sekunden)'),
  ...source.excluded.map(start=>'Floating-EXDATE unverändert: '+start),
  ...source.overrides.map(item=>'Floating-Ausnahme unverändert: '+item.recurrenceId+' → '+item.start+' (eigene Dauer/Ende unverändert)'),
  'Nur Master-DURATION ersetzen; lokale DTSTART/UNTIL/EXDATE/RECURRENCE-ID, andere Komponenten und Alarme bleiben bytegleich. Kein Z/TZID/DTEND einfügen.',
  'In anderen Anzeigezonen bleiben Floating-Ortsidentitäten gleich; tatsächliche Zeitpunkte und dort ausgelassene DST-Lücken können abweichen.'
 ]};
}

export function davCalendarFloatingSeriesTimingView(source,viewZone){
 if(!source?.floatingSeriesDuration||!davCalendarKnownIanaZone(viewZone))return null;
 let duration=source.duration;
 if(source.floatingEndSeries){const begin=davNamedTimeInstant(source.start,viewZone),finish=davNamedTimeInstant(source.end,viewZone);if(begin===null||finish===null||finish<=begin)return null;duration='PT'+(finish-begin)/1000+'S'}
 const generated=[...source.affected,...source.excluded,...source.overrides.map(item=>item.recurrenceId)];
 if(generated.some(start=>davNamedTimeInstant(start,viewZone)===null))return null;
 const affected=source.affected.map(start=>({start,end:davCalendarNamedNominalEnd(start,viewZone,duration)}));
 if(affected.some(item=>!item.end))return null;
 const overrides=[];
 for(const item of source.overrides){
  const begin=davNamedTimeInstant(item.start,viewZone),finish=item.duration?davCalendarNamedNominalEnd(item.start,viewZone,item.duration)?.instant:davNamedTimeInstant(item.end,viewZone);
  if(begin===null||!Number.isFinite(finish)||finish<=begin)return null;
  const end=davNamedTimeWall(finish,viewZone),ownDuration=item.duration||'PT'+(finish-begin)/1000+'S';
  overrides.push({...item,end,duration:ownDuration,storedEnd:!item.duration,standardEnd:davCalendarNamedNominalEnd(item.recurrenceId,viewZone,duration)?.end||null});
 }
 return {affected,overrides,duration,durationMs:davCalendarNominalDuration(duration)?.durationMs};
}
export function davCalendarFloatingSeriesOccurrenceTiming(source,recurrenceId,viewZone){
 if(typeof recurrenceId!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000$/.test(recurrenceId))return null;
 const wall=recurrenceId.slice(0,19);if(davCalendarFloatingValue(wall)===null)return null;
 const view=davCalendarFloatingSeriesTimingView(source,viewZone);if(!view)return null;
 const previous=view.overrides.find(item=>item.recurrenceId===wall);if(previous)return {...previous,wall,viewZone,masterDuration:view.duration};
 const regular=view.affected.find(item=>item.start===wall);if(!regular)return null;
 return {wall,start:wall,end:regular.end.end,standardEnd:regular.end.end,duration:view.duration,masterDuration:view.duration,storedEnd:Boolean(source.floatingEndSeries),viewZone};
}

function floatingSeriesOccurrence(data,uid,recurrenceId,viewZone){
 const source=davCalendarFloatingDurationSeriesTiming(data,{throwOnLimit:true})||davCalendarFloatingEndSeriesTiming(data,{throwOnLimit:true});if(!source||source.uid!==uid||!davCalendarKnownIanaZone(viewZone))bad();
 if(typeof recurrenceId!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000$/.test(recurrenceId)||davCalendarFloatingValue(recurrenceId.slice(0,19))===null)bad();
 const wall=recurrenceId.slice(0,19);if(source.excluded.includes(wall))throw Object.assign(new Error('Dieses Floating-Vorkommen ist durch EXDATE ausgeschlossen.'),{code:'excluded'});
 if(!source.affected.includes(wall)&&!source.overrides.some(item=>item.recurrenceId===wall))bad();
 const timing=davCalendarFloatingSeriesOccurrenceTiming(source,recurrenceId,viewZone);
 if(!timing)throw Object.assign(new Error('Die vollständige Floating-Serie enthält in der Prüfzone nicht vorhandene oder mehrdeutige Zeiten. Keine Teilbearbeitung.'),{code:'zoneTime'});
 return {source,wall,timing,previous:source.overrides.find(item=>item.recurrenceId===wall)};
}
export function rewriteDavCalendarFloatingInstance(data,{uid,recurrenceId,viewZone,start,end,preserveDuration}={}){
 const {source,wall,timing,previous}=floatingSeriesOccurrence(data,uid,recurrenceId,viewZone);
 if(typeof preserveDuration!=='boolean'||preserveDuration&&end!==undefined||davCalendarFloatingValue(start)===null||start<'1996-')bad();
 const begin=davNamedTimeInstant(start,viewZone);if(begin===null)throw Object.assign(new Error('Die Ziel-Startzeit ist in der Prüfzone nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 let finish,duration;
 if(preserveDuration){finish=davCalendarNamedNominalEnd(start,viewZone,timing.duration);duration=timing.duration}
 else{
  if(davCalendarFloatingValue(end)===null||end<'1996-')bad();const instant=davNamedTimeInstant(end,viewZone);
  if(instant!==null&&instant>begin){finish={end,instant};duration='PT'+(instant-begin)/1000+'S'}
 }
 if(!finish)throw Object.assign(new Error('Die neue Dauer oder Endzeit ist in der Prüfzone ungültig, nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 const a=davCalendarNominalDuration(timing.duration),b=davCalendarNominalDuration(duration);if(!a||!b||b.days>10000||b.milliseconds>86400000*10000)bad();
 const sameDuration=a.days===b.days&&a.milliseconds===b.milliseconds;
 if(start===timing.start&&finish.end===timing.end&&(timing.storedEnd||sameDuration))return {data,uid,changed:false};
 const compact=value=>value.replace(/[-:]/g,'');
 const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND'),durations=calendarTargets(data,'DURATION');
 const match=entry=>entry.uid===uid&&(previous?entry.recurrenceId?.value===compact(wall):!entry.recurrenceId);
 const first=starts.entries.find(match),last=ends.entries.find(match),stored=durations.entries.find(match);if(!first?.text||Boolean(last?.text)===Boolean(stored?.text))bad();
 const replacements=[{line:first.text,text:first.text.prefix+':'+compact(start)+first.text.tail}];
 if(last?.text)replacements.push({line:last.text,text:last.text.prefix+':'+compact(finish.end)+last.text.tail});
 else if(!preserveDuration&&!sameDuration)replacements.push({line:stored.text,text:stored.text.prefix+':'+duration+stored.text.tail});
 let next;
 if(previous){next=data;for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end)}
 else{next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:first.text.prefix.replace(/^DTSTART/i,'RECURRENCE-ID')+':'+compact(wall),newline:starts.newline})}
 const after=davCalendarFloatingDurationSeriesTiming(next)||davCalendarFloatingEndSeriesTiming(next);if(encode.encode(next).length>maxBytes||!after||!davCalendarFloatingSeriesTimingView(after,viewZone))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche lokale Floating-Instanz: '+wall+' (Projektor-ID '+recurrenceId+')',
  'Prüfzone nur zur Vorschau: '+viewZone+'. Kein Z/TZID wird eingefügt.',
  'Bisher: '+timing.start+' – '+timing.end+'; neu: '+start+' – '+finish.end+' (UTC '+new Date(begin).toISOString()+' – '+new Date(finish.instant).toISOString()+')',
  preserveDuration?(timing.storedEnd?'DTEND-Ausnahme behält die bisherige tatsächliche Länge '+timing.duration+'.':'Originale DURATION '+timing.duration+' bleibt nominal/präzise und bytegenau erhalten.'):(timing.storedEnd?'Vorhandene DTEND-Ausnahme behält ihr lokales DTEND.':'Dauer dieser Ausnahme ausdrücklich als präzise '+duration+' festlegen; das Ortsende kann in anderer Anzeigezone abweichen.'),
  'Tatsächlich '+(finish.instant-begin)/1000+' Sekunden in dieser Prüfzone. '+(previous?'Bestehende Ausnahme ändern.':'Neue Ausnahme aus dem Master einschließlich Inhalt/Alarmen anlegen.'),
  'Originale lokale RECURRENCE-ID/EXDATE, Serienmaster und andere Ausnahmen bleiben bytegleich. Ganze COUNT-Menge in Prüfzone geprüft.'
 ]};
}
export function rewriteDavCalendarFloatingInstanceReset(data,{uid,recurrenceId,viewZone}={}){
 const {source,wall,timing,previous}=floatingSeriesOccurrence(data,uid,recurrenceId,viewZone);if(!previous)bad();
 const finish=davCalendarNamedNominalEnd(wall,viewZone,timing.masterDuration);if(!finish)throw Object.assign(new Error('Die Masterdauer würde eine nicht vorhandene oder mehrdeutige Endzeit wiederherstellen.'),{code:'zoneTime'});
 const {entries}=calendarTargets(data),entry=entries.find(item=>item.uid===uid&&item.recurrenceId?.value===wall.replace(/[-:]/g,''));if(!entry?.begin||!entry.end)bad();
 const next=data.slice(0,entry.begin.start)+data.slice(entry.end.end),after=davCalendarFloatingDurationSeriesTiming(next)||davCalendarFloatingEndSeriesTiming(next);if(!after||!davCalendarFloatingSeriesTimingView(after,viewZone))bad();
 return {data:next,uid,changed:true,preview:[
  'Ursprüngliche lokale Floating-Instanz: '+wall+' (Projektor-ID '+recurrenceId+')',
  'Prüfzone nur zur Vorschau: '+viewZone+'; aktuelle Ausnahme '+timing.start+' – '+timing.end,
  'Serientermin danach: '+wall+' – '+finish.end+' (UTC-Ende '+new Date(finish.instant).toISOString()+') mit ursprünglicher Masterdauer '+timing.masterDuration,
  'Nur diese Ausnahme entfernen; eigene Inhalte, Anlagenverweise und Alarme entfallen. Keine EXDATE-Wiederbelebung.',
  'Master, lokale RECURRENCE-ID/EXDATE anderer Vorkommen und übrige Bytes unverändert. Kein Z/TZID einfügen; ganze COUNT-Menge geprüft.'
 ]};
}

export function davCalendarFloatingEndSeriesTiming(data,{throwOnLimit=false}={}){
 if(!davCalendarEditContent(data))return null;
 const unfolded=data.replace(/(?:\r\n|\r|\n)[ \t]/g,'').replace(/\r\n?|\n/g,'\n');
 let invalid=false;const componentDurations=[];
 const normalized=unfolded.replace(/^BEGIN:VEVENT[ \t]*\n[\s\S]*?^END:VEVENT[ \t]*$/gim,block=>{
  let depth=0,recurrenceWall=null,duration=null;
  const result=block.split('\n').map(line=>{
   if(/^BEGIN:/i.test(line)){depth++;return line}if(/^END:/i.test(line)){depth--;return line}
   if(depth!==1)return line;
   if(/^DURATION:/i.test(line)){duration=line.slice(9);const parts=davCalendarNominalDuration(duration);if(!parts||parts.days>10000||parts.milliseconds>86400000*10000)invalid=true}
   if(/^(?:DTSTART|DTEND|RECURRENCE-ID|EXDATE)(?:[;:])/i.test(line)){
    const match=/^(DTSTART|DTEND|RECURRENCE-ID|EXDATE)(?:;VALUE=DATE-TIME)?:(.+)$/i.exec(line);if(!match){invalid=true;return line}
    const values=match[2].split(',');if(match[1].toUpperCase()!=='EXDATE'&&values.length!==1)invalid=true;
    const walls=values.map(value=>{const m=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(value);const wall=m&&m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6];if(!wall||davCalendarFloatingValue(wall)===null||wall<'1996-')invalid=true;return wall});
    if(match[1].toUpperCase()==='RECURRENCE-ID')recurrenceWall=walls[0];
    return match[1]+':'+values.map(value=>value+'Z').join(',');
   }
   if(/^RRULE:/i.test(line))return line.replace(/(RRULE:|;)UNTIL=([^;]+)/i,(part,prefix,value)=>{
    const m=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(value);const wall=m&&m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6];
    if(!wall||davCalendarFloatingValue(wall)===null){invalid=true;return part}return prefix+'UNTIL='+value+'Z';
   });
   return line;
  }).join('\n');
  if(duration)componentDurations.push({recurrenceWall,duration});return result;
 });
 if(invalid)return null;
 let masterEnd=null,masterCount=0;
 const validation=normalized.replace(/^BEGIN:VEVENT[ \t]*\n[\s\S]*?^END:VEVENT[ \t]*$/gim,block=>{
  let depth=0;const lines=block.split('\n'),fields=[];
  for(let index=0;index<lines.length;index++){const line=lines[index];if(/^BEGIN:/i.test(line))depth++;else if(/^END:/i.test(line))depth--;else if(depth===1)fields.push({line,index})}
  if(fields.some(item=>/^RECURRENCE-ID:/i.test(item.line)))return block;masterCount++;
  const starts=fields.filter(item=>/^DTSTART:/i.test(item.line)),ends=fields.filter(item=>/^DTEND:/i.test(item.line));
  if(starts.length!==1||ends.length!==1||fields.some(item=>/^DURATION(?:[;:])/i.test(item.line))){invalid=true;return block}
  const iso=line=>line.slice(line.indexOf(':')+1).replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/,'$1-$2-$3T$4:$5:$6.000Z');
  const first=iso(starts[0].line),last=iso(ends[0].line),elapsed=Date.parse(last)-Date.parse(first);if(!Number.isSafeInteger(elapsed)||elapsed<=0){invalid=true;return block}
  masterEnd=last.slice(0,19);lines[ends[0].index]='DURATION:PT'+elapsed/1000+'S';return lines.join('\n');
 });
 if(invalid||masterCount!==1||!masterEnd)return null;
 const source=davCalendarStoredDurationSeriesTiming(validation,{throwOnLimit});if(!source||source.type!=='utc')return null;
 const local=value=>value.slice(0,19);
 return {...source,type:'floatingEndSeries',floatingEndSeries:true,storedDuration:false,floatingDuration:true,floatingSeriesDuration:true,nominalDuration:false,start:local(source.start),end:masterEnd,duration:undefined,until:source.until?local(source.until):undefined,
  durationMs:undefined,affected:source.affected.map(local),excluded:source.excluded.map(local),
  overrides:source.overrides.map(item=>{const duration=componentDurations.find(record=>record.recurrenceWall===local(item.recurrenceId))?.duration;return {recurrenceId:local(item.recurrenceId),start:local(item.start),end:duration?undefined:local(item.end),duration}})};
}

export function rewriteDavCalendarFloatingEndSeriesDuration(data,{uid,duration,viewZone}={}){
 const source=davCalendarFloatingEndSeriesTiming(data,{throwOnLimit:true}),parts=davCalendarNominalDuration(duration);
 if(!source||source.uid!==uid||!source.affected.length||!parts||parts.durationMs>86400000*10000||!davCalendarKnownIanaZone(viewZone))bad();
 const view=davCalendarFloatingSeriesTimingView(source,viewZone);if(!view)throw Object.assign(new Error('Die Floating-Serie ist in der Prüfzone nicht eindeutig.'),{code:'zoneTime'});
 const precise='PT'+parts.durationMs/1000+'S',master=davCalendarNamedNominalEnd(source.start,viewZone,precise);
 const affected=view.affected.map(item=>({start:item.start,before:item.end,after:davCalendarNamedNominalEnd(item.start,viewZone,precise)}));
 if(!master||affected.some(item=>!item.after))throw Object.assign(new Error('Ein neues Ende ist in der Prüfzone nicht vorhanden oder mehrdeutig.'),{code:'zoneTime'});
 const {entries}=calendarTargets(data,'DTEND'),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);if(!entry?.text)bad();
 const line=entry.text,next=data.slice(0,line.start)+line.prefix+':'+master.end.replace(/[-:]/g,'')+line.tail+data.slice(line.end);
 const after=davCalendarFloatingEndSeriesTiming(next);if(encode.encode(next).length>maxBytes||!after||!davCalendarFloatingSeriesTimingView(after,viewZone))bad();
 const same=parts.durationMs===view.durationMs;
 return {data:same?data:next,uid,changed:!same,preview:[
  affected.length+' reguläre Floating-DTEND-Vorkommen: feste reale Dauer '+view.duration+' → '+precise,
  'Prüfzone nur zur Vorschau: '+viewZone+'. Ein Tag in dieser Aktion bedeutet 24 verstrichene Stunden, keine nominalen Kalendertage.',
  ...affected.map(item=>item.start+': Ende '+item.before.end+' → '+item.after.end+' (UTC '+new Date(item.after.instant).toISOString()+')'),
  ...source.excluded.map(start=>'Lokales EXDATE unverändert: '+start),
  ...source.overrides.map(item=>'Lokale Ausnahme unverändert: '+item.recurrenceId+' → '+item.start),
  'Nur Master-DTEND ersetzen; kein DURATION/Z/TZID einfügen. Masterbeginn, RRULE, lokale RECURRENCE-ID/EXDATE und andere Komponenten bleiben bytegleich.',
  'DTEND bedeutet gemäß RFC5545 dieselbe exakte Dauer je Vorkommen. In anderer Anzeigezone wird die Masterdauer erneut aus den unveränderten lokalen Mastergrenzen interpretiert.'
 ]};
}

export function davCalendarUnboundedUtcValue(line){
 if(typeof line!=='string'||!/^[A-Z-]+(?:;VALUE=DATE-TIME)?:/i.test(line))return null;
 const value=line.slice(line.indexOf(':')+1),match=/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(value);if(!match)return null;
 const iso=match[1]+'-'+match[2]+'-'+match[3]+'T'+match[4]+':'+match[5]+':'+match[6]+'.000Z';
 return Number.isFinite(Date.parse(iso))&&new Date(iso).toISOString()===iso?iso:null;
}
export function davCalendarUnboundedUtcPeriod(start,rule,index){
 return typeof projectDavCalendar==='function'?projectDavCalendar.periodWalls(start,rule,index):davCalendarPeriodWalls(start,rule,index);
}
export function davCalendarUnboundedUtcMember(source,stamp){
 if(typeof stamp!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/.test(stamp))return false;
 const value=Date.parse(stamp),start=Date.parse(source.start),day=86400000;if(!Number.isFinite(value)||new Date(value).toISOString()!==stamp||value<start)return false;
 const rule=source.rule;let index;
 if(rule.frequency==='DAILY'){index=(value-start)/(rule.interval*day);if(!Number.isInteger(index))return false}
 else if(rule.frequency==='WEEKLY'){const anchor=Math.floor(start/day)*day-((new Date(start).getUTCDay()+7-rule.weekStart)%7)*day;index=Math.floor((value-anchor)/(rule.interval*7*day))}
 else if(rule.frequency==='MONTHLY'){const first=new Date(start),target=new Date(value);index=((target.getUTCFullYear()-first.getUTCFullYear())*12+target.getUTCMonth()-first.getUTCMonth())/rule.interval;if(!Number.isInteger(index))return false}
 else if(rule.frequency==='YEARLY'){index=(new Date(value).getUTCFullYear()-new Date(start).getUTCFullYear())/rule.interval;if(!Number.isInteger(index))return false}
 else return false;
 return index>=0&&davCalendarUnboundedUtcPeriod(start,rule,index).includes(value);
}
export function davCalendarUnboundedUtcTiming(data,{throwOnError=false}={}){
 const content=davCalendarEditContent(data);if(!content||/^METHOD(?:[;:])/im.test(content))return null;
 const stack=[],records=[];let fields=null;
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):(.+)$/i.exec(line);
  if(marker){if(marker[1].toUpperCase()==='BEGIN'){const kind=marker[2].toUpperCase();if(stack.length===1&&kind!=='VEVENT'||stack.length>=2&&(kind!=='VALARM'||stack.at(-1)!=='VEVENT'))return null;if(kind==='VEVENT'){if(stack.length!==1)return null;fields=[]}stack.push(kind)}else{if(marker[2].toUpperCase()==='VEVENT'&&stack.length===2){records.push(fields);fields=null}stack.pop()}continue}
  if(fields&&stack.length===2)fields.push(line);
 }
 if(!records.length)return null;let invalid=false;
 const get=(record,name)=>{const items=record.filter(line=>new RegExp('^'+name+'(?:[;:])','i').test(line));if(items.length>1)invalid=true;return items[0]||null};
 const uid=record=>{const line=get(record,'UID');return /^UID:[^\r\n]+$/i.test(line||'')?line.slice(4):null};
 const timing=record=>{
  const startLine=get(record,'DTSTART'),endLine=get(record,'DTEND'),durationLine=get(record,'DURATION'),start=davCalendarUnboundedUtcValue(startLine);if(!start||Boolean(endLine)===Boolean(durationLine))return null;
  if(endLine){const end=davCalendarUnboundedUtcValue(endLine);return end&&end>start?{start,end,durationMs:Date.parse(end)-Date.parse(start),duration:'PT'+(Date.parse(end)-Date.parse(start))/1000+'S',format:'DTEND'}:null}
  if(!/^DURATION:/i.test(durationLine))return null;const duration=durationLine.slice(9),parts=davCalendarNominalDuration(duration);if(!parts||parts.days>10000||parts.milliseconds>86400000*10000)return null;
  const sample=['BEGIN:VCALENDAR','VERSION:2.0','BEGIN:VEVENT','UID:sample',startLine,durationLine,'END:VEVENT','END:VCALENDAR'].join('\n'),parsed=davCalendarDurationTiming(sample);
  return parsed?.type==='utc'?{...parsed,format:'DURATION'}:null;
 };
 const masters=records.filter(record=>!record.some(line=>/^RECURRENCE-ID(?:[;:])/i.test(line)));if(masters.length!==1)return null;
 const master=masters[0],masterTiming=timing(master),identifier=uid(master),ruleLine=get(master,'RRULE');if(!masterTiming||!identifier||!/^RRULE:/i.test(ruleLine||''))return null;
 const pieces=new Map();for(const part of ruleLine.slice(6).toUpperCase().split(';')){const m=/^(FREQ|INTERVAL|BYDAY|BYMONTHDAY|BYSETPOS|BYMONTH|WKST)=([^=]+)$/.exec(part);if(!m||pieces.has(m[1]))return null;pieces.set(m[1],m[2])}
 const frequency=pieces.get('FREQ'),rawInterval=pieces.get('INTERVAL')||'1',interval=Number(rawInterval),weekday=new Date(masterTiming.start).getUTCDay();
 if(!['DAILY','WEEKLY','MONTHLY','YEARLY'].includes(frequency)||!/^\d+$/.test(rawInterval)||!Number.isInteger(interval)||interval<1||interval>52||pieces.has('WKST')&&frequency!=='WEEKLY')return null;
 const options=typeof projectDavCalendar==='function'?projectDavCalendar.calendarOptions(frequency,pieces.get('BYDAY'),pieces.get('BYMONTHDAY'),pieces.get('BYSETPOS'),pieces.get('WKST'),weekday,pieces.get('BYMONTH')):davCalendarRuleCalendarOptions(frequency,pieces.get('BYDAY'),pieces.get('BYMONTHDAY'),pieces.get('BYSETPOS'),pieces.get('WKST'),weekday,pieces.get('BYMONTH'));if(!options)return null;
 const rule={frequency,interval,...options},start=masterTiming.start,source={series:true,unboundedUtc:true,type:'utc',uid:identifier,...masterTiming,start,rule,frequency,interval};
 if(!davCalendarUnboundedUtcPeriod(Date.parse(start),rule,0).includes(Date.parse(start))){if(throwOnError)throw Object.assign(new Error('Der Serienbeginn passt nicht zum unbegrenzten Wiederholungsmuster.'),{code:'seriesStart'});return null}
 const excluded=new Set(),overrides=[],seen=new Set();
 for(const record of records){
  if(uid(record)!==identifier||record.some(line=>/^(?:RDATE|EXRULE)(?:[;:])/i.test(line)))return null;
  const status=get(record,'STATUS'),cancelled=/^STATUS:CANCELLED[ \t]*$/i.test(status||'');
  if(record===master&&cancelled)return null;
  if(record!==master&&record.some(line=>/^(?:RRULE|EXDATE)(?:[;:])/i.test(line)))return null;
  for(const line of record.filter(line=>/^EXDATE(?:[;:])/i.test(line))){
   if(!/^EXDATE(?:;VALUE=DATE-TIME)?:/i.test(line))return null;
   for(const value of line.slice(line.indexOf(':')+1).split(',')){const stamp=davCalendarUnboundedUtcValue('EXDATE:'+value);if(!stamp||excluded.has(stamp)||!davCalendarUnboundedUtcMember(source,stamp))return null;excluded.add(stamp)}
  }
  if(record===master)continue;
  const recurrenceId=davCalendarUnboundedUtcValue(get(record,'RECURRENCE-ID'));if(!recurrenceId||seen.has(recurrenceId)||!davCalendarUnboundedUtcMember(source,recurrenceId))return null;seen.add(recurrenceId);
  const hasTiming=record.some(line=>/^(?:DTSTART|DTEND|DURATION)(?:[;:])/i.test(line)),own=hasTiming?timing(record):null;if(!own)return null;
  overrides.push({recurrenceId,cancelled,...(own||{})});
 }
 if(invalid||overrides.some(item=>excluded.has(item.recurrenceId)))return null;
 const examples=[];for(let step=0;step<8&&examples.length<8;step++){for(const value of davCalendarUnboundedUtcPeriod(Date.parse(start),rule,step)){if(value<Date.parse(start)||!Number.isFinite(value))continue;const stamp=new Date(value).toISOString();if(!/^\d{4}-/.test(stamp))continue;examples.push(stamp);if(examples.length===8)break}}
 if(!examples.length)return null;
 return {...source,excluded:[...excluded],overrides,examples};
}

export function rewriteDavCalendarUnboundedUtcDuration(data,{uid,duration}={}){
 const source=davCalendarUnboundedUtcTiming(data,{throwOnError:true}),parts=davCalendarNominalDuration(duration);
 if(!source||source.uid!==uid||!parts||parts.days>10000||parts.milliseconds>86400000*10000)bad();
 const timing={type:'utc',durationMs:parts.durationMs},end=davCalendarDurationEnd(timing,source.start);if(!end)bad();
 const examples=source.examples.map(start=>({start,excluded:source.excluded.includes(start),override:source.overrides.find(item=>item.recurrenceId===start),before:davCalendarDurationEnd(source,start),after:davCalendarDurationEnd(timing,start)}));if(examples.some(item=>!item.before||!item.after))bad();
 const {entries}=calendarTargets(data,source.format),entry=entries.find(item=>item.uid===uid&&!item.recurrenceId);if(!entry?.text)bad();
 const line=entry.text,value=source.format==='DURATION'?duration:end.replace(/[-:]/g,'').replace('.000',''),next=data.slice(0,line.start)+line.prefix+':'+value+line.tail+data.slice(line.end);
 if(encode.encode(next).length>maxBytes||!davCalendarUnboundedUtcTiming(next))bad();
 const same=parts.durationMs===source.durationMs;
 return {data:same?data:next,uid,changed:!same,preview:[
  'Unbegrenzte UTC-Serie: Dauer der gesamten Serie ändern, nicht auf die Vorschau beschränken.',
  'Nur Vorschaubeispiele: erste '+examples.length+' erzeugte Instanzen, keine vollständige Liste aller zukünftigen Vorkommen.',
  'Neue reale UTC-Dauer '+duration+' (zuvor '+source.duration+'). Keine COUNT-/UNTIL-Grenze wird hinzugefügt.',
  ...examples.map(item=>item.start+': '+(item.excluded?'EXDATE – unverändert ausgeschlossen':item.override?'eigene '+(item.override.cancelled?'abgesagte ':'')+'Ausnahme bleibt unverändert':'Ende '+item.before+' → '+item.after)),
  source.excluded.length+' gespeicherte EXDATE und '+source.overrides.length+' Ausnahmen bleiben bytegleich, auch außerhalb dieser Beispiele.',
  'Regelbeweis: In UTC ist die neue Dauer ein konstanter Zeitabstand für jedes reguläre Vorkommen. RRULE, UID, Beginn, EXDATE, RECURRENCE-ID, andere Komponenten und Alarme werden nicht umgeschrieben.',
  'Nur Master-'+source.format+' ersetzen. Die Serie bleibt unbegrenzt.'
 ]};
}

export function davCalendarUnboundedUtcOccurrenceTiming(source,recurrenceId){
 if(!source?.unboundedUtc||!davCalendarUnboundedUtcMember(source,recurrenceId)||source.excluded.includes(recurrenceId))return null;
 const own=source.overrides.find(item=>item.recurrenceId===recurrenceId);if(own?.cancelled)return null;
 if(own)return {...own,unboundedUtcInstance:true};
 const end=davCalendarDurationEnd(source,recurrenceId);return end?{start:recurrenceId,end,duration:source.duration,durationMs:source.durationMs,format:source.format,unboundedUtcInstance:true}:null;
}

function unboundedUtcOccurrence(data,uid,recurrenceId){
 const source=davCalendarUnboundedUtcTiming(data,{throwOnError:true});if(!source||source.uid!==uid)bad();
 if(!davCalendarUnboundedUtcMember(source,recurrenceId))bad();
 if(source.excluded.includes(recurrenceId))throw Object.assign(new Error('Dieses UTC-Vorkommen ist durch EXDATE ausgeschlossen und wird nicht wiederbelebt.'),{code:'excluded'});
 const timing=davCalendarUnboundedUtcOccurrenceTiming(source,recurrenceId);if(!timing)bad();
 return {source,timing,previous:source.overrides.find(item=>item.recurrenceId===recurrenceId)};
}
export function rewriteDavCalendarUnboundedUtcInstance(data,{uid,recurrenceId,start,end}={}){
 const {source,timing,previous}=unboundedUtcOccurrence(data,uid,recurrenceId);utcCalendarInstant(start);utcCalendarInstant(end);if(end<=start)bad();
 if(start===timing.start&&end===timing.end)return {data,uid,changed:false};
 const durationMs=Date.parse(end)-Date.parse(start),compact=value=>value.replace(/[-:]/g,'').replace('.000','');
 const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND'),durations=calendarTargets(data,'DURATION');
 const match=entry=>entry.uid===uid&&(previous?entry.recurrenceId?.value===compact(recurrenceId):!entry.recurrenceId);
 const first=starts.entries.find(match),last=ends.entries.find(match),stored=durations.entries.find(match);if(!first?.text||Boolean(last?.text)===Boolean(stored?.text))bad();
 if(stored?.text&&durationMs!==timing.durationMs&&durationMs>86400000*10000)bad();
 const replacements=[{line:first.text,text:first.text.prefix+':'+compact(start)+first.text.tail}];
 if(last?.text)replacements.push({line:last.text,text:last.text.prefix+':'+compact(end)+last.text.tail});
 else if(durationMs!==timing.durationMs)replacements.push({line:stored.text,text:stored.text.prefix+':PT'+durationMs/1000+'S'+stored.text.tail});
 let next;
 if(previous){next=data;for(const {line,text} of replacements.sort((a,b)=>b.line.start-a.line.start))next=next.slice(0,line.start)+text+next.slice(line.end)}
 else{next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:'RECURRENCE-ID:'+compact(recurrenceId),newline:starts.newline})}
 if(encode.encode(next).length>maxBytes||!davCalendarUnboundedUtcTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Nur dieses Vorkommen der unbegrenzten UTC-Serie; ursprünglicher Termin '+recurrenceId,
  'Ursprüngliches Vorkommen eindeutig gegen die unveränderte Serienregel geprüft.',
  'Beginn '+timing.start+' → '+start+'; Ende '+timing.end+' → '+end+' (UTC)',
  stored?.text?(durationMs===timing.durationMs?'Gespeicherte Dauer bleibt unverändert.':'Dauer dieser Ausnahme ausdrücklich auf '+durationMs/1000+' verstrichene Sekunden setzen.'):'Das gespeicherte Ende dieses Vorkommens bleibt im ursprünglichen Format.',
  previous?'Bestehende aktive Ausnahme ändern.':'Neue Ausnahme aus dem Master einschließlich Inhalt und Alarmen anlegen.',
  'Gesamte Serie, Wiederholungsregel, gespeicherte Ausschlüsse und andere Einzeltermine bleiben unverändert. Die Serie bleibt unbegrenzt.'
 ]};
}
export function rewriteDavCalendarUnboundedUtcReset(data,{uid,recurrenceId}={}){
 const {source,timing,previous}=unboundedUtcOccurrence(data,uid,recurrenceId);if(!previous)bad();
 const end=davCalendarDurationEnd(source,recurrenceId);if(!end)bad();
 const value=recurrenceId.replace(/[-:]/g,'').replace('.000',''),{entries}=calendarTargets(data),entry=entries.find(item=>item.uid===uid&&item.recurrenceId?.value===value);if(!entry?.begin||!entry.end)bad();
 const next=data.slice(0,entry.begin.start)+data.slice(entry.end.end);if(!davCalendarUnboundedUtcTiming(next))bad();
 return {data:next,uid,changed:true,preview:[
  'Nur diese aktive UTC-Ausnahme zurücksetzen; ursprünglicher Termin '+recurrenceId,
  'Bisher '+timing.start+' – '+timing.end+'; Serientermin danach '+recurrenceId+' – '+end+' (UTC)',
  'Ursprüngliches Vorkommen eindeutig geprüft. Eigene Inhalte, Anlagenverweise und Alarme entfallen.',
  'Nur diese Ausnahme entfernen; die übrige Serie, gespeicherte Ausschlüsse und andere Einzeltermine bleiben unverändert. Die Serie bleibt unbegrenzt.'
 ]};
}

export function davCalendarAlarmLead(value){
 if(typeof value!=='string')return null;
 const match=/^-P(?:(\d+)W|(?:(\d+)D)?(?:T(?=\d)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?)$/i.exec(value);
 let weeks=0,days=0,hours=0,minutes=0,seconds=0;
 if(match&&/\d/.test(value))[weeks,days,hours,minutes,seconds]=match.slice(1).map(item=>Number(item||0));
 else if(!/^\+?PT0S$/i.test(value))return null;
 if(![weeks,days,hours,minutes,seconds].every(Number.isSafeInteger))return null;
 const calendarDays=weeks*7+days,milliseconds=((hours*60+minutes)*60+seconds)*1000,total=calendarDays*1440+milliseconds/60000;
 if(!Number.isSafeInteger(calendarDays)||!Number.isSafeInteger(milliseconds)||milliseconds%60000||!Number.isSafeInteger(total)||total>525600)return null;
 const unit=calendarDays?milliseconds?'mixed':weeks?'weeks':'days':'minutes';
 return {calendarDays,milliseconds,minutes:total,unit,value:unit==='weeks'?weeks:unit==='days'?days:total};
}
export function davCalendarAlarmDue(state,lead){
 if(!state||!lead)return null;
 let anchor=Date.parse(state.start);
 if(lead.calendarDays){
  if(state.zone){
   let wall;try{wall=new Date(Date.parse(state.startWall+'.000Z')-lead.calendarDays*86400000).toISOString().slice(0,19)}catch{return null}
   if(!/^\d{4}-/.test(wall))return null;
   anchor=davNamedTimeInstant(wall,state.zone);if(anchor===null)return null;
  }else anchor-=lead.calendarDays*86400000;
 }
 const due=anchor-lead.milliseconds;
 try{return Number.isFinite(due)&&/^\d{4}-/.test(new Date(due).toISOString())?due:null}catch{return null}
}
export function davCalendarAlarmLabel(state){
 if(!state||state.minutes===null)return 'Keine';
 const lead=state.lead;
 if(lead?.unit==='weeks')return lead.value+' '+(lead.value===1?'Kalenderwoche':'Kalenderwochen')+' vor Beginn';
 if(lead?.unit==='days')return lead.value+' '+(lead.value===1?'Kalendertag':'Kalendertage')+' vor Beginn';
 if(lead?.unit==='mixed')return lead.calendarDays+' '+(lead.calendarDays===1?'Kalendertag':'Kalendertage')+' und '+lead.milliseconds/60000+' verstrichene Minuten vor Beginn';
 return state.minutes===0?'Bei Terminbeginn':state.minutes===1?'1 Minute vor Beginn':state.minutes+' Minuten vor Beginn';
}

export function davCalendarDisplayAlarmState(data){
 if(typeof data!=='string'||!data||data.length>500000||/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(data))return null;
 const content=davCalendarEditContent(data);if(!content)return null;
 const stack=[],fields=new Map(),alarms=[];let current=null,eventCount=0,version=0;
 for(const line of content.split(/\r\n|\r|\n/)){
  const marker=/^(BEGIN|END):([A-Z0-9-]+)[ \t]*$/i.exec(line);
  if(marker){const kind=marker[2].toUpperCase();if(marker[1].toUpperCase()==='BEGIN'){
   if(!stack.length&&kind!=='VCALENDAR'||stack.length===1&&kind!=='VEVENT'||stack.length>=2&&(stack.length!==2||kind!=='VALARM'||stack[1]!=='VEVENT'))return null;
   if(kind==='VEVENT'&&++eventCount!==1)return null;if(kind==='VALARM'){current=new Map();alarms.push(current)}stack.push(kind);
  }else{if(stack.at(-1)!==kind)return null;stack.pop();if(kind==='VALARM')current=null}continue}
  const property=/^([A-Z0-9-]+)((?:;[^:]*)?):(.*)$/i.exec(line);if(!property)return null;
  const name=property[1].toUpperCase();
  if(stack.length===1){if(name==='VERSION'){if(property[2]||property[3]!=='2.0')return null;version++}if(name==='METHOD')return null;continue}
  const record=stack.length===3?current:fields;
  if(!record||record.has(name)&&(stack.length===3||['UID','DTSTART','DTEND','DURATION','CLASS','STATUS'].includes(name)))return null;record.set(name,{parameters:property[2],value:property[3],line});
 }
 if(stack.length||eventCount!==1||version!==1||alarms.length>1)return null;
 if([...fields.keys()].some(name=>['RRULE','EXRULE','RDATE','EXDATE','RECURRENCE-ID','ORGANIZER','ATTENDEE'].includes(name)))return null;
 if(/^(PRIVATE|CONFIDENTIAL)$/i.test((fields.get('CLASS')?.value||'').trim())||/^CANCELLED$/i.test((fields.get('STATUS')?.value||'').trim()))return null;
 const uid=fields.get('UID');if(!uid||uid.parameters||!uid.value.trim()||uid.value.length>1024)return null;
 const endLine=fields.get('DTEND'),durationLine=fields.get('DURATION');if(Boolean(endLine)===Boolean(durationLine))return null;
 let start=davCalendarUnboundedUtcValue(fields.get('DTSTART')?.line),end,zone,startWall,endWall;
 if(!start){
  const named=endLine&&!durationLine&&davCalendarNamedTiming(data);if(!named)return null;
  zone=named.zone;startWall=named.start;endWall=named.end;
  start=new Date(davNamedTimeInstant(startWall,zone)).toISOString();end=new Date(davNamedTimeInstant(endWall,zone)).toISOString();
 }
 if(endLine){if(!end)end=davCalendarUnboundedUtcValue(endLine.line)}
 else{if(durationLine.parameters)return null;const parts=davCalendarNominalDuration(durationLine.value);if(!parts||parts.days>10000||parts.milliseconds>86400000*10000)return null;const finish=Date.parse(start)+parts.durationMs;try{end=new Date(finish).toISOString()}catch{return null}}
 if(!end||!/^\d{4}-/.test(end)||end<=start)return null;
 if(!alarms.length)return {uid:uid.value,start,end,...(zone?{zone,startWall,endWall}:{}),minutes:null,lead:null,due:null};
 const alarm=alarms[0],action=alarm.get('ACTION'),trigger=alarm.get('TRIGGER'),description=alarm.get('DESCRIPTION');
 if([...alarm.keys()].some(name=>!['ACTION','TRIGGER','DESCRIPTION'].includes(name)&&!name.startsWith('X-'))||!action||action.parameters||action.value.toUpperCase()!=='DISPLAY'||!description||description.parameters||!trigger||!/^((?:;VALUE=DURATION)?(?:;RELATED=START)?|;RELATED=START;VALUE=DURATION)$/i.test(trigger.parameters))return null;
 const lead=davCalendarAlarmLead(trigger.value);if(!lead)return null;
 const state={uid:uid.value,start,end,...(zone?{zone,startWall,endWall}:{}),minutes:lead.minutes,lead};
 return {...state,due:davCalendarAlarmDue(state,lead)};
}

export function rewriteDavCalendarDisplayAlarm(data,{uid,minutes,calendarLead}={}){
 const state=davCalendarDisplayAlarmState(data);if(!state||state.uid!==uid)bad();
 let requested;
 if(calendarLead!==undefined){
  if(minutes!==undefined||!calendarLead||typeof calendarLead!=='object'||Array.isArray(calendarLead)||Object.keys(calendarLead).sort().join(',')!=='unit,value'||!['days','weeks'].includes(calendarLead.unit)||!Number.isInteger(calendarLead.value)||calendarLead.value<1||calendarLead.value>(calendarLead.unit==='days'?365:52))bad();
  requested=davCalendarAlarmLead('-P'+calendarLead.value+(calendarLead.unit==='days'?'D':'W'));
 }else if(minutes===null)requested=null;
 else{if(!Number.isInteger(minutes)||minutes<0||minutes>525600)bad();requested=davCalendarAlarmLead(minutes===0?'PT0S':'-PT'+minutes+'M')}
 const due=requested?davCalendarAlarmDue(state,requested):null;
 if(requested&&due===null)throw Object.assign(new Error('Die Alarm-Ortszeit fehlt oder ist mehrdeutig. Wählen Sie einen anderen Vorlauf.'),{code:'alarmTime'});
 const {entries,newline}=calendarTargets(data),entry=entries[0];if(entries.length!==1||entry.uid!==uid||entry.recurrenceId)bad();
 if(!requested&&!state.lead||requested&&state.lead&&requested.calendarDays===state.lead.calendarDays&&requested.milliseconds===state.lead.milliseconds)return {data,uid,changed:false,preview:[]};
 const lines=contentLines(data),stack=[];let alarmStart=null,alarmEnd=null,trigger=null;
 for(const line of lines){
  if(line.name==='BEGIN'){stack.push(line.value.toUpperCase());if(stack.length===3&&stack.at(-1)==='VALARM')alarmStart=line}
  else if(line.name==='END'){if(stack.length===3&&stack.at(-1)==='VALARM')alarmEnd=line;stack.pop()}
  else if(stack.length===3&&stack.at(-1)==='VALARM'&&line.name==='TRIGGER')trigger=line;
 }
 const value=!requested?null:requested.calendarDays?'-P'+calendarLead.value+(calendarLead.unit==='weeks'?'W':'D'):requested?.minutes===0?'PT0S':'-PT'+requested?.minutes+'M';let next;
 if(alarmStart){
  if(!alarmEnd||!trigger)bad();
  next=!requested?data.slice(0,alarmStart.start)+data.slice(alarmEnd.end):data.slice(0,trigger.start)+trigger.prefix+':'+value+trigger.tail+data.slice(trigger.end);
 }else{
  if(!requested)bad();
  const alarm=['BEGIN:VALARM','ACTION:DISPLAY','TRIGGER:'+value,'DESCRIPTION:Terminerinnerung','END:VALARM',''].join(newline);
  next=data.slice(0,entry.end.start)+alarm+data.slice(entry.end.start);
 }
 const after=davCalendarDisplayAlarmState(next);if(encode.encode(next).length>maxBytes||!after||(!requested?after.minutes!==null:!after.lead||after.lead.calendarDays!==requested.calendarDays||after.lead.milliseconds!==requested.milliseconds||after.due!==due))bad();

 return {data:next,uid,changed:true,preview:[
  'Anbietererinnerung: '+davCalendarAlarmLabel(state)+' → '+davCalendarAlarmLabel({...state,minutes:requested?.minutes??null,lead:requested}),
  state.zone?'Terminbeginn: '+state.startWall+' '+state.zone+' (UTC '+state.start+')':'Terminbeginn (UTC): '+state.start,
  ...(requested?['Alarmzeit (UTC): '+new Date(due).toISOString(),...(state.zone?['Alarm-Ortszeit: '+davNamedTimeWall(due,state.zone)+' '+state.zone]:[]),...(requested.calendarDays?['Kalendertage vor Beginn: '+requested.calendarDays+'; tatsächlicher Abstand '+(Date.parse(state.start)-due)/3600000+' verstrichene Stunden.']:[])]:[]),
  !requested?'Die einzige einfache Anzeigeerinnerung wird entfernt.':state.minutes===null?'Eine einfache Anzeigeerinnerung vor dem Beginn wird ergänzt.':'Nur der Vorlauf der bestehenden Anzeigeerinnerung wird geändert; Alarmtext und Zusatzfelder bleiben erhalten.',
  'Terminzeiten, Anlagen und alle anderen Kalenderbestandteile bleiben unverändert.',
  'Für die lokale Zustellung gelten die vorhandenen Browser- und Mac-Freigaben. Mac-Mitteilungen erfordern eine bestätigte Vorausplanung; ohne diese muss Outlook Lokal geöffnet bleiben.'
 ]};
}

function davCalendarInstanceFieldContext(data,{uid,recurrenceId,viewZone,zone,recurrenceWall}={}){
 const plain=davCalendarEditContent(data);if(!plain||/^(?:(?:[A-Z0-9-]+\.)?(?:ORGANIZER|ATTENDEE)(?:[;:])|CLASS(?:;[^:]*)?:(?:PRIVATE|CONFIDENTIAL)[ \t]*$)/im.test(plain))bad();
 const starts=calendarTargets(data,'DTSTART'),master=starts.entries.find(e=>!e.recurrenceId);if(!master?.text||master.uid!==uid)bad();
 const durations=calendarTargets(data,'DURATION'),stored=durations.entries.find(e=>!e.recurrenceId)?.text,rule=calendarTargets(data,'RRULE').entries.find(e=>!e.recurrenceId)?.text;if(!rule)bad();
 const type=master.text.options.get('VALUE')?.toUpperCase(),sourceZone=master.text.options.get('TZID');let source,previous,before,wall=recurrenceId,profile;
 if(type==='DATE'){
  const context=stored?storedDurationOccurrence(data,uid,recurrenceId):dateOccurrenceSource(data,uid,recurrenceId);({source,previous}=context);before=previous||{start:recurrenceId,end:context.standardEnd};profile=stored?'date-duration':'date';if(zone!==undefined||recurrenceWall!==undefined||viewZone!==undefined)bad();
 }else if(sourceZone){
  if(zone!==undefined&&zone!==sourceZone||viewZone!==undefined)bad();wall=davNamedTimeWall(recurrenceId,sourceZone);if(!wall||recurrenceWall!==undefined&&recurrenceWall!==wall)bad();
  if(stored){const c=namedStoredDurationOccurrence(data,uid,sourceZone,recurrenceId,wall);({source,previous}=c);before=c.timing;profile='iana-duration'}
  else{const c=berlinOccurrenceSource(data,uid,recurrenceId,wall,sourceZone);({source,previous}=c);before=previous||{start:wall,end:c.standardEnd};profile='iana'}
 }else if(!/Z$/.test(master.text.value)){
  if(zone!==undefined||recurrenceWall!==undefined)bad();const c=floatingSeriesOccurrence(data,uid,recurrenceId,viewZone);({source,previous,wall}=c);before=c.timing;profile=source.floatingEndSeries?'floating-end':'floating-duration';
 }else{
  if(zone!==undefined||recurrenceWall!==undefined||viewZone!==undefined)bad();utcCalendarInstant(recurrenceId);
  if(!/(?:^|;)(?:COUNT|UNTIL)=/i.test(rule.value)){const c=unboundedUtcOccurrence(data,uid,recurrenceId);({source,previous}=c);before=c.timing;profile='unbounded-utc'}
  else if(stored){const c=storedDurationOccurrence(data,uid,recurrenceId);({source,previous}=c);before=previous||{start:recurrenceId,end:c.standardEnd};profile='utc-duration'}
  else{source=davCalendarWeeklySeriesTiming(data,{throwOnLimit:true});if(!source||source.uid!==uid)bad();if(source.excluded.includes(recurrenceId))throw Object.assign(new Error('Dieses Vorkommen ist durch EXDATE ausgeschlossen.'),{code:'excluded'});previous=source.overrides.find(item=>item.recurrenceId===recurrenceId);if(!previous&&!source.affected.includes(recurrenceId))bad();before=previous||{start:recurrenceId,end:davCalendarDurationEnd(source,recurrenceId)};profile='utc'}
 }
 if(!before?.start||!before.end)bad();
 const compact=value=>value.replace(/[-:]/g,'').replace('.000',''),identity=compact(wall),target=starts.entries.find(e=>e.uid===uid&&(previous?e.recurrenceId?.value===identity:!e.recurrenceId));if(!target)bad();
 const values={};for(const [field,property]of Object.entries({title:'SUMMARY',location:'LOCATION',notes:'DESCRIPTION'})){
  const found=calendarTargets(data,property).entries.find(e=>e.begin.start===target.begin.start);if(!found)bad();if(found.text){const valueType=found.text.options.get('VALUE');if(valueType&&valueType.toUpperCase()!=='TEXT'||found.text.options.has('ALTREP'))bad()}values[field]=decodeText(found.text);
 }
 return{source,previous,before,profile,wall,identity,target,values,compact};
}
export function readDavCalendarInstanceFields(data,input={}){
 const c=davCalendarInstanceFieldContext(data,input);return{uid:input.uid,recurrenceId:input.recurrenceId,profile:c.profile,zone:c.source.zone||null,viewZone:input.viewZone||null,existingException:!!c.previous,...(c.profile==='floating-end'&&!c.previous?{definitionExamples:floatingDefinitionExamples(data,input)}:{}),editable:c.profile!=='floating-end'||!!c.previous,blockedReason:c.profile==='floating-end'&&!c.previous?'Eine neue Ausnahme ohne feste Zeitzone kann die bisherige Zeit derzeit nicht für alle Zeitzonen erhalten. Titel, Ort und Notizen bleiben unverändert.':null,start:c.before.start,end:c.before.end,values:c.values};
}
export function rewriteDavCalendarInstanceFields(data,input={}){
 const c=davCalendarInstanceFieldContext(data,input),changes=input.changes;
 if(!changes||typeof changes!=='object'||Array.isArray(changes)||Object.keys(changes).length<1||Object.keys(changes).length>3||Object.keys(changes).some(key=>!['title','location','notes'].includes(key)))bad();
 const edited=Object.keys(changes).filter(key=>changes[key]!==c.values[key]);
 const properties={title:'SUMMARY',location:'LOCATION',notes:'DESCRIPTION'};
 // Validate all selected values through the existing text serializer before materializing anything.
 for(const field of Object.keys(changes))rewriteText(data,properties[field],input.uid,c.target.recurrenceId,changes[field],true);
 if(!edited.length)return{data,uid:input.uid,changed:false};if(c.profile==='floating-end'&&!c.previous)throw Object.assign(new Error('Neue Floating-DTEND-Ausnahme nicht zonenübergreifend beweisbar.'),{code:'settings'});let next=data;
 if(!c.previous){
  const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND'),first=starts.entries.find(e=>e.begin.start===c.target.begin.start),last=ends.entries.find(e=>e.begin.start===c.target.begin.start),replacements=[{line:first.text,text:first.text.prefix+':'+c.compact(c.before.start)+first.text.tail}];if(last.text)replacements.push({line:last.text,text:last.text.prefix+':'+c.compact(c.before.end)+last.text.tail});
  const prefix=['date','date-duration','iana','iana-duration','floating-end','floating-duration'].includes(c.profile)?first.text.prefix.replace(/^DTSTART/i,'RECURRENCE-ID'):'RECURRENCE-ID';
  next=materializeDavCalendarInstance(data,{first,replacements,recurrenceLine:prefix+':'+c.identity,newline:starts.newline});
 }
 const target=calendarTargets(next,'DTSTART').entries.find(e=>e.uid===input.uid&&e.recurrenceId?.value===c.identity);if(!target?.recurrenceId)bad();
 for(const field of edited)next=rewriteText(next,properties[field],input.uid,target.recurrenceId,changes[field],true).data;
 const after=readDavCalendarInstanceFields(next,input);if(after.start!==c.before.start||after.end!==c.before.end||edited.some(key=>after.values[key]!==changes[key]))bad();
 return{data:next,uid:input.uid,changed:true,preview:['Nur dieses Vorkommen: '+input.recurrenceId,'Bisherige Ausnahmezeit bleibt unverändert: '+c.before.start+' – '+c.before.end,...edited.flatMap(key=>[(key==='title'?'Titel':key==='location'?'Ort':'Notizen')+' vorher: '+c.values[key],(key==='title'?'Titel':key==='location'?'Ort':'Notizen')+' nachher: '+changes[key]]),c.previous?'Bestehende Einzelausnahme ändern.':'Neue Einzelausnahme aus den Seriendaten erzeugen; andere Vorkommen und Serienmaster bleiben unverändert.']};
}

function floatingDefinitionExamples(data,{uid,recurrenceId,viewZone},afterData=null){
 return [...new Set([viewZone,'America/New_York','Europe/Berlin','Australia/Sydney','Asia/Kolkata'])].map(zone=>{
  const value=text=>{try{const c=davCalendarInstanceFieldContext(text,{uid,recurrenceId,viewZone:zone});if(c.profile!=='floating-end')return null;const start=c.before.start.replace(/\.000$/,''),end=c.before.end.replace(/\.000$/,''),a=davNamedTimeInstant(start,zone),b=davNamedTimeInstant(end,zone);return a===null||b===null||b<=a?null:{start,end,minutes:(b-a)/60000}}catch{return null}};
  return{zone,before:value(data),...(afterData?{after:value(afterData)}:{})};
 });
}
export function rewriteDavCalendarFloatingDefinition(data,input={}){
 const {uid,recurrenceId,viewZone,start,end,changes,acknowledgeFloatingTime}=input,c=davCalendarInstanceFieldContext(data,{uid,recurrenceId,viewZone});
 if(c.profile!=='floating-end'||c.previous||acknowledgeFloatingTime!==true||!changes||typeof changes!=='object'||Array.isArray(changes)||Object.keys(changes).length>3||Object.keys(changes).some(key=>!['title','location','notes'].includes(key)))bad();
 const properties={title:'SUMMARY',location:'LOCATION',notes:'DESCRIPTION'};for(const field of Object.keys(changes))rewriteText(data,properties[field],uid,null,changes[field],true);
 // Existing complete membership, boundary/Gap/Fold and target validation remains authoritative.
 const timed=rewriteDavCalendarFloatingInstance(data,{uid,recurrenceId,viewZone,start,end,preserveDuration:false});let next=timed.data;
 if(!timed.changed){
  // An explicit new wall-time definition is semantically meaningful in other
  // views even when the chosen view is unchanged. Old timing no-op stays intact.
  const starts=calendarTargets(data,'DTSTART'),ends=calendarTargets(data,'DTEND'),first=starts.entries.find(e=>!e.recurrenceId),last=ends.entries.find(e=>!e.recurrenceId);if(!first?.text||!last?.text)bad();
  next=materializeDavCalendarInstance(data,{first,replacements:[{line:first.text,text:first.text.prefix+':'+c.compact(start)+first.text.tail},{line:last.text,text:last.text.prefix+':'+c.compact(end)+last.text.tail}],recurrenceLine:first.text.prefix.replace(/^DTSTART/i,'RECURRENCE-ID')+':'+c.identity,newline:starts.newline});
 }
 if(Object.keys(changes).length)next=rewriteDavCalendarInstanceFields(next,{uid,recurrenceId,viewZone,changes}).data;
 const after=davCalendarInstanceFieldContext(next,{uid,recurrenceId,viewZone});if(!after.previous||after.profile!=='floating-end'||after.before.start!==start||after.before.end!==end)bad();
 const examples=floatingDefinitionExamples(data,{uid,recurrenceId,viewZone},next),human=v=>v.slice(8,10)+'.'+v.slice(5,7)+'.'+v.slice(0,4)+' '+v.slice(11),span=v=>v?human(v.start)+' – '+human(v.end)+' ('+v.minutes+' verstrichene Minuten)':'Für diese Serie nicht eindeutig überprüfbar';
 return{data:next,uid,changed:true,preview:['Bewusst neue lokale Anfangs- und Endangaben für nur dieses Vorkommen festlegen.','Aktuelle Ansicht: '+viewZone+'. Die Serie hat keine feste Zeitzone.','Beispiele anderer Ansichten, keine vollständige Prüfung aller Zeitzonen:',...examples.map(row=>row.zone+': bisher '+span(row.before)+'; neu '+span(row.after)),...Object.keys(changes).flatMap(key=>[(key==='title'?'Titel':key==='location'?'Ort':'Notizen')+' bisher: '+c.values[key],(key==='title'?'Titel':key==='location'?'Ort':'Notizen')+' neu: '+changes[key]]),'Andere Vorkommen und Serienmaster bleiben bytegleich. Nur diese neue Ausnahme wird mit den ausdrücklich gewählten lokalen Zeitangaben und Feldänderungen gemeinsam gespeichert.'],timeDecision:{viewZone,start,end,examples,allZonesChecked:false}};
}
