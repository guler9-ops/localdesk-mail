// OpenAPI 3.1.1, JSON Schema 2020-12: https://spec.openapis.org/oas/v3.1.1.html
const schemaKeywords=new Set(['type','properties','required','additionalProperties','items','enum','const','description','title','format','pattern',
 'minLength','maxLength','minimum','maximum','exclusiveMinimum','exclusiveMaximum','multipleOf','minItems','maxItems','uniqueItems','minProperties','maxProperties',
 'anyOf','oneOf','allOf','not','contains','minContains','maxContains','prefixItems','dependentRequired','dependentSchemas','if','then','else',
 'propertyNames','patternProperties','unevaluatedProperties','unevaluatedItems','contentEncoding','contentMediaType']);
function validKeywordValue(key,value){
 const types=new Set(['null','boolean','object','array','number','string','integer']);
 const strings=list=>Array.isArray(list)&&list.every(item=>typeof item==='string')&&new Set(list).size===list.length;
 const jsonValue=(item,depth=0)=>depth<=24&&(item===null||['string','boolean'].includes(typeof item)||
  typeof item==='number'&&Number.isFinite(item)||Array.isArray(item)&&item.every(child=>jsonValue(child,depth+1))||
  !!item&&typeof item==='object'&&!Array.isArray(item)&&Object.values(item).every(child=>jsonValue(child,depth+1)));
 if(key==='type')return typeof value==='string'?types.has(value):strings(value)&&value.length>0&&value.every(item=>types.has(item));
 if(key==='pattern'){
  if(typeof value!=='string')return false;
  try{new RegExp(value);return true}catch{return false}
 }
 if(['description','title','format','contentEncoding','contentMediaType'].includes(key))return typeof value==='string';
 if(['minLength','maxLength','minItems','maxItems','minProperties','maxProperties','minContains','maxContains'].includes(key))return Number.isSafeInteger(value)&&value>=0;
 if(['minimum','maximum','exclusiveMinimum','exclusiveMaximum','multipleOf'].includes(key))return typeof value==='number'&&Number.isFinite(value)&&(key!=='multipleOf'||value>0);
 if(key==='uniqueItems')return typeof value==='boolean';
 if(key==='required')return strings(value);
 if(key==='dependentRequired')return !!value&&typeof value==='object'&&!Array.isArray(value)&&Object.values(value).every(strings);
 if(key==='enum')return Array.isArray(value)&&value.length>0&&value.every(item=>jsonValue(item));
 if(key==='const')return jsonValue(value);
 return true;
}
function schemaCopy(value,depth=0){
 if(depth>24)throw new Error('Ungültiges Aktionsschema.');
 if(typeof value==='boolean')return value;
 if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Ungültiges Aktionsschema.');
 const entries=[];
 for(const [key,item] of Object.entries(value)){
  // User examples/defaults are not required for validation and never exported.
  if(['examples','example','default'].includes(key))continue;
  if(!schemaKeywords.has(key))throw new Error('Nicht unterstütztes Aktionsschema.');
  if(!validKeywordValue(key,item))throw new Error('Ungültiger Wert im Aktionsschema.');
  let copy=item;
  if(['properties','patternProperties','dependentSchemas'].includes(key)){
   if(!item||typeof item!=='object'||Array.isArray(item))throw new Error('Ungültiges Aktionsschema.');
   copy=Object.fromEntries(Object.entries(item).map(([name,child])=>[name,schemaCopy(child,depth+1)]));
  }else if(['items','additionalProperties','unevaluatedProperties','unevaluatedItems','not','contains','if','then','else','propertyNames'].includes(key))copy=schemaCopy(item,depth+1);
  else if(['anyOf','oneOf','allOf','prefixItems'].includes(key)){
   if(!Array.isArray(item)||!item.length)throw new Error('Ungültiges Aktionsschema.');
   copy=item.map(child=>schemaCopy(child,depth+1));
  }
  entries.push([key,copy]);
 }
 return Object.fromEntries(entries);
}
export function buildOpenApi(tools,{port=8765}={}){
 if(!Number.isInteger(port)||port<1024||port>65535||!Array.isArray(tools)||tools.length>500)throw new Error('Ungültige API-Beschreibung.');
 const names=new Set(),variants=[],actionResponseSchemas={};
 for(const tool of tools){
 if(!tool||typeof tool.action!=='string'||!/^(?:(?:mail|calendar|tasks|contacts)_[a-z_]{1,60}|social_(?:create_draft|drafts_list|draft_read|update_draft)|(?:google|caldav)_availability_(?:sources|query)|google_calendar_(?:sources|read|(?:update|create|delete|rsvp)_(?:prepare|confirm|status)))$/.test(tool.action)||names.has(tool.action)||
    typeof tool.description!=='string'||tool.description.length>8000||tool.inputSchema?.type!=='object')throw new Error('Ungültige API-Aktion.');
  names.add(tool.action);
  const input=schemaCopy(tool.inputSchema);
  if(!Array.isArray(input.required)||input.required.some(name=>typeof name!=='string')||!input.properties||input.additionalProperties!==false)
   throw new Error('Ungültiges Eingabeschema.');
  if(Object.hasOwn(tool,'outputSchema'))actionResponseSchemas[tool.action]={type:'object',properties:{result:schemaCopy(tool.outputSchema)},required:['result'],additionalProperties:false};
  variants.push({type:'object',description:tool.description,properties:{action:{type:'string',const:tool.action},input},
   required:input.required.length?['action','input']:['action'],additionalProperties:false});
 }
 const document={openapi:'3.1.1',jsonSchemaDialect:'https://spec.openapis.org/oas/3.1/dialect/base',
  info:{title:'Outlook Lokal – freigegebene API',version:'1.0.0',description:'Momentaufnahme der für diesen Zugang aktuell verfügbaren Aktionen. Die Ausführung prüft alle aktuellen Freigaben erneut. Der lokale Outlook-Tab muss geöffnet bleiben.'},
  servers:[{url:'http://127.0.0.1:'+port,description:'Lokaler Outlook-Server auf demselben Computer'}],
  security:[{OutlookBearer:[]}],components:{securitySchemes:{OutlookBearer:{type:'http',scheme:'bearer',description:'Den separat ausgegebenen API-Schlüssel in der aufrufenden Anwendung hinterlegen. Dieses Dokument enthält keinen Schlüssel.'}}},paths:{}};
 if(!variants.length)return document;
 const errorSchema={type:'object',properties:{error:{type:'string'},code:{type:'string'},execution:{type:'string'}},required:['error']};
 const responses={'200':{description:'Ergebnis der ausgewählten Aktion.',content:{'application/json':{schema:{type:'object',properties:{result:{}},required:['result'],additionalProperties:false}}}}};
 for(const [status,description] of Object.entries({'400':'Ungültige Anfrage.','401':'API-Schlüssel ungültig oder pausiert.','403':'Aktion oder Umfang aktuell nicht freigegeben.',
  '413':'Aktionsabhängiges Anfragegrößenlimit überschritten.','415':'Content-Type application/json erforderlich.','429':'Warteschlange voll; Retry-After beachten.',
  '503':'Lokalen Outlook-Tab öffnen und geöffnet lassen.','504':'Zeitüberschreitung; bei Schreibaktionen vor einer Wiederholung den tatsächlichen Zustand prüfen.'}))
  responses[status]={description,content:{'application/json':{schema:errorSchema}}};
 document.paths['/api/v1/call']={post:{operationId:'callOutlook',summary:'Eine freigegebene Outlook-Aktion ausführen',
  description:'action wählt genau eine der beschriebenen Eingabevarianten. Rechte, Umfang und aktionsabhängige Bodylimits bleiben bei jedem Aufruf maßgeblich. Keine zusätzliche Freigabe durch den Import dieses Dokuments.',
  requestBody:{required:true,content:{'application/json':{schema:{oneOf:variants}}}},responses}};
 if(Object.keys(actionResponseSchemas).length)document.paths['/api/v1/call'].post['x-outlook-action-response-schemas']=actionResponseSchemas;
 return document;
}
