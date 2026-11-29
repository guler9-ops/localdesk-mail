const MAX=256*1024;
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===[...keys].sort().join(',');
export function serveNativeMailApiControl({input,output,control}){
 let buffer=Buffer.alloc(0),closed=false,tail=Promise.resolve(),pendingBytes=0,finish;const seen=new Set(),finished=new Promise(r=>finish=r);
 function close(){if(closed)return;closed=true;buffer=Buffer.alloc(0);input.destroy();output.destroy();Promise.resolve(control.retire()).catch(()=>{}).finally(finish)}
 async function request(bytes){
  if(closed)return;let q;try{q=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}catch{close();return}
  if(!exact(q,['version','id','operation','args'])||q.version!==1||typeof q.id!=='string'||!(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/).test(q.id)||seen.has(q.id)){close();return}seen.add(q.id);if(seen.size>256)seen.delete(seen.values().next().value);
  let response;try{
   let result;
   if(['beginHandoff','abortHandoff','status'].includes(q.operation)){if(!exact(q.args,[]))throw Error('Invalid owner control arguments');result=q.operation==='beginHandoff'?await control.beginHandoff():q.operation==='abortHandoff'?await control.abortClaims():control.status()}
   else if(q.operation==='bindDocument'){result=await control.bindDocument(q.args)
   }else if(q.operation==='commitHandoff'){result=await control.commitHandoff(q.args)
   }else if(q.operation==='cancelHandoff'){result=await control.cancelHandoff(q.args)
   }else if(q.operation==='retireDocument'){result=await control.retireDocument(q.args)}
   else throw Error('Unknown owner control operation');
   response={version:1,id:q.id,ok:true,result};
  }catch(error){response={version:1,id:q.id,ok:false,error:{code:typeof error.code==='string'?error.code:'mail-api-owner-control',message:'Die private E-Mail-Auftragsverbindung konnte nicht geändert werden.'}}}
  if(closed)return;const bytesOut=Buffer.from(JSON.stringify(response)+'\n');if(bytesOut.length>MAX||output.writableLength+bytesOut.length>MAX*2){close();return}output.write(bytesOut);
 }
 input.on('data',chunk=>{if(closed)return;buffer=Buffer.concat([buffer,chunk]);for(;;){const i=buffer.indexOf(10);if(i<0)break;if(!i||i>MAX){close();return}const row=buffer.subarray(0,i);buffer=buffer.subarray(i+1);pendingBytes+=row.length;if(pendingBytes>MAX*2){close();return}tail=tail.then(()=>request(row)).catch(()=>close()).finally(()=>{pendingBytes-=row.length});}if(buffer.length>MAX)close()});
 input.once('end',close);input.once('error',close);output.once('error',close);
 return Object.freeze({close,finished,get closed(){return closed}});
}
