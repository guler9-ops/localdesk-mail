import{createBrowserMailStorageConnection}from'./BrowserMailStorageConnection.mjs';
const fail=(code,message)=>Object.assign(Error(message),{code});
// No HTTP, JSON, browser storage value or localStorage flag can supply this
// application-owned early source connection. Native host implementation pending.
export function createMailStorageBrowserBootstrap({earlyOwner=null,onChange=()=>{},readResume=()=>null,writeResume=()=>{},clearResume=()=>{}}={}){
 let connection=null,state={phase:'unavailable',code:'missing-early-owner',writable:false},proposal=null,progress=null,controller=null,closed=false,closing=false;const operationWaiters=new Set();
 const emit=()=>{const value=Object.freeze({...state,proposal:proposal?{...proposal}:null,progress:progress?structuredClone(progress):null});onChange(value);return value};
 const enter=()=>{if(closed||closing)throw fail('closed','Storage setup is closed');if(controller)throw fail('busy','Storage setup is already running');controller=new AbortController();return controller};
 const current=operation=>{if(closed||controller!==operation)throw fail('closed','The original storage setup changed');operation.signal.throwIfAborted()};
 const leave=operation=>{if(controller===operation){controller=null;for(const resolve of operationWaiters)resolve();operationWaiters.clear()}};
 const issue=error=>{state={...state,phase:'blocked',writable:false,code:error.code||'storage',message:error.message};return emit()};
 async function settlePending(){closing=true;if(controller){controller.abort();await new Promise(resolve=>operationWaiters.add(resolve))}if(connection?.state().mode==='prepared')await connection.cancel()}
 function ensure(){if(!connection)throw fail('missing-early-owner','A real Native source owner and original early writer bindings are required');return connection}
 return Object.freeze({
  snapshot:()=>emit(),
  async check(){const operation=enter();try{state={phase:'checking',writable:false};emit();if(!earlyOwner){state={phase:'unavailable',code:'missing-early-owner',writable:false};return emit()}if(!connection)connection=createBrowserMailStorageConnection(earlyOwner);await connection.start();current(operation);const actual=connection.state();state={...actual,phase:actual.writable?'active':actual.mode==='unmigrated'?'ready':'blocked'};return emit()}catch(error){return issue(error)}finally{leave(operation)}},
  async prepare({resume=false,chunked=true}={}){const operation=enter();try{ensure();proposal=null;progress=null;state={...state,phase:'preparing',writable:false};emit();const hint=resume?readResume():null;const prepared=await connection.prepare({chunked,signal:operation.signal,...(typeof hint?.id==='string'?{resumeId:hint.id}:{}),onProgress(value){current(operation);progress=structuredClone(value);try{writeResume({version:1,id:value.id,sourceHash:value.sourceHash})}catch{}emit()}});current(operation);proposal={id:prepared.id,sourceHash:prepared.sourceHash,counts:prepared.counts||{},paged:prepared.paged===true};state={...state,phase:'prepared',writable:false};return emit()}catch(error){return issue(error)}finally{leave(operation)}},
  async activate({confirm=false}={}){if(confirm!==true||!proposal?.id)throw fail('confirmation','Confirm the actual prepared migration');const operation=enter();try{state={...state,phase:'activating',writable:false};emit();await ensure().activate({id:proposal.id,confirm:true});current(operation);const actual=connection.state();state={...actual,phase:actual.writable?'active':'blocked'};if(actual.writable){proposal=null;try{clearResume()}catch{}}return emit()}catch(error){return issue(error)}finally{leave(operation)}},
  async cancel(){if(controller){controller.abort();return emit()}const operation=enter();try{await ensure().cancel();current(operation);proposal=null;progress=null;const actual=connection.state();state={...actual,phase:actual.writable?'active':actual.mode==='unmigrated'?'ready':'blocked'};return emit()}catch(error){return issue(error)}finally{leave(operation)}},
  async reload(){const operation=enter();try{await ensure().reload();current(operation);const actual=connection.state();state={...actual,phase:actual.writable?'active':actual.mode==='unmigrated'?'ready':'blocked'};return emit()}catch(error){return issue(error)}finally{leave(operation)}},
  settlePending,async close(){if(closed)return;await settlePending();closed=true;await connection?.close()},
 });
}
