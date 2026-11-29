// Detector only. A browser client list is not an admission/population seal.
export function createBrowserSourceCensus({clients,origin}){
 return Object.freeze({
  async snapshot(){
   if(typeof clients?.matchAll!=='function')throw Object.assign(new Error('Service-worker census unavailable'),{code:'unsupported-census'});
   const values=await clients.matchAll({includeUncontrolled:true,type:'all'});
   return {exclusive:false,kind:'snapshot-only',clients:values.map(client=>({id:client.id,type:client.type,url:client.url})).filter(client=>new URL(client.url).origin===origin)};
  },
  acquireSeal(){throw Object.assign(new Error('Browser census cannot seal unknown/new/old contexts; native isolated-profile host required'),{code:'unsupported-host-seal'});}
 });
}
