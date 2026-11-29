import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
// Fixed application resources only. There is no request-controlled filesystem path.
const manifest={
  "Outlook-Calendar-Confirmed-Copies.mjs": {
    "sha256": "db438fd336685ecd1e0ff552f0871e90664956ba4a7d59d9fb22e85259260091",
    "bytes": 24802
  },
  "Outlook-Calendar-Day-View.mjs": {
    "sha256": "d351b1ccebb0e0d2a96eb9b34b3e8187802968e7540695e65fcca374f95c89e4",
    "bytes": 5364
  },
  "Outlook-Calendar-Event-Timing.mjs": {
    "sha256": "f7417cad3637d6783b76b009202b42c3174db1cf115ff61d9fff5ccbdb5a52a2",
    "bytes": 10342
  },
  "Outlook-Calendar-Exchange.mjs": {
    "sha256": "3c302203a140f4a5af95fc0ceb267a0e93981087035f0374db48f0448102bcd7",
    "bytes": 21137
  },
  "Outlook-Calendar-Nominal-Callbacks.mjs": {
    "sha256": "4db361b4c700285468f3c81ac1e84c1240fee3f4526e92fb09da675288072e84",
    "bytes": 7240
  },
  "Outlook-Calendar-Serialization-Authority.mjs": {
    "sha256": "c92d52d3ff170e08311490859a3f6eb1ad1076594c9be1d3e321457101318a4c",
    "bytes": 1836
  },
  "Outlook-Calendar-Source-Day.mjs": {
    "sha256": "f895c7d1da3600ed4c40af64907e6a7a66f33f56d298ff4f9b667339c1b8eea3",
    "bytes": 8352
  },
  "Outlook-Calendar-Zone-Data.mjs": {
    "sha256": "082a489ab85d4f0ebc47b0b44f11de44776bd2249101357eded66145ac52ea84",
    "bytes": 1258171
  },
  "Outlook-Calendar-Zone-Engine.mjs": {
    "sha256": "d2bcbf1eb28c1616d901575d20a82c486be567207a0040058ddd38c6c08f0d3b",
    "bytes": 2097
  },
  "Outlook-Calendar-adapter.mjs": {
    "sha256": "e81a99cbf6c2c17b333f765b82638b1805fd3a8f5a9f80f465f61e7de9d21da5",
    "bytes": 9040
  },
  "Outlook-Calendar-binary.mjs": {
    "sha256": "98332ac2ad5dd78c81bb93851d18ce6bdb529c28b88f8098a7e762e5413e95c8",
    "bytes": 4843
  },
  "Outlook-Calendar-component.mjs": {
    "sha256": "2f0ab0c26b9f87fd4c2ad704d437775c76adba10d2d7762ae376a514079f1f01",
    "bytes": 16720
  },
  "Outlook-Calendar-component_parser.mjs": {
    "sha256": "6485e8a60826b1342f4ccb2aa053104705877c63ce923b82385c74b8b2685840",
    "bytes": 3933
  },
  "Outlook-Calendar-design.mjs": {
    "sha256": "4b6bfa9068f6c5566550a87fabdb8e2af7fd8cea94a65ae950aa05d05af52fd3",
    "bytes": 28928
  },
  "Outlook-Calendar-duration.mjs": {
    "sha256": "1bf725f333e35beb0f030238a8a278aa0ae5a782b5db21ed93ed8235867fe238",
    "bytes": 9547
  },
  "Outlook-Calendar-event.mjs": {
    "sha256": "45a6fb30ac65a49638a9cd03a09328bc47b81216660061fa3d5bb07bf9d2d640",
    "bytes": 15008
  },
  "Outlook-Calendar-helpers.mjs": {
    "sha256": "47c2420c5eb2b6ac9292fb048d88b5c3450af7427628640da5b804c96d9a1e39",
    "bytes": 9262
  },
  "Outlook-Calendar-module.mjs": {
    "sha256": "608077df2fffb4331278e5435117bde2dd87383812243a160f4bbbb1aabf0edb",
    "bytes": 2106
  },
  "Outlook-Calendar-parse.mjs": {
    "sha256": "809eb1ce35f5b8f341289b2823a090f4ba29c01f70d15a71eeda90112fc5bcf6",
    "bytes": 17154
  },
  "Outlook-Calendar-period.mjs": {
    "sha256": "07da1555271a6b5336ac90e725cde8638984b6bda462e02bcc73d243f9aefb5a",
    "bytes": 7455
  },
  "Outlook-Calendar-property.mjs": {
    "sha256": "1f9615697cee2464af66002597e2810e5b586e7279fefe81321e3e849018ecd9",
    "bytes": 11627
  },
  "Outlook-Calendar-recur.mjs": {
    "sha256": "9a7a8f2f1f35b17e914b45e042241ecb659bfc477cca612486bcbd1200362307",
    "bytes": 18715
  },
  "Outlook-Calendar-recur_expansion.mjs": {
    "sha256": "f83936898dd84b8bf9f87de07b26fcc595c6b99540da5656c121b5346fbc36d4",
    "bytes": 13292
  },
  "Outlook-Calendar-recur_iterator.mjs": {
    "sha256": "e22a33ae1100ce4a427d08f47a2c9b65ad48ba68eba63d3b7c2d9bea3880ccf7",
    "bytes": 52051
  },
  "Outlook-Calendar-stringify.mjs": {
    "sha256": "c7c8de3e8160f4411d9a59e51c1c983eba211d0ee63e5b7743d21003d65da541",
    "bytes": 9042
  },
  "Outlook-Calendar-time.mjs": {
    "sha256": "8151d0a728a8876f845872d6fcc8d3b20080bfc6793ebeccb1dfaae589e21207",
    "bytes": 37973
  },
  "Outlook-Calendar-timezone.mjs": {
    "sha256": "38d00581c187618f7361b3f4317b8aeb5dd2c5aa42ca10b4af027f09c257f7b3",
    "bytes": 17152
  },
  "Outlook-Calendar-timezone_service.mjs": {
    "sha256": "43a78be0aa53892d438b4f9357d6571f88027dc0b2ef21f8ad2fbd8719e7a008",
    "bytes": 3215
  },
  "Outlook-Calendar-types.mjs": {
    "sha256": "7c76fafd4437fd24d4471eb36430d2ce46272ba405f4635044433bfab4738767",
    "bytes": 4147
  },
  "Outlook-Calendar-utc_offset.mjs": {
    "sha256": "507d0f6263c7065936791d894e432cb2a2d4925c38129363a3b386cf1de2356c",
    "bytes": 6345
  },
  "Outlook-Calendar-vcard_time.mjs": {
    "sha256": "08e196ecbd5f22e837fbc2c97e71a919e9f1a1ab945e225c2bfd9789a7ed5d3d",
    "bytes": 6158
  }
};
const keys=new Map(Object.entries(manifest).map(([name,record])=>['/calendar-assets/'+name,{name,...record}]));
const resourceBase=new URL('./',import.meta.url);
export function createCalendarAssetRoute({read=readFile}={}){
 const inFlight=new Map();
 function bytesFor(record){
  if(inFlight.has(record.name))return inFlight.get(record.name);
  const promise=Promise.resolve().then(()=>read(new URL(record.name,resourceBase))).then(value=>{
   const bytes=Buffer.from(value);
   if(bytes.length!==record.bytes||createHash('sha256').update(bytes).digest('hex')!==record.sha256)throw Error('resource unavailable');
   return bytes;
  }).finally(()=>{if(inFlight.get(record.name)===promise)inFlight.delete(record.name)});
  inFlight.set(record.name,promise);return promise;
 }
 return async function calendarAssetRoute(req,res){
  if(typeof req.url!=='string'||!/^\/calendar-assets(?:\/|%|\?|$)/.test(req.url))return false;
  const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Cross-Origin-Resource-Policy':'same-origin'};
  const reply=(status,body,extra={})=>{res.writeHead(status,{...headers,'Content-Type':'text/plain; charset=utf-8',...extra});res.end(req.method==='HEAD'?undefined:body);return true};
  const record=keys.get(req.url);
  if(!record)return reply(404,'Resource not found.');
  if(!['GET','HEAD'].includes(req.method))return reply(405,'Method not allowed.',{Allow:'GET, HEAD'});
  let bytes;
  try{bytes=await bytesFor(record)}catch{return reply(503,'Calendar resources unavailable.')}
  return reply(200,bytes,{'Content-Type':'text/javascript; charset=utf-8','Content-Length':bytes.length});
 };
}
