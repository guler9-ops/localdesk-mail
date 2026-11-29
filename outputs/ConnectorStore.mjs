import {DatabaseSync} from 'node:sqlite';
import {constants,existsSync,lstatSync,mkdirSync,openSync,closeSync,readSync,readdirSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {randomBytes,randomUUID,timingSafeEqual} from 'node:crypto';
import {uuid,idem,sha,publicId,publicKey,verifyFrame,failure,exact,endpoint} from './ConnectorProtocol.mjs';
const fail=()=>failure(503,'Der private Connector-Verlauf ist nicht sicher verfügbar. Es wird nichts erneut ausgeführt.');
const owned=stat=>typeof process.getuid!=='function'||stat.uid===process.getuid();
const safe=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const equal=(a,b)=>safe(a)&&safe(b)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
const allowedFiles=new Set(['.owner.sqlite','.owner.sqlite-journal','state.sqlite','state.sqlite-wal','state.sqlite-shm']);
function validConfig(config){
 if(!(exact(config,['v','revision','device','endpoint','publicId','publicKey','enabled','whatsapp','clients'])||exact(config,['v','revision','device','endpoint','publicId','publicKey','enabled','whatsapp','clients','metaInbox']))||config.v!==1||!uuid(config.revision)||!uuid(config.device)||
  endpoint(config.endpoint)!==config.endpoint||config.publicId!==null&&!publicId(config.publicId)||typeof config.enabled!=='boolean'||typeof config.whatsapp!=='boolean'||Object.hasOwn(config,'metaInbox')&&typeof config.metaInbox!=='boolean'||
  !Array.isArray(config.clients)||config.clients.length>30||!config.clients.every(uuid)||new Set(config.clients).size!==config.clients.length||config.enabled&&!config.publicId)throw fail();
 publicKey(config.publicKey);return config;
}
function privateFile(path,{create=false}={}){
 let fresh=false;
 if(!existsSync(path)){
  if(!create)throw fail();const descriptor=openSync(path,constants.O_CREAT|constants.O_EXCL|constants.O_RDWR|constants.O_NOFOLLOW,0o600);closeSync(descriptor);fresh=true;
 }
 const stat=lstatSync(path);if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1||!owned(stat)||(stat.mode&0o077))throw fail();
 if(!fresh){const descriptor=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);try{const prefix=Buffer.alloc(16);if(readSync(descriptor,prefix,0,16,0)!==16||prefix.toString()!=='SQLite format 3\0')throw fail()}finally{closeSync(descriptor)}}
 return fresh;
}
function database(path){const db=new DatabaseSync(path);db.exec('PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=0; PRAGMA synchronous=FULL;');return db}
// The permanent owner SQLite file holds a real native EXCLUSIVE transaction
// until drain. SIGKILL releases its OS lock; its pathname is never unlinked.
export function openConnectorStore(directory,role,{clock=Date.now}={}){
 if(!isAbsolute(directory)||!['server','client'].includes(role))throw fail();
 mkdirSync(directory,{recursive:true,mode:0o700});const stat=lstatSync(directory);
 if(!stat.isDirectory()||stat.isSymbolicLink()||!owned(stat)||(stat.mode&0o077)||readdirSync(directory).some(name=>!allowedFiles.has(name)))throw fail();
 const ownerPath=join(directory,'.owner.sqlite'),dataPath=join(directory,'state.sqlite');
 if(existsSync(ownerPath)!==existsSync(dataPath))throw fail();
 let owner,db,retired=false,closed=false,fault=false;const claims=new Set();
 try{
  const fresh=privateFile(ownerPath,{create:true});owner=database(ownerPath);
  owner.exec('PRAGMA journal_mode=DELETE;');
  if(fresh)owner.exec("BEGIN EXCLUSIVE;CREATE TABLE owner(purpose TEXT NOT NULL);INSERT INTO owner VALUES('outlook-connector-owner-v1');PRAGMA user_version=1;COMMIT;");
  if(owner.prepare('PRAGMA user_version').get().user_version!==1||owner.prepare('SELECT purpose FROM owner').all().length!==1||owner.prepare('SELECT purpose FROM owner').get().purpose!=='outlook-connector-owner-v1')throw fail();
  owner.exec('BEGIN EXCLUSIVE;');
  const dataFresh=privateFile(dataPath,{create:fresh});db=database(dataPath);db.exec('PRAGMA journal_mode=WAL;');
  if(dataFresh){db.exec(`BEGIN IMMEDIATE;
   CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
   CREATE TABLE codes(id TEXT PRIMARY KEY,hash TEXT NOT NULL,expires INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0);
   CREATE TABLE peers(id TEXT PRIMARY KEY,public_id TEXT UNIQUE NOT NULL,public_key TEXT NOT NULL,counter INTEGER NOT NULL,seen TEXT NOT NULL DEFAULT '0000000000000001',poll_counter INTEGER NOT NULL DEFAULT 0,revoked INTEGER NOT NULL DEFAULT 0,session TEXT);
   CREATE TABLE calls(principal TEXT NOT NULL,key_hash TEXT NOT NULL,digest TEXT NOT NULL,request_id TEXT NOT NULL,state TEXT NOT NULL,status INTEGER,created INTEGER NOT NULL,PRIMARY KEY(principal,key_hash));
   INSERT INTO meta VALUES('role','${role}');INSERT INTO meta VALUES('counter','0');
   PRAGMA user_version=1;COMMIT;`);}
  if(db.prepare('PRAGMA user_version').get().user_version!==1||db.prepare("SELECT value FROM meta WHERE key='role'").get()?.value!==role||!/^\d{1,16}$/.test(db.prepare("SELECT value FROM meta WHERE key='counter'").get()?.value||'')||db.prepare('PRAGMA quick_check').get().quick_check!=='ok')throw fail();
  const integer=value=>Number.isSafeInteger(value)&&value>=0;
  const keys=role==='server'?['role','counter','admin_hash']:['role','counter','config'];
  for(const row of db.prepare('SELECT key,value FROM meta').all()){
   if(!keys.includes(row.key)||row.key==='admin_hash'&&!safe(row.value))throw fail();
   if(row.key==='config')validConfig(JSON.parse(row.value));
  }
  for(const row of db.prepare('SELECT * FROM peers').all()){
   if(role!=='server'||!uuid(row.id)||!publicId(row.public_id)||!integer(row.counter)||row.counter<1||!/^[a-f0-9]{16}$/.test(row.seen)||!integer(row.poll_counter)||row.poll_counter>row.counter||![0,1].includes(row.revoked)||row.session!==null&&!uuid(row.session))throw fail();publicKey(row.public_key);
  }
  for(const row of db.prepare('SELECT * FROM codes').all())if(role!=='server'||!uuid(row.id)||!safe(row.hash)||!integer(row.expires)||!integer(row.attempts)||row.attempts>5)throw fail();
  for(const row of db.prepare('SELECT * FROM calls').all())if(role!=='client'||!uuid(row.principal)||!safe(row.key_hash)||!safe(row.digest)||!uuid(row.request_id)||!integer(row.created)||!['dispatching','unknown','local_response'].includes(row.state)||(row.state==='local_response'?!integer(row.status)||row.status<100||row.status>599:row.status!==null))throw fail();
  for(const name of readdirSync(directory)){if(!allowedFiles.has(name))throw fail();const info=lstatSync(join(directory,name));if(!info.isFile()||info.isSymbolicLink()||info.nlink!==1||!owned(info)||(info.mode&0o077))throw fail();}
 }catch{try{db?.close()}catch{}try{owner?.close()}catch{}throw fail()}
 const current=()=>{if(retired||closed||fault)throw fail();return true};
 function transaction(callback,{receipt=false}={}){
  if(closed||fault||!receipt&&retired)throw fail();db.exec('BEGIN IMMEDIATE');let committing=false;
  try{const result=callback();if(result?.then)throw fail();committing=true;db.exec('COMMIT');return result}catch(error){if(committing)fault=true;try{db.exec('ROLLBACK')}catch{}throw error}
 }
 const peer=id=>db.prepare('SELECT * FROM peers WHERE id=? AND revoked=0').get(id);
 function authenticated(input,signature,{strict=false}={}){
  const row=peer(input.peer);if(!row||!verifyFrame(input,signature,row.public_key))throw failure(403,'Die Geräteverbindung ist nicht gültig.');
  const next=Number(input.counter);if(!Number.isSafeInteger(next)||!Number.isSafeInteger(row.counter)||row.counter<1||!/^[a-f0-9]{16}$/.test(row.seen))throw fail();
  let high=row.counter,seen=BigInt('0x'+row.seen);
  if(strict&&next<=high)throw failure(409,'Dieser Geräteaufruf wurde bereits verwendet.');
  if(next>high){const delta=next-high;seen=delta>=64?1n:((seen<<BigInt(delta))|1n)&((1n<<64n)-1n);high=next;}
  else{const behind=high-next;if(behind>=64||(seen&(1n<<BigInt(behind))))throw failure(409,'Dieser Geräteaufruf wurde bereits verwendet.');seen|=1n<<BigInt(behind);}
  if(input.path==='/connector/v1/poll'&&next<=row.poll_counter)throw failure(409,'Ein neuerer Geräteabruf liegt bereits vor.');
  const bits=seen.toString(16).padStart(16,'0');
  if(db.prepare('UPDATE peers SET counter=?,seen=?,poll_counter=? WHERE id=? AND counter=? AND seen=? AND revoked=0').run(high,bits,input.path==='/connector/v1/poll'?next:row.poll_counter,row.id,row.counter,row.seen).changes!==1)throw failure(409,'Die Geräteverbindung wurde geändert.');
  return {...row,counter:high,seen:bits};
 }
 return Object.freeze({
  assertCurrent:current,
  retire(){retired=true},
  async drain(){if(!retired)throw fail();while(claims.size)await Promise.allSettled([...claims].map(claim=>claim.done));if(!closed){db.close();owner.close();closed=true}},
  setAdminHash(hash){current();if(role!=='server'||!safe(hash))throw fail();return transaction(()=>{if(db.prepare("SELECT value FROM meta WHERE key='admin_hash'").get())throw fail();db.prepare('INSERT INTO meta VALUES(?,?)').run('admin_hash',hash)})},
  isAdmin(secret){current();const hash=db.prepare("SELECT value FROM meta WHERE key='admin_hash'").get()?.value;return typeof secret==='string'&&equal(hash,sha(secret))},
  newCode(){current();if(role!=='server')throw fail();return transaction(()=>{
   db.prepare('DELETE FROM codes WHERE expires<?').run(clock());if(db.prepare('SELECT count(*) n FROM codes').get().n>=200)throw failure(429,'Zu viele offene Paarungen.');
   const id=randomUUID(),secret=randomBytes(32).toString('base64url'),expiresAt=clock()+600000;db.prepare('INSERT INTO codes(id,hash,expires) VALUES(?,?,?)').run(id,sha(secret),expiresAt);return {code:id+'.'+secret,expiresAt};
  })},
  pair({id,publicKey:pub,code},signed,signature){
   current();if(role!=='server'||!uuid(id)||signed.peer!==id||signed.path!=='/connector/v1/pair'||!verifyFrame(signed,signature,pub))throw failure(403,'Die Paarung wurde nicht bestätigt.');publicKey(pub);
   const pieces=typeof code==='string'?code.split('.'):[];
   if(pieces.length!==2||!uuid(pieces[0])||!/^[A-Za-z0-9_-]{43}$/.test(pieces[1]))throw failure(403,'Der Paarcode ist ungültig.');
   // Failed attempts are committed as well; throwing inside the transaction
   // would accidentally reset the durable attempt bound.
   const result=transaction(()=>{
    const row=db.prepare('SELECT * FROM codes WHERE id=?').get(pieces[0]);
    if(!row||row.expires<=clock()||row.attempts>=5)return null;
    db.prepare('UPDATE codes SET attempts=attempts+1 WHERE id=?').run(row.id);
    if(!equal(row.hash,sha(pieces[1]))||db.prepare('SELECT 1 FROM peers WHERE id=?').get(id))return null;
    if(db.prepare('SELECT count(*) n FROM peers').get().n>=100)throw failure(429,'Die Geräteanzahl ist begrenzt.');
    const public_id=randomBytes(18).toString('base64url');db.prepare('INSERT INTO peers(id,public_id,public_key,counter) VALUES(?,?,?,?)').run(id,public_id,pub,Number(signed.counter));db.prepare('DELETE FROM codes WHERE id=?').run(row.id);return {id,publicId:public_id};
   });if(!result)throw failure(403,'Der Paarcode ist abgelaufen, verwendet oder nicht gültig.');return result;
  },
  accept(signed,signature){current();if(role!=='server'||!['/connector/v1/poll','/connector/v1/result','/connector/v1/disconnect'].includes(signed.path))throw fail();return transaction(()=>authenticated(signed,signature))},
  connect(signed,signature){current();if(role!=='server'||signed.path!=='/connector/v1/connect')throw fail();return transaction(()=>{const row=authenticated(signed,signature,{strict:true}),session=randomUUID();db.prepare('UPDATE peers SET session=? WHERE id=?').run(session,row.id);return {id:row.id,publicId:row.public_id,session}})},
  peerForPublic(id){current();if(role!=='server'||!publicId(id))throw fail();return db.prepare('SELECT id,public_id,session FROM peers WHERE public_id=? AND revoked=0').get(id)||null},
  assertPeer(id,session){current();if(role!=='server')throw fail();const row=peer(id);if(!row||!uuid(session)||row.session!==session)throw failure(403,'Diese Geräteverbindung wurde beendet.');return row},
  revoke(id){current();if(role!=='server'||!uuid(id))throw fail();db.prepare('UPDATE peers SET revoked=1,session=NULL WHERE id=?').run(id)},
  disconnect(id,session){current();if(role!=='server'||!uuid(id)||!uuid(session))throw fail();db.prepare('UPDATE peers SET session=NULL WHERE id=? AND session=?').run(id,session)},
  peers(){current();if(role!=='server')throw fail();return db.prepare('SELECT id,public_id,revoked FROM peers').all()},
  hasPeer(id){current();return role==='server'&&uuid(id)&&!!peer(id)},
  clientConfig(){current();if(role!=='client')throw fail();const row=db.prepare("SELECT value FROM meta WHERE key='config'").get();if(!row)return null;try{return validConfig(JSON.parse(row.value))}catch{fault=true;throw fail()}},
  saveClientConfig(config){
   current();if(role!=='client')throw fail();validConfig(config);return transaction(()=>db.prepare("INSERT INTO meta(key,value) VALUES('config',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(JSON.stringify(config)));
  },
  nextCounter(){current();if(role!=='client')throw fail();return transaction(()=>{const prior=Number(db.prepare("SELECT value FROM meta WHERE key='counter'").get().value);if(!Number.isSafeInteger(prior)||prior>=Number.MAX_SAFE_INTEGER)throw fail();const next=prior+1;db.prepare("UPDATE meta SET value=? WHERE key='counter'").run(String(next));return String(next)})},
  reserve({principal,key,digest,requestId}){
   current();if(role!=='client'||!uuid(principal)||!idem(key)||!safe(digest)||!uuid(requestId))throw fail();
   const keyHash=sha(key);transaction(()=>{
    const row=db.prepare('SELECT digest,state,request_id FROM calls WHERE principal=? AND key_hash=?').get(principal,keyHash);
    if(row){const error=failure(409,row.digest===digest?'Dieser Aufruf wurde bereits übergeben. Er wird nicht erneut ausgeführt.':'Dieser Aufrufschlüssel gehört zu anderen Originaldaten.');error.receipt={id:row.request_id,state:row.state};throw error;}
    if(db.prepare('SELECT count(*) n FROM calls').get().n>=10000)throw failure(507,'Der Aufrufverlauf ist voll. Alte oder unklare Quittungen werden nicht gelöscht.');
    db.prepare('INSERT INTO calls VALUES(?,?,?,?,?,?,?)').run(principal,keyHash,digest,requestId,'dispatching',null,clock());
   });
   let release,finished=false;const claim={done:new Promise(resolve=>release=resolve)};claims.add(claim);
   return Object.freeze({finish(status=null){if(finished)return;try{if(status!==null&&(!Number.isInteger(status)||status<100||status>599))throw fail();transaction(()=>db.prepare('UPDATE calls SET state=?,status=? WHERE principal=? AND key_hash=?').run(status!==null?'local_response':'unknown',status,principal,keyHash),{receipt:true})}finally{finished=true;claims.delete(claim);release()}}});
  },
  receipts(){current();return db.prepare('SELECT principal,request_id,state,status,created FROM calls ORDER BY created DESC LIMIT 100').all()},
 });
}
