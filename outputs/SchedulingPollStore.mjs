import {DatabaseSync} from 'node:sqlite';
import {constants,existsSync,lstatSync,mkdirSync,openSync,closeSync,readdirSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
const fail=()=>Object.assign(Error('Der private Abstimmungsverlauf ist nicht sicher verfügbar. Keine Wiederholung; Zustand prüfen.'),{status:503});
const owned=s=>typeof process.getuid!=='function'||s.uid===process.getuid();
const allowed=new Set(['owner.sqlite','owner.sqlite-journal','polls.sqlite','polls.sqlite-wal','polls.sqlite-shm']);
export function openSchedulingPollStore(directory){
 if(!isAbsolute(directory))throw fail();mkdirSync(directory,{recursive:true,mode:0o700});const root=lstatSync(directory);
 if(!root.isDirectory()||root.isSymbolicLink()||(root.mode&0o077)||!owned(root)||readdirSync(directory).some(n=>!allowed.has(n)))throw fail();
 const paths=['owner.sqlite','polls.sqlite'].map(n=>join(directory,n));if(existsSync(paths[0])!==existsSync(paths[1]))throw fail();
 const fresh=!existsSync(paths[0]);let owner,db,retired=false,fault=false;const identities=[];
 function file(path){if(!existsSync(path)){const fd=openSync(path,constants.O_CREAT|constants.O_EXCL|constants.O_RDWR|constants.O_NOFOLLOW|constants.O_CLOEXEC,0o600);closeSync(fd)}const s=lstatSync(path);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1||(s.mode&0o077)||!owned(s))throw fail();identities.push([path,s.dev,s.ino]);return new DatabaseSync(path)}
 try{
  owner=file(paths[0]);owner.exec('PRAGMA busy_timeout=0;PRAGMA trusted_schema=OFF;');if(!fresh&&owner.prepare('PRAGMA user_version').get().user_version!==1)throw fail();if(fresh)owner.exec('CREATE TABLE owner(purpose TEXT NOT NULL);PRAGMA user_version=1;');if(owner.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").all().map(x=>x.name).join(',')!=='owner')throw fail();
  if(!owner.prepare('SELECT * FROM owner').get())owner.prepare('INSERT INTO owner VALUES(?)').run('outlook-scheduling-poll-owner-v1');
  if(owner.prepare('SELECT * FROM owner').all().length!==1||owner.prepare('SELECT * FROM owner').get().purpose!=='outlook-scheduling-poll-owner-v1')throw fail();owner.exec('BEGIN EXCLUSIVE;');
  db=file(paths[1]);if(!fresh&&db.prepare('PRAGMA user_version').get().user_version!==1)throw fail();db.exec('PRAGMA trusted_schema=OFF;PRAGMA busy_timeout=0;PRAGMA synchronous=FULL;PRAGMA journal_mode=WAL;');const schemas={settings:'CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1),json TEXT NOT NULL)',polls:'CREATE TABLE polls(id TEXT PRIMARY KEY,json TEXT NOT NULL)'};if(fresh)db.exec(Object.values(schemas).join(';')+';PRAGMA user_version=1;');const objects=db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name").all();if(objects.length!==2||objects.some(o=>o.type!=='table'||schemas[o.name]!==o.sql))throw fail();
  if(fresh)db.prepare('INSERT INTO settings VALUES(1,?)').run(JSON.stringify({version:1,revision:randomUUID(),enabled:false,source:null}));
 }catch(error){try{db?.close()}catch{}try{owner?.close()}catch{}throw error.status?error:fail()}
 function current(){
  if(retired||fault)throw fail();const s=lstatSync(directory);if(!s.isDirectory()||s.isSymbolicLink()||s.dev!==root.dev||s.ino!==root.ino||(s.mode&0o077)||!owned(s))throw fail();
  for(const[path,dev,ino]of identities){const f=lstatSync(path);if(!f.isFile()||f.isSymbolicLink()||f.dev!==dev||f.ino!==ino||f.nlink!==1||(f.mode&0o077)||!owned(f))throw fail()}
  for(const name of readdirSync(directory)){if(!allowed.has(name))throw fail();const f=lstatSync(join(directory,name));if(!f.isFile()||f.isSymbolicLink()||f.nlink!==1||(f.mode&0o077)||!owned(f))throw fail()}
 }
 function transaction(operation){current();db.exec('BEGIN IMMEDIATE');let committing=false;try{const result=operation();if(result?.then)throw fail();current();committing=true;db.exec('COMMIT');return result}catch(error){if(committing)fault=true;try{db.exec('ROLLBACK')}catch{fault=true}throw error}}
 function parse(row){try{if(!row||typeof row.json!=='string'||row.json.length>300000)throw fail();const parsed=JSON.parse(row.json);if(typeof row.id==='string'&&parsed.id!==row.id)throw fail();return parsed}catch{throw fail()}}
 return Object.freeze({
  current,
  settings(){current();return parse(db.prepare('SELECT json FROM settings WHERE id=1').get())},
  list(){current();const rows=db.prepare('SELECT id,json FROM polls ORDER BY rowid DESC LIMIT 101').all();if(rows.length>100)throw fail();return rows.map(parse)},
  get(id){current();const row=db.prepare('SELECT id,json FROM polls WHERE id=?').get(id);return row?parse(row):null},
  configure(expected,next){return transaction(()=>{const old=parse(db.prepare('SELECT json FROM settings WHERE id=1').get());if(old.revision!==expected)throw Object.assign(Error('Die Freigabe wurde geändert. Neu laden.'),{status:409});db.prepare('UPDATE settings SET json=? WHERE id=1').run(JSON.stringify(next));return next})},
  insert(row){return transaction(()=>{const existing=db.prepare('SELECT id,json FROM polls WHERE id=?').get(row.id);if(existing)return {created:false,row:parse(existing)};if(db.prepare('SELECT COUNT(*) AS n FROM polls').get().n>=100)throw Object.assign(Error('Höchstens 100 Abstimmungen werden in diesem ersten privaten Verlauf gehalten.'),{status:429});db.prepare('INSERT INTO polls VALUES(?,?)').run(row.id,JSON.stringify(row));return {created:true,row}})},
  change(id,expected,callback){return transaction(()=>{const old=this.get(id);if(!old||old.revision!==expected)throw Object.assign(Error('Die Abstimmung wurde geändert. Neu laden.'),{status:409});const next=callback(old);if(!next||next.id!==id||JSON.stringify(next).length>300000)throw fail();db.prepare('UPDATE polls SET json=? WHERE id=?').run(JSON.stringify(next),id);return next})},
  close(){if(retired)return;retired=true;try{db.close()}finally{try{owner.exec('ROLLBACK')}finally{owner.close()}}},
 });
}
