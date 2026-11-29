// Process-local only. No filesystem, native helper, storage, or token export.
const copy=value=>structuredClone(value);
const canonical=value=>JSON.stringify(value,(_key,item)=>item&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
export function fastmailSessionVault(){
 let rows=[],revision=0,closed=false;const snapshots=new WeakMap();
 const active=()=>{if(closed)throw Object.assign(new Error('Diese Fastmail-Sitzung ist beendet.'),{code:'session-ended'})};
 return Object.freeze({
  async read(){active();const snapshot=copy(rows);snapshots.set(snapshot,revision);return snapshot},
  async compareAndSwap(expected,replacement){
   active();
   if(snapshots.get(expected)!==revision||canonical(expected)!==canonical(rows))throw Object.assign(new Error('Die Fastmail-Sitzung wurde inzwischen geändert.'),{code:'vault-conflict'});
   if(!Array.isArray(replacement)||replacement.length>21||Buffer.byteLength(canonical(replacement))>250_000)throw Object.assign(new Error('Es sind zu viele Fastmail-Sitzungen offen.'),{code:'capacity'});
   const next=copy(replacement);rows=next;revision++;snapshots.delete(expected);
  },
  dispose(){rows=[];revision++;closed=true},
  get revision(){return revision},
  get count(){return rows.length}
 });
}
