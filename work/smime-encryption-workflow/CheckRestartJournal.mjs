// Run only after the owned full-API/native child has exited and been reaped.
// No native grant, account, key, network or resend exists in this fresh process.
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {openSignDispatchJournal} from './candidate/outputs/SignDispatchJournal.mjs';
const root=process.argv[2],scenario=process.argv[3];
assert.ok(root.startsWith('/private/'));
const journal=openSignDispatchJournal(join(root,'Library','Application Support','Outlook Lokal','SMIME Signing','8765','dispatch-v1.json'));
try{
 const rows=journal.list(),unknown=rows.filter(row=>row.state==='unknown');
 assert.equal(unknown.length,scenario==='quota-before'?0:scenario==='normal'?2:1);
 assert.equal(rows.filter(row=>row.state==='accepted').length,2);
 if(unknown.length){
 const row=unknown[0],binding=Object.fromEntries(['owner','resource','sourceDigest','draftDigest','mimeDigest','envelopeDigest','wireDigest','identityDigest'].map(key=>[key,row[key]]));
 await assert.rejects(journal.begin(binding),error=>error.code==='sign-dispatch-unconfirmed');
 const history=journal.history(row.owner);
 assert.equal(history.rows.find(item=>item.id===row.id).eligible,false);
 }
 assert.equal(journal.list().length,scenario==='quota-before'?2:scenario==='normal'?4:3);
 console.log('PASS fresh-process SQLite reopen: exact unknown survives, new same-resource claim refused, unknown not cleanup-eligible; zero provider/native calls');
}finally{await journal.close()}
