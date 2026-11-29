// Fixed public-certificate-only one-job worker. No user keys or network.
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
if(process.argv.length!==2||process.version!=='v22.23.5'||process.versions.openssl!=='3.5.9'||!['arm64','x64'].includes(process.arch))process.exit(70);
try{const arch=process.arch==='x64'?'x86_64':'arm64',addon=createRequire(import.meta.url)(fileURLToPath(new URL(`./build/${arch}/cms-worker.node`,import.meta.url)));process.exitCode=addon.runJob()?0:2}catch{process.stderr.write('public-recipient-worker-unavailable\n');process.exitCode=70}
