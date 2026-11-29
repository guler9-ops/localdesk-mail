// Trusted SCM2 one-job entry. Key and content bytes never enter this JS environment.
import {createRequire} from 'node:module';import {fileURLToPath} from 'node:url';
if(process.argv.length!==2||process.version!=='v22.23.5'||process.versions.openssl!=='3.5.9'||!['arm64','x64'].includes(process.arch))process.exit(70);
try{const arch=process.arch==='x64'?'x86_64':'arm64';const addon=createRequire(import.meta.url)(fileURLToPath(new URL(`./build/${arch}/cms-worker.node`,import.meta.url)));if(typeof addon.runJob!=='function')process.exit(70);const success=addon.runJob();process.exitCode=success?0:2;}catch{process.stderr.write('cms-worker-unavailable\n');process.exitCode=70;}
