import {createHash} from 'node:crypto';
let documentText,readStarted=false;
const sha=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
// The fixed admitted entry installs the verified bytes before the API import.
// No HTTP/ENV setter exists; ordinary browser startup keeps its original page.
export function installNativeMailProfileDocument({bytes,htmlSHA256,buildId}){
 if(readStarted||documentText!==undefined||!Buffer.isBuffer(bytes)||bytes.length===0||bytes.length>64*1024*1024||!sha(htmlSHA256)||!sha(buildId))throw Error('Native mail document unavailable');
 const copy=Buffer.from(bytes),text=copy.toString('utf8'),prefix='<template id="outlook-main-program"><script>',suffix='</script></template>',start=text.indexOf(prefix),end=text.indexOf(suffix,start+prefix.length);
 if(!Buffer.from(text,'utf8').equals(copy)||createHash('sha256').update(copy).digest('hex')!==htmlSHA256||start<0||end<0||text.indexOf(prefix,start+prefix.length)!==-1||createHash('sha256').update(text.slice(start+prefix.length,end),'utf8').digest('hex')!==buildId)throw Error('Native mail document unavailable');
 documentText=text;
}
export function nativeMailProfileDocument(){readStarted=true;return documentText??null}
