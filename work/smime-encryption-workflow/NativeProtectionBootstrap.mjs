import {openNativeProtectionClient} from './NativeProtectionClient.mjs';
let attempt;
export function beginNativeProtectionBootstrap(){if(attempt)throw Error('Native protection bootstrap already started');attempt=openNativeProtectionClient().catch(()=>null);return attempt}
export async function nativeProtectionAttachment(){return attempt?await attempt:null}
