import {openNativeSigningClient} from './NativeSigningClient.mjs';
let attempt;
// Called only by the separately pinned six-lane native entry. It cannot mint a
// grant from a bool, ENV or renderer data: the real private handshake is required.
export function beginNativeSigningBootstrap(){if(attempt)throw Error('Native signing bootstrap already started');attempt=openNativeSigningClient().catch(()=>null);return attempt}
// Legacy/CLI product imports do not touch FDs and remain unavailable.
export async function nativeSigningAttachment(){return attempt?await attempt:null}
