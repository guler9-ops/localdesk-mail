// Fixed native product entry, selected by compiled host launch specification.
// Never select this entry from browser input or treat ENV as signing authority.
import {sealNativeSigningLaneFDs} from './NativeSigningFDs.mjs';
sealNativeSigningLaneFDs();
const {beginNativeSigningBootstrap}=await import('./NativeSigningBootstrap.mjs');
beginNativeSigningBootstrap();
// Preserve the actual product NIA/bootstrap/server start and shutdown contract.
await import('./Outlook-Native.mjs');
