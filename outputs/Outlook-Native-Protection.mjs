// Fixed compiled native entry. Only the eight-lane sealer loads before imports.
import {sealNativeProtectionLaneFDs} from './NativeProtectionFDs.mjs';
sealNativeProtectionLaneFDs();
const {beginNativeProtectionBootstrap}=await import('./NativeProtectionBootstrap.mjs');beginNativeProtectionBootstrap();
// Retain the existing genuine NSC1/NIA startup and API shutdown ownership.
await import('./Outlook-Native-Signing.mjs');
