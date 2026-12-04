/**
 * Live check: does RegistryClient.hasAnchor find the real demo anchors
 * when scanned under the facilitator (the account that actually sent
 * them) vs the human root principal?
 *
 * Usage: NODE_USE_ENV_PROXY=1 npx tsx scripts/check-anchor-senders.ts
 * Expected: every fingerprint found via the facilitator, none via the
 * root principal (the wallet cannot send registerData, so no anchor
 * was ever sent from the root account).
 */
import { RegistryClient } from '../src/registry/client.js';

const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const ROOT = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const FINGERPRINTS: Record<string, string> = {
  '1703-procurement': '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
  '1704-research': 'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
  '1705-price': '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
};

const client = new RegistryClient();
for (const [label, fingerprint] of Object.entries(FINGERPRINTS)) {
  const viaFacilitator = await client.hasAnchor(fingerprint, FACILITATOR);
  const viaRoot = await client.hasAnchor(fingerprint, ROOT);
  console.log(`${label} ${fingerprint.slice(0, 16)}… viaFacilitator=${viaFacilitator} viaRoot=${viaRoot}`);
}
