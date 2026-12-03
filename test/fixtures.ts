/**
 * Shared demo chain fixture for graph, dashboard and demo tests.
 * Builds three genuinely signed passports (procurement, research,
 * price comparison) with the same authority shape as the demo script.
 * No chain, no network.
 */
import nacl from 'tweetnacl';
import { canonicalBytes, fingerprint, passportId } from '../src/passport/canonical.js';
import type { Passport, Permission, TokenAddress } from '../src/passport/types.js';

export const ROOT_PRINCIPAL = '3Jx9Kq4vW8mR2tY7pL5nB1cD6fH3jK8sA4vX2zQ9wE7rT';
export const EXPIRY = '2026-12-09T23:59:00Z';
export const ISSUED_AT = '2026-12-03T10:00:00Z';
export const NOW = '2026-12-03T10:00:00Z';

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

export interface DemoChain {
  root: Passport;
  research: Passport;
  price: Passport;
  all: Passport[];
  rootPrincipal: string;
}

function issue(
  input: {
    agent: TokenAddress;
    agentPublicKey: string;
    parent: Passport | null;
    grantedBy: Passport['grantedBy'];
    permitted: Permission[];
    prohibited: Permission[];
    depth: number;
    maxDepth: number;
    constraints?: Passport['constraints'];
  },
  signerSecretKey: Uint8Array,
  signerPublicKey: Uint8Array,
): Passport {
  // Fingerprint convention, shared with src/demo/rogue-subagent.ts and
  // src/passport/issue.ts: passportId derives from the fingerprint, so
  // the fingerprint and the signature are both taken over the body with
  // passportId omitted, then passportId is set from the fingerprint.
  const body = {
    version: 'rootline/1' as const,
    agent: input.agent,
    agentPublicKey: input.agentPublicKey,
    parentPassportHash: input.parent ? input.parent.fingerprint : null,
    rootPrincipal: ROOT_PRINCIPAL,
    grantedBy: input.grantedBy,
    permitted: input.permitted,
    prohibited: input.prohibited,
    expiry: EXPIRY,
    issuedAt: ISSUED_AT,
    depth: input.depth,
    maxDepth: input.maxDepth,
    ...(input.constraints ? { constraints: input.constraints } : {}),
  };
  const fp = fingerprint(body);
  const signature = nacl.sign.detached(canonicalBytes(body), signerSecretKey);
  return {
    ...body,
    passportId: passportId(fp),
    signature: { algorithm: 'ed25519', publicKey: hex(signerPublicKey), signature: hex(signature) },
    fingerprint: fp,
  };
}

export function makeDemoChain(): DemoChain {
  const human = nacl.sign.keyPair();
  const procurement = nacl.sign.keyPair();
  const research = nacl.sign.keyPair();
  const price = nacl.sign.keyPair();
  const contract = { index: 12802, subindex: 0 };
  const root = issue(
    {
      agent: { registryContract: contract, tokenId: '0100000000000000' },
      agentPublicKey: hex(procurement.publicKey),
      parent: null,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: [],
      depth: 0,
      maxDepth: 3,
    },
    human.secretKey,
    human.publicKey,
  );
  const researchPassport = issue(
    {
      agent: { registryContract: contract, tokenId: '0200000000000000' },
      agentPublicKey: hex(research.publicKey),
      parent: root,
      grantedBy: { kind: 'agent', tokenId: '0100000000000000' },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
      prohibited: [],
      depth: 1,
      maxDepth: 2,
    },
    procurement.secretKey,
    procurement.publicKey,
  );
  const pricePassport = issue(
    {
      agent: { registryContract: contract, tokenId: '0300000000000000' },
      agentPublicKey: hex(price.publicKey),
      parent: researchPassport,
      grantedBy: { kind: 'agent', tokenId: '0200000000000000' },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      depth: 2,
      maxDepth: 1,
      constraints: { maxSpendCcd: 0 },
    },
    research.secretKey,
    research.publicKey,
  );
  return { root, research: researchPassport, price: pricePassport, all: [root, researchPassport, pricePassport], rootPrincipal: ROOT_PRINCIPAL };
}
