/**
 * Shared helpers for engine tests. Pure logic, no chain. Test passports
 * are built with issuePassport and fresh tweetnacl keypairs.
 */
import nacl from 'tweetnacl';
import { issuePassport, signBody, issuedFingerprint } from '../src/passport/issue.js';
import { passportId } from '../src/passport/canonical.js';
import { tokenIdToHex } from '../src/registry/client.js';
import type { Passport, PassportBody, Permission, RevocationSnapshot, TokenAddress } from '../src/passport/types.js';
import type { ChainFacts } from '../src/engine/verify.js';

export const REGISTRY_CONTRACT = { index: 12802, subindex: 0 };
export const ROOT_PRINCIPAL = '3testRootPrincipalAddress';
export const NOW = '2026-12-04T12:00:00Z';
export const ISSUED_AT = '2026-12-03T10:00:00Z';
export const EXPIRY = '2027-01-01T00:00:00Z';
/** Revocation data 60s before NOW: fresh under the default 600s window. */
export const FRESH_AS_OF = '2026-12-04T11:59:00Z';

export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** Token id in the CIS-8004 wire rendering: 16 hex chars, little endian. */
export function tokenId(n: number): string {
  return tokenIdToHex(n);
}

export function agent(n: number): TokenAddress {
  return { registryContract: REGISTRY_CONTRACT, tokenId: tokenId(n) };
}

export interface TestChain {
  human: nacl.SignKeyPair;
  procurementKeys: nacl.SignKeyPair;
  researchKeys: nacl.SignKeyPair;
  priceKeys: nacl.SignKeyPair;
  procurementAgent: TokenAddress;
  researchAgent: TokenAddress;
  priceAgent: TokenAddress;
  root: Passport;
  research: Passport;
  price: Passport;
}

/**
 * The demo chain (ARCHITECTURE.md section 2): procurement (depth 0) ->
 * research (depth 1) -> price comparison (depth 2, read only).
 * Research prohibits TRANSFER_FUNDS so the PROHIBITION_REMOVED rule has
 * a parent prohibition to test against; research caps spend at 50 CCD.
 */
export function makeChain(opts: { expiry?: string } = {}): TestChain {
  const expiry = opts.expiry ?? EXPIRY;
  const human = nacl.sign.keyPair();
  const procurement = nacl.sign.keyPair();
  const research = nacl.sign.keyPair();
  const price = nacl.sign.keyPair();
  const procurementAgent = agent(1);
  const researchAgent = agent(2);
  const priceAgent = agent(3);

  const root = issuePassport(
    {
      agent: procurementAgent,
      agentPublicKey: hex(procurement.publicKey),
      parent: null,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: [],
      expiry,
      issuedAt: ISSUED_AT,
    },
    human.secretKey,
  );
  const researchPassport = issuePassport(
    {
      agent: researchAgent,
      agentPublicKey: hex(research.publicKey),
      parent: root,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'agent', tokenId: procurementAgent.tokenId },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
      prohibited: ['TRANSFER_FUNDS'],
      expiry,
      issuedAt: ISSUED_AT,
      constraints: { maxSpendCcd: 50 },
    },
    procurement.secretKey,
  );
  const pricePassport = issuePassport(
    {
      agent: priceAgent,
      agentPublicKey: hex(price.publicKey),
      parent: researchPassport,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'agent', tokenId: researchAgent.tokenId },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      expiry,
      issuedAt: ISSUED_AT,
      constraints: { maxSpendCcd: 0 },
    },
    research.secretKey,
  );
  return {
    human,
    procurementKeys: procurement,
    researchKeys: research,
    priceKeys: price,
    procurementAgent,
    researchAgent,
    priceAgent,
    root,
    research: researchPassport,
    price: pricePassport,
  };
}

/**
 * Hand-craft a passport from a body, signing with the given key. Used to
 * build chains that issuePassport would refuse (e.g. a 5-deep chain, or
 * a child that breaks attenuation) so verifyChain can be tested against
 * them. The fingerprint/id/signature follow the same convention as
 * issuePassport.
 */
export function craftPassport(body: PassportBody, signerSecretKey: Uint8Array): Passport {
  const fingerprintHex = issuedFingerprint(body);
  return {
    ...body,
    passportId: passportId(fingerprintHex),
    signature: signBody(body, signerSecretKey),
    fingerprint: fingerprintHex,
  };
}

/** Build a valid ChainFacts bundle for a chain, with overrides. */
export function factsFor(
  chain: Passport[],
  overrides: {
    anchors?: Map<string, boolean>;
    revocations?: Map<string, { revokedBy: string; revokedAt: string }>;
    registryStatus?: Map<string, 'active' | 'revoked'>;
    rootAccountKeys?: string[];
    revocationDataAsOf?: string;
    revocationSnapshot?: RevocationSnapshot;
    registryUnavailable?: boolean;
    rootAgentOwner?: string;
  } = {},
): ChainFacts {
  return {
    chain,
    anchors:
      overrides.anchors ?? new Map(chain.map((p) => [p.fingerprint, true] as [string, boolean])),
    revocations: overrides.revocations ?? new Map(),
    registryStatus:
      overrides.registryStatus ??
      new Map(chain.map((p) => [p.agent.tokenId, 'active' as const])),
    rootAccountKeys:
      overrides.rootAccountKeys ?? [chain[chain.length - 1]!.signature.publicKey!],
    revocationDataAsOf: overrides.revocationDataAsOf ?? FRESH_AS_OF,
    ...(overrides.revocationSnapshot !== undefined
      ? { revocationSnapshot: overrides.revocationSnapshot }
      : {}),
    ...(overrides.registryUnavailable !== undefined
      ? { registryUnavailable: overrides.registryUnavailable }
      : {}),
    ...(overrides.rootAgentOwner !== undefined
      ? { rootAgentOwner: overrides.rootAgentOwner }
      : {}),
  };
}

export type { Permission };
