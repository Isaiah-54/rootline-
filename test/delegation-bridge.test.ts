/**
 * Delegation bridge tests.
 *
 * The Delegation page lists the real registered agents as the parents
 * a child can be issued from. The parents come from the saved live
 * chain in this browser, then the public passports published on this
 * site. The pairing each parent shows with its token number must be
 * the passport own token, never a positional zip: passports are leaf
 * first and token numbers are root to leaf, so a positional zip pairs
 * the price passport with the procurement token. No chain, no network:
 * the passports below are genuinely signed with throwaway keys, the
 * same shape as the live run.
 */
import nacl from 'tweetnacl';
import { describe, expect, test } from 'vitest';
import { canonicalBytes, fingerprint, passportId } from '../src/passport/canonical.js';
import type { Passport, Permission, TokenAddress } from '../src/passport/types.js';
import { tokenIdHex } from '../src/frontend/live-agents.js';
import {
  ROOT_PRINCIPAL,
  buildPublicPassportsJson,
  delegationParents,
  parsePublicPassports,
  type SavedLiveChain,
} from '../src/frontend/live-chain.js';

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const EXPIRY = '2027-12-09T23:59:00Z';
const ISSUED_AT = '2026-12-04T10:00:00Z';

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

/** A genuinely signed four passport chain: the three base agents plus a live child. */
function makeChain(): {
  chain: SavedLiveChain;
  root: Passport;
  research: Passport;
  price: Passport;
  child: Passport;
} {
  const human = nacl.sign.keyPair();
  const procurement = nacl.sign.keyPair();
  const researchKeys = nacl.sign.keyPair();
  const priceKeys = nacl.sign.keyPair();
  const childKeys = nacl.sign.keyPair();
  const contract = { index: 12802, subindex: 0 };
  const root = issue(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1703) },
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
  const research = issue(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1704) },
      agentPublicKey: hex(researchKeys.publicKey),
      parent: root,
      grantedBy: { kind: 'agent', tokenId: tokenIdHex(1703) },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
      prohibited: [],
      depth: 1,
      maxDepth: 2,
    },
    procurement.secretKey,
    procurement.publicKey,
  );
  const price = issue(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1705) },
      agentPublicKey: hex(priceKeys.publicKey),
      parent: research,
      grantedBy: { kind: 'agent', tokenId: tokenIdHex(1704) },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      depth: 2,
      maxDepth: 1,
      constraints: { maxSpendCcd: 0 },
    },
    researchKeys.secretKey,
    researchKeys.publicKey,
  );
  const child = issue(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1754) },
      agentPublicKey: hex(childKeys.publicKey),
      parent: root,
      grantedBy: { kind: 'agent', tokenId: tokenIdHex(1703) },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: ['TRANSFER_FUNDS'],
      depth: 1,
      maxDepth: 2,
    },
    procurement.secretKey,
    procurement.publicKey,
  );
  const chain: SavedLiveChain = {
    passports: [price, research, root],
    root,
    research,
    price,
    children: [child],
    tokenNumbers: [1703, 1704, 1705],
    childTokenNumbers: [1754],
  };
  return { chain, root, research, price, child };
}

describe('delegation bridge pairing', () => {
  test('each parent pairs with its own token number, root first', () => {
    const { chain, root, research, price, child } = makeChain();
    const parents = delegationParents(chain);
    expect(parents.map((p) => p.tokenNumber)).toEqual([1703, 1704, 1705, 1754]);
    expect(parents.map((p) => p.passport.passportId)).toEqual([
      root.passportId,
      research.passportId,
      price.passportId,
      child.passportId,
    ]);
    for (const { passport, tokenNumber } of parents) {
      expect(passport.agent.tokenId).toBe(tokenIdHex(tokenNumber));
    }
    // Regression: a positional zip of leaf first passports with root
    // to leaf token numbers puts the price passport first with token
    // 1703. The first parent here is the procurement root, not price.
    expect(parents[0]!.passport).toBe(root);
    expect(parents[0]!.tokenNumber).toBe(1703);
  });

  test('the pairing survives the public passports round trip', () => {
    const { chain, root, research, price, child } = makeChain();
    const entryFor = (passport: Passport, role: string, tokenNumber: number) => {
      const { passportId: _pid, fingerprint: _fp, signature, ...body } =
        passport as unknown as Record<string, unknown>;
      return {
        role,
        tokenNumber,
        tokenId: passport.agent.tokenId,
        body,
        fingerprint: passport.fingerprint,
        passportId: passport.passportId,
        signature,
      };
    };
    const state = {
      version: 1,
      account: ROOT_PRINCIPAL,
      agents: [
        entryFor(root, 'procurement', 1703),
        entryFor(research, 'research', 1704),
        entryFor(price, 'price comparison', 1705),
      ],
      children: [entryFor(child, 'research', 1754)],
    };
    const built = buildPublicPassportsJson(state);
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    const loaded = parsePublicPassports(built.json);
    expect(loaded.status).toBe('ok');
    if (loaded.status !== 'ok') return;
    const parents = delegationParents(loaded.chain);
    expect(parents.map((p) => p.tokenNumber)).toEqual([1703, 1704, 1705, 1754]);
    expect(parents.map((p) => p.passport.passportId)).toEqual([
      chain.root.passportId,
      chain.research.passportId,
      chain.price.passportId,
      chain.children[0]!.passportId,
    ]);
    for (const { passport, tokenNumber } of parents) {
      expect(passport.agent.tokenId).toBe(tokenIdHex(tokenNumber));
    }
  });
});
