/**
 * Public passports tests.
 *
 * The owner exports the passports from the live run dApp as
 * app/live-passports.json so a stranger opening the product pages
 * sees the real chain instead of the mock demo chain. These tests
 * pin the export (only public fields, never a private key, seed or
 * mnemonic), the round trip through the public file parser, and the
 * saved chain parser with a delegated child (token 1754 is the live
 * child of procurement). No chain, no network: the passports below
 * are genuinely signed with throwaway keys, the same shape as the
 * live run.
 */
import nacl from 'tweetnacl';
import { describe, expect, test } from 'vitest';
import { canonicalBytes, fingerprint, passportId } from '../src/passport/canonical.js';
import type { Passport, Permission, TokenAddress } from '../src/passport/types.js';
import { tokenIdHex } from '../src/frontend/live-agents.js';
import {
  PUBLIC_PASSPORTS_FORMAT,
  ROOT_PRINCIPAL,
  buildPublicPassportsJson,
  liveNameFor,
  parsePublicPassports,
  parseSavedLiveChain,
  passportsWithTokenNumbers,
  verifySavedLiveChain,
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

/** A genuinely signed four passport chain: the three demo agents plus a live child. */
function makeLiveChain() {
  const human = nacl.sign.keyPair();
  const procurement = nacl.sign.keyPair();
  const research = nacl.sign.keyPair();
  const price = nacl.sign.keyPair();
  const child = nacl.sign.keyPair();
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
  const researchPassport = issue(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1704) },
      agentPublicKey: hex(research.publicKey),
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
  const pricePassport = issue(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1705) },
      agentPublicKey: hex(price.publicKey),
      parent: researchPassport,
      grantedBy: { kind: 'agent', tokenId: tokenIdHex(1704) },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      depth: 2,
      maxDepth: 1,
      constraints: { maxSpendCcd: 0 },
    },
    research.secretKey,
    research.publicKey,
  );
  const childPassport = issue(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1754) },
      agentPublicKey: hex(child.publicKey),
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
  return { human, root, research: researchPassport, price: pricePassport, child: childPassport };
}

function entryFor(passport: Passport, role: string, tokenNumber: number): Record<string, unknown> {
  const { passportId: _pid, fingerprint: _fp, signature, ...body } = passport as unknown as Record<
    string,
    unknown
  >;
  return {
    role,
    tokenNumber,
    tokenId: passport.agent.tokenId,
    body,
    fingerprint: passport.fingerprint,
    passportId: passport.passportId,
    signature,
  };
}

/** A saved run state in the shape the dApp writes, seeds and keys included. */
function makeSavedState() {
  const chain = makeLiveChain();
  return {
    state: {
      version: 1,
      account: ROOT_PRINCIPAL,
      createdAt: '2026-12-04T10:00:00Z',
      seeds: ['aa'.repeat(32), 'bb'.repeat(32), 'cc'.repeat(32)],
      agents: [
        entryFor(chain.root, 'procurement', 1703),
        entryFor(chain.research, 'research', 1704),
        entryFor(chain.price, 'price comparison', 1705),
      ],
      children: [
        {
          ...entryFor(chain.child, 'research', 1754),
          seed: 'dd'.repeat(32),
          name: 'Research child',
          registerTx: 'ee'.repeat(32),
        },
      ],
    },
    chain,
  };
}

describe('public passports export', () => {
  test('export holds only public fields, never a key or a seed', () => {
    const { state } = makeSavedState();
    const built = buildPublicPassportsJson(state);
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.exported).toBe(4);
    expect(built.json).toContain(PUBLIC_PASSPORTS_FORMAT);
    for (const forbidden of ['secretKey', 'privateKey', 'seed', 'mnemonic']) {
      expect(built.json).not.toContain(forbidden);
    }
    const parsed = JSON.parse(built.json) as {
      agents: Record<string, unknown>[];
      children: Record<string, unknown>[];
    };
    expect(parsed.agents).toHaveLength(3);
    expect(parsed.children).toHaveLength(1);
    for (const entry of [...parsed.agents, ...parsed.children]) {
      expect(Object.keys(entry).sort()).toEqual([
        'body',
        'fingerprint',
        'passportId',
        'role',
        'signature',
        'tokenId',
        'tokenNumber',
      ]);
      expect(entry['body']).not.toHaveProperty('seed');
    }
    expect(parsed.children[0]!['tokenNumber']).toBe(1754);
  });

  test('export skips incomplete agents and fails with none completed', () => {
    const { state } = makeSavedState();
    const partial = {
      ...state,
      agents: [state.agents[0], { role: 'research' }, state.agents[2]],
      children: [],
    };
    const built = buildPublicPassportsJson(partial);
    expect(built.ok).toBe(true);
    if (built.ok) expect(built.exported).toBe(2);
    expect(buildPublicPassportsJson({ version: 1, account: ROOT_PRINCIPAL, agents: [] }).ok).toBe(
      false,
    );
    expect(buildPublicPassportsJson({ version: 2, account: ROOT_PRINCIPAL, agents: [] }).ok).toBe(
      false,
    );
    expect(buildPublicPassportsJson({ version: 1, account: 'someone else', agents: [] }).ok).toBe(
      false,
    );
  });

  test('export round trips through the public file parser', () => {
    const { state, chain } = makeSavedState();
    const built = buildPublicPassportsJson(state);
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    const loaded = parsePublicPassports(built.json);
    expect(loaded.status).toBe('ok');
    if (loaded.status !== 'ok') return;
    expect(loaded.chain.passports.map((p) => p.passportId)).toEqual([
      chain.price.passportId,
      chain.research.passportId,
      chain.root.passportId,
    ]);
    expect(loaded.chain.children).toHaveLength(1);
    expect(loaded.chain.children[0]!.passportId).toBe(chain.child.passportId);
    expect(loaded.chain.childTokenNumbers).toEqual([1754]);
    expect(loaded.chain.tokenNumbers).toEqual([1703, 1704, 1705]);
  });

  test('each passport pairs with its own token number, never by position', () => {
    const { state, chain } = makeSavedState();
    const built = buildPublicPassportsJson(state);
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    const loaded = parsePublicPassports(built.json);
    expect(loaded.status).toBe('ok');
    if (loaded.status !== 'ok') return;
    // Passports are leaf first, token numbers are root to leaf: a
    // positional zip pairs the price passport with the procurement
    // token, and the on chain check then compares the wrong
    // fingerprint. Regression: the graph and verification pages
    // rejected the public passports for token 1703 on that mismatch.
    const pairs = passportsWithTokenNumbers(loaded.chain);
    expect(pairs.map((p) => p.tokenNumber)).toEqual([1705, 1704, 1703, 1754]);
    expect(pairs.map((p) => p.passport.passportId)).toEqual([
      chain.price.passportId,
      chain.research.passportId,
      chain.root.passportId,
      chain.child.passportId,
    ]);
    for (const { passport, tokenNumber } of pairs) {
      expect(passport.agent.tokenId).toBe(tokenIdHex(tokenNumber));
    }
  });

  test('public file parser rejects the wrong format, account and shape', () => {
    expect(parsePublicPassports(null).status).toBe('none');
    expect(parsePublicPassports('not json').status).toBe('malformed');
    const { state } = makeSavedState();
    const built = buildPublicPassportsJson(state);
    if (!built.ok) return;
    const wrongFormat = JSON.parse(built.json) as Record<string, unknown>;
    wrongFormat['format'] = 'something else';
    expect(parsePublicPassports(JSON.stringify(wrongFormat)).status).toBe('malformed');
    const wrongAccount = JSON.parse(built.json) as Record<string, unknown>;
    wrongAccount['account'] = 'someone else';
    expect(parsePublicPassports(JSON.stringify(wrongAccount)).status).toBe('malformed');
    const twoAgents = JSON.parse(built.json) as { agents: unknown[] };
    twoAgents.agents = twoAgents.agents.slice(0, 2);
    expect(parsePublicPassports(JSON.stringify(twoAgents)).status).toBe('malformed');
  });
});

describe('saved chain with a delegated child', () => {
  test('parses the child beside the three demo agents', () => {
    const { state, chain } = makeSavedState();
    const loaded = parseSavedLiveChain(JSON.stringify(state));
    expect(loaded.status).toBe('ok');
    if (loaded.status !== 'ok') return;
    expect(loaded.chain.children).toHaveLength(1);
    expect(loaded.chain.children[0]!.passportId).toBe(chain.child.passportId);
    expect(loaded.chain.children[0]!.parentPassportHash).toBe(chain.root.fingerprint);
    expect(loaded.chain.childTokenNumbers).toEqual([1754]);
    expect(liveNameFor(loaded.chain.children[0]!)).toBe('Research agent');
  });

  test('the four passport chain verifies end to end with the real engine', () => {
    const { state, chain } = makeSavedState();
    const loaded = parseSavedLiveChain(JSON.stringify(state));
    expect(loaded.status).toBe('ok');
    if (loaded.status !== 'ok') return;
    const check = verifySavedLiveChain(loaded.chain, {
      rootAccountKeys: [hex(chain.human.publicKey)],
      anchorFingerprints: [
        chain.root.fingerprint,
        chain.research.fingerprint,
        chain.price.fingerprint,
        chain.child.fingerprint,
      ],
    });
    expect(check.ok).toBe(true);
  });

  test('a wallet signed root signature fills the root account key', () => {
    const { state } = makeSavedState();
    const unsigned = JSON.parse(JSON.stringify(state)) as {
      agents: { signature: { publicKey: string | null } }[];
    };
    unsigned.agents[0]!.signature.publicKey = null;
    const loaded = parseSavedLiveChain(JSON.stringify(unsigned));
    expect(loaded.status).toBe('ok');
    if (loaded.status !== 'ok') return;
    expect(loaded.chain.root.signature.publicKey).toBe(
      '05c545e6a7da24aa43e2e423dfc8769d624f5b7b2143863c6c0ff903cfe81dd9',
    );
  });
});
