/**
 * Attack Lab live bridge tests: the five scenarios run against the
 * saved live chain (parsed from a throwaway dApp run state) end in
 * the same expected denials as against the mock chain, naming the
 * real test passport ids. The bridge itself (mode resolution, labels)
 * is covered by scripts/test-attack-lab-live.mjs in a real browser.
 * Throwaway keys only; nothing here touches the real chain, real
 * keys, or Isaiah's saved state. Scenario C builds its revocation
 * record in memory and evaluates it with the real engine: no
 * transaction is sent anywhere in these tests, and liveFactsFor is a
 * pure function, so none can be.
 */
import nacl from 'tweetnacl';
import { describe, expect, test } from 'vitest';
import { checkAttenuation } from '../src/engine/attenuation.js';
import { verifyChain } from '../src/engine/verify.js';
import { fingerprint, passportBody, canonicalBytes } from '../src/passport/canonical.js';
import { issuePassport, signBody } from '../src/passport/issue.js';
import type { Passport, PassportBody, Permission, TokenAddress } from '../src/passport/types.js';
import {
  ROOT_PRINCIPAL,
  liveFactsFor,
  parseSavedLiveChain,
  type SavedLiveChain,
} from '../src/frontend/live-chain.js';

const EXPIRY = '2027-12-09T23:59:00Z';
const ISSUED_AT = '2026-12-04T10:00:00.000Z';
const TOKEN_IDS = ['a706000000000000', 'a806000000000000', 'a906000000000000'];
const TOKEN_NUMBERS = [1703, 1704, 1705];
const ROLES = ['procurement', 'research', 'price comparison'];
const PERMITTED = [
  ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
  ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
  ['READ_DATA', 'QUERY_PRICE_API'],
];
const PROHIBITED = [[], [], ['MAKE_PURCHASE', 'TRANSFER_FUNDS']];

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

function seedBytes(n: number): Uint8Array {
  const s = new Uint8Array(32);
  for (let i = 0; i < 32; i++) s[i] = (n * 37 + i * 11 + 3) % 256;
  return s;
}

/** Build a throwaway three passport chain and the dApp run state for it. */
function buildTestRunState() {
  const rootKp = nacl.sign.keyPair.fromSeed(seedBytes(99));
  const agentKps = [seedBytes(1), seedBytes(2), seedBytes(3)].map((s) =>
    nacl.sign.keyPair.fromSeed(s),
  );
  const passports = [];
  let parent = null;
  for (let i = 0; i < 3; i++) {
    const signerKey = i === 0 ? rootKp.secretKey : agentKps[i - 1]!.secretKey;
    const p = issuePassport(
      {
        agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: TOKEN_IDS[i]! },
        agentPublicKey: hex(agentKps[i]!.publicKey),
        parent,
        rootPrincipal: ROOT_PRINCIPAL,
        grantedBy:
          i === 0
            ? { kind: 'human', account: ROOT_PRINCIPAL }
            : { kind: 'agent', tokenId: TOKEN_IDS[i - 1]! },
        permitted: PERMITTED[i] as never,
        prohibited: PROHIBITED[i] as never,
        expiry: EXPIRY,
        issuedAt: ISSUED_AT,
        ...(i === 2 ? { constraints: { maxSpendCcd: 0 } } : {}),
      },
      signerKey,
    );
    passports.push(p);
    parent = p;
  }
  const runState = {
    version: 1,
    account: ROOT_PRINCIPAL,
    createdAt: ISSUED_AT,
    seeds: agentKps.map((kp) => hex(kp.secretKey.slice(0, 32))),
    agents: passports.map((p, i) => ({
      role: ROLES[i],
      tokenNumber: TOKEN_NUMBERS[i],
      tokenId: TOKEN_IDS[i],
      registerTx: '00'.repeat(32),
      body: passportBody(p),
      fingerprint: p.fingerprint,
      passportId: p.passportId,
      signature: p.signature,
      txs: { role: '11'.repeat(32), fingerprint: '22'.repeat(32) },
    })),
  };
  return { runState, passports, rootKp };
}

function parsedTestChain() {
  const { runState, passports, rootKp } = buildTestRunState();
  const parsed = parseSavedLiveChain(JSON.stringify(runState));
  expect(parsed.status).toBe('ok');
  if (parsed.status !== 'ok') throw new Error('test chain did not parse');
  return { chain: parsed.chain, passports, rootKp };
}

/** Facts for the parsed test chain, with the test root key as the account key. */
function factsForTestChain(
  chain: SavedLiveChain,
  rootPublicKey: string,
  leaf: Passport | null = null,
  opts: { revokeRoot?: boolean; extraAnchors?: string[] } = {},
) {
  return liveFactsFor(chain, leaf, {
    rootAccountKeys: [rootPublicKey],
    anchorFingerprints: chain.passports.map((p) => p.fingerprint),
    revokeRoot: opts.revokeRoot,
    extraAnchors: opts.extraAnchors,
  });
}

/**
 * Mirror of the frontend buildCandidate (src/frontend/app.ts): a
 * child passport body, fingerprinted and signed with the given key.
 * The expiry is the parent's, so it never exceeds the parent.
 */
function buildCandidate(
  parent: Passport,
  agent: TokenAddress,
  agentPublicKey: string,
  permitted: Permission[],
  prohibited: Permission[],
  signerSecretKey: Uint8Array,
): Passport {
  const body = {
    version: 'rootline/1' as const,
    agent,
    agentPublicKey,
    parentPassportHash: parent.fingerprint,
    rootPrincipal: ROOT_PRINCIPAL,
    grantedBy: { kind: 'agent', tokenId: parent.agent.tokenId } as const,
    permitted: [...permitted],
    prohibited: [...prohibited],
    expiry: parent.expiry,
    issuedAt: new Date().toISOString(),
    depth: parent.depth + 1,
    maxDepth: parent.maxDepth - 1,
    constraints: { maxSpendCcd: 0 },
  };
  const fp = fingerprint(body);
  const signature = signBody(body, signerSecretKey);
  return {
    ...body,
    passportId: `rl_${fp.slice(0, 16)}`,
    signature,
    fingerprint: fp,
  };
}

describe('Attack Lab against the saved live chain', () => {
  test('all five scenarios end in their expected denial, naming the real test passports', () => {
    const { chain, passports, rootKp } = parsedTestChain();
    const rootKey = hex(rootKp.publicKey);

    // A: escalation from the real research passport.
    const throwaway = nacl.sign.keyPair();
    const escalated = buildCandidate(
      chain.research,
      chain.price.agent,
      chain.price.agentPublicKey,
      ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'],
      ['TRANSFER_FUNDS'],
      throwaway.secretKey,
    );
    const failure = checkAttenuation(chain.research, escalated);
    expect(failure?.reason).toBe('PERMISSION_EXCEEDS_PARENT');
    expect(chain.research.passportId).toBe(passports[1]!.passportId);

    // B: the real price passport evaluated in June 2028.
    const expired = verifyChain(
      chain.price.agent,
      'READ_DATA',
      factsForTestChain(chain, rootKey, chain.price),
      { now: '2028-06-01T00:00:00Z' },
    );
    expect(expired.decision).toBe('DENY');
    expect(expired.reason).toBe('EXPIRED');
    expect(chain.price.passportId).toBe(passports[2]!.passportId);

    // C: the real research passport under a revoked root ancestor.
    const revoked = verifyChain(
      chain.research.agent,
      'READ_DATA',
      factsForTestChain(chain, rootKey, chain.research, { revokeRoot: true }),
    );
    expect(revoked.decision).toBe('DENY');
    expect(revoked.reason).toBe('REVOKED_ANCESTOR');

    // D: the real price passport, tampered to add MAKE_PURCHASE.
    const tampered: Passport = {
      ...chain.price,
      permitted: [...chain.price.permitted, 'MAKE_PURCHASE'],
    };
    const tamperedDecision = verifyChain(
      tampered.agent,
      'MAKE_PURCHASE',
      factsForTestChain(chain, rootKey, tampered),
    );
    expect(tamperedDecision.decision).toBe('DENY');
    expect(tamperedDecision.reason).toBe('FINGERPRINT_MISMATCH');

    // E: a delegation for the real chain, forged with a key the
    // research agent never held. The forged fingerprint is anchored
    // in memory only, so the signature check is the one that fails.
    const attacker = nacl.sign.keyPair();
    const forged = buildCandidate(
      chain.research,
      chain.price.agent,
      chain.price.agentPublicKey,
      ['READ_DATA', 'QUERY_PRICE_API'],
      ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      attacker.secretKey,
    );
    const forgedDecision = verifyChain(
      forged.agent,
      'READ_DATA',
      factsForTestChain(chain, rootKey, forged, {
        extraAnchors: [forged.fingerprint],
      }),
    );
    expect(forgedDecision.decision).toBe('DENY');
    expect(forgedDecision.reason).toBe('BAD_SIGNATURE');
  });

  test('scenario C revocation is a local fact only: the saved chain is untouched and no anchor is added', () => {
    const { chain, rootKp } = parsedTestChain();
    const rootKey = hex(rootKp.publicKey);
    const before = chain.root.fingerprint;
    const facts = factsForTestChain(chain, rootKey, chain.research, {
      revokeRoot: true,
    });
    expect(facts.revocations.get(chain.root.fingerprint)).toEqual({
      revokedBy: ROOT_PRINCIPAL,
      revokedAt: expect.any(String),
    });
    // Only the root is revoked; the leaf and its anchors are unchanged.
    expect(facts.revocations.size).toBe(1);
    expect(facts.anchors.get(chain.price.fingerprint)).toBe(true);
    expect(chain.root.fingerprint).toBe(before);
  });

  test('scenario E without the in-memory anchor denies ANCHOR_NOT_FOUND, not BAD_SIGNATURE', () => {
    const { chain, rootKp } = parsedTestChain();
    const rootKey = hex(rootKp.publicKey);
    const attacker = nacl.sign.keyPair();
    const forged = buildCandidate(
      chain.research,
      chain.price.agent,
      chain.price.agentPublicKey,
      ['READ_DATA', 'QUERY_PRICE_API'],
      ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      attacker.secretKey,
    );
    const decision = verifyChain(
      forged.agent,
      'READ_DATA',
      factsForTestChain(chain, rootKey, forged),
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('ANCHOR_NOT_FOUND');
  });

  test('liveFactsFor defaults are unchanged: all three anchors present, no revocations', () => {
    const { chain, rootKp } = parsedTestChain();
    const facts = factsForTestChain(chain, hex(rootKp.publicKey));
    expect(facts.anchors.size).toBe(3);
    for (const p of chain.passports) expect(facts.anchors.get(p.fingerprint)).toBe(true);
    expect(facts.revocations.size).toBe(0);
  });
});

describe('Attack Lab fail-closed on a chain that does not verify', () => {
  test('a root signature made with the wallet prefix denies BAD_ROOT and never throws', () => {
    const { runState, rootKp } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    const prefixedBytes = Buffer.concat([
      Buffer.from('Concordium signed message:\n'),
      Buffer.from(canonicalBytes(state.agents[0]!.body as unknown as PassportBody)),
    ]);
    const sig = state.agents[0]!.signature as unknown as Record<string, unknown>;
    sig.signature = Buffer.from(
      nacl.sign.detached(new Uint8Array(prefixedBytes), rootKp.secretKey),
    ).toString('hex');
    sig.publicKey = null;
    const parsed = parseSavedLiveChain(JSON.stringify(state));
    expect(parsed.status).toBe('ok');
    if (parsed.status !== 'ok') return;
    const rootKey = hex(rootKp.publicKey);
    let read;
    expect(() => {
      read = verifyChain(
        parsed.chain.price.agent,
        'READ_DATA',
        factsForTestChain(parsed.chain, rootKey, parsed.chain.price),
      );
    }).not.toThrow();
    expect(read!.decision).toBe('DENY');
    expect(read!.reason).toBe('BAD_ROOT');
  });

  test('a tampered leaf still denies FINGERPRINT_MISMATCH even when the root does not verify', () => {
    const { runState, rootKp } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    const prefixedBytes = Buffer.concat([
      Buffer.from('Concordium signed message:\n'),
      Buffer.from(canonicalBytes(state.agents[0]!.body as unknown as PassportBody)),
    ]);
    const sig = state.agents[0]!.signature as unknown as Record<string, unknown>;
    sig.signature = Buffer.from(
      nacl.sign.detached(new Uint8Array(prefixedBytes), rootKp.secretKey),
    ).toString('hex');
    sig.publicKey = null;
    const parsed = parseSavedLiveChain(JSON.stringify(state));
    expect(parsed.status).toBe('ok');
    if (parsed.status !== 'ok') return;
    const rootKey = hex(rootKp.publicKey);
    const tampered: Passport = {
      ...parsed.chain.price,
      permitted: [...parsed.chain.price.permitted, 'MAKE_PURCHASE'],
    };
    const decision = verifyChain(
      tampered.agent,
      'MAKE_PURCHASE',
      factsForTestChain(parsed.chain, rootKey, tampered),
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('FINGERPRINT_MISMATCH');
  });
});
