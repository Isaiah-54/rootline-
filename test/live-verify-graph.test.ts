/**
 * Saved live chain tests for the Verification page and the Authority
 * graph page: the stale option on liveFactsFor, the end to end check
 * verifySavedLiveChain that both pages use to fail closed on a saved
 * chain that parses but does not verify, and liveNameFor, the display
 * names the live tree and the live agent dropdown use.
 * Throwaway keys only; nothing here touches the real chain, real keys,
 * or Isaiah's saved state. The bridge itself (mode resolution, labels)
 * is covered by a real browser check, as the Attack Lab bridge is.
 */
import nacl from 'tweetnacl';
import { describe, expect, test } from 'vitest';
import { issuePassport } from '../src/passport/issue.js';
import { passportBody } from '../src/passport/canonical.js';
import { verifyChain } from '../src/engine/verify.js';
import {
  ROOT_PRINCIPAL,
  liveFactsFor,
  liveNameFor,
  parseSavedLiveChain,
  verifySavedLiveChain,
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

/** A parsed throwaway saved chain, with engine overrides for its keys. */
function loadTestChain() {
  const { runState, passports, rootKp } = buildTestRunState();
  const parsed = parseSavedLiveChain(JSON.stringify(runState));
  expect(parsed.status).toBe('ok');
  if (parsed.status !== 'ok') throw new Error('test chain did not parse');
  const overrides = {
    rootAccountKeys: [hex(rootKp.publicKey)],
    anchorFingerprints: parsed.chain.passports.map((p) => p.fingerprint),
  };
  return { chain: parsed.chain, passports, rootKp, overrides };
}

describe('liveFactsFor stale option', () => {
  test('stale dates the revocation data one hour back, like the mock factsFor', () => {
    const { chain, overrides } = loadTestChain();
    const before = Date.now();
    const facts = liveFactsFor(chain, chain.root, { ...overrides, stale: true });
    const asOf = Date.parse(facts.revocationDataAsOf);
    expect(before - asOf).toBeGreaterThanOrEqual(3600 * 1000 - 1000);
    expect(before - asOf).toBeLessThanOrEqual(3600 * 1000 + 5000);
  });

  test('stale denies with STALE_REVOCATION_DATA, fresh allows', () => {
    const { chain, overrides } = loadTestChain();
    const staleFacts = liveFactsFor(chain, chain.root, { ...overrides, stale: true });
    const stale = verifyChain(chain.root.agent, 'READ_DATA', staleFacts);
    expect(stale.decision).toBe('DENY');
    expect(stale.reason).toBe('STALE_REVOCATION_DATA');
    const freshFacts = liveFactsFor(chain, chain.root, overrides);
    const fresh = verifyChain(chain.root.agent, 'READ_DATA', freshFacts);
    expect(fresh.decision).toBe('ALLOW');
  });

  test('revokeRoot still works together with stale', () => {
    const { chain, overrides } = loadTestChain();
    const facts = liveFactsFor(chain, chain.price, {
      ...overrides,
      revokeRoot: true,
      stale: true,
    });
    expect(facts.revocations.has(chain.root.fingerprint)).toBe(true);
    const decision = verifyChain(chain.price.agent, 'READ_DATA', facts);
    expect(decision.decision).toBe('DENY');
  });
});

describe('verifySavedLiveChain', () => {
  test('a valid saved chain verifies from every leaf', () => {
    const { chain, overrides } = loadTestChain();
    expect(verifySavedLiveChain(chain, overrides)).toEqual({ ok: true });
  });

  test('a tampered leaf signature fails closed on that leaf', () => {
    const { runState, passports, rootKp } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    const sig = state.agents[2]!.signature as unknown as Record<string, unknown>;
    const sigHex = sig.signature as string;
    sig.signature = `${sigHex.slice(0, -1)}${sigHex.endsWith('0') ? '1' : '0'}`;
    const parsed = parseSavedLiveChain(JSON.stringify(state));
    expect(parsed.status).toBe('ok');
    if (parsed.status !== 'ok') return;
    const overrides = {
      rootAccountKeys: [hex(rootKp.publicKey)],
      anchorFingerprints: parsed.chain.passports.map((p) => p.fingerprint),
    };
    const check = verifySavedLiveChain(parsed.chain, overrides);
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.leaf.passportId).toBe(passports[2]!.passportId);
    expect(check.reason).toBe('BAD_SIGNATURE');
  });

  test('missing anchors fail closed on the root first', () => {
    const { chain, rootKp } = loadTestChain();
    const check = verifySavedLiveChain(chain, {
      rootAccountKeys: [hex(rootKp.publicKey)],
      anchorFingerprints: [],
    });
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.leaf.passportId).toBe(chain.root.passportId);
    expect(check.reason).toBe('ANCHOR_NOT_FOUND');
  });
});

describe('liveNameFor', () => {
  test('names the three live agents by token number', () => {
    const { chain } = loadTestChain();
    expect(liveNameFor(chain.root)).toBe('Procurement agent');
    expect(liveNameFor(chain.research)).toBe('Research agent');
    expect(liveNameFor(chain.price)).toBe('Price comparison agent');
  });

  test('falls back to the token id for an unknown agent', () => {
    const { chain } = loadTestChain();
    const unknown = {
      ...chain.price,
      agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: 'b906000000000000' },
    } as SavedLiveChain['price'];
    expect(liveNameFor(unknown)).toBe('Agent b906000000000000');
  });
});
