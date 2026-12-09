/**
 * Saved live chain tests: the Rogue Subagent Test reads the live run
 * dApp's saved run state and runs the real engine against it (LIVE
 * mode), falling back to the mock chain when there is no saved chain.
 * Throwaway keys only; nothing here touches the real chain, real keys,
 * or Isaiah's saved state.
 */
import { existsSync, readFileSync } from 'node:fs';
import nacl from 'tweetnacl';
import { describe, expect, test } from 'vitest';
import { issuePassport } from '../src/passport/issue.js';
import { passportBody, canonicalBytes } from '../src/passport/canonical.js';
import type { PassportBody } from '../src/passport/types.js';
import { verifyChain } from '../src/engine/verify.js';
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

describe('parseSavedLiveChain', () => {
  test('no saved state returns none', () => {
    expect(parseSavedLiveChain(null)).toEqual({ status: 'none' });
    expect(parseSavedLiveChain('')).toEqual({ status: 'none' });
  });

  test('invalid JSON returns malformed', () => {
    const r = parseSavedLiveChain('not json');
    expect(r.status).toBe('malformed');
  });

  test('wrong version or account returns malformed', () => {
    const { runState } = buildTestRunState();
    expect(parseSavedLiveChain(JSON.stringify({ ...runState, version: 2 })).status).toBe(
      'malformed',
    );
    expect(parseSavedLiveChain(JSON.stringify({ ...runState, account: 'other' })).status).toBe(
      'malformed',
    );
  });

  test('a valid run state parses leaf first with the right ids', () => {
    const { runState, passports } = buildTestRunState();
    const r = parseSavedLiveChain(JSON.stringify(runState));
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    expect(r.chain.passports.map((p) => p.passportId)).toEqual([
      passports[2]!.passportId,
      passports[1]!.passportId,
      passports[0]!.passportId,
    ]);
    expect(r.chain.price.passportId).toBe(passports[2]!.passportId);
    expect(r.chain.research.passportId).toBe(passports[1]!.passportId);
    expect(r.chain.root.passportId).toBe(passports[0]!.passportId);
    expect(r.chain.tokenNumbers).toEqual([1703, 1704, 1705]);
  });

  test('a missing passport signature returns incomplete with the role', () => {
    const { runState } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    (state.agents[1] as unknown as Record<string, unknown>).signature = null;
    const r = parseSavedLiveChain(JSON.stringify(state));
    expect(r.status).toBe('incomplete');
    if (r.status === 'incomplete') expect(r.missing).toEqual(['research']);
  });

  test('a bad fingerprint returns malformed', () => {
    const { runState } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    state.agents[0]!.fingerprint = 'zzzz';
    expect(parseSavedLiveChain(JSON.stringify(state)).status).toBe('malformed');
  });

  test('a passport id that does not match its fingerprint returns malformed', () => {
    const { runState } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    state.agents[0]!.passportId = 'rl_0000000000000000';
    expect(parseSavedLiveChain(JSON.stringify(state)).status).toBe('malformed');
  });

  test('a root signature with publicKey null is filled in from the account key', () => {
    const { runState } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    const sig = state.agents[0]!.signature as unknown as Record<string, unknown>;
    sig.publicKey = null;
    const r = parseSavedLiveChain(JSON.stringify(state));
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    expect(r.chain.root.signature.publicKey).toBe(
      '05c545e6a7da24aa43e2e423dfc8769d624f5b7b2143863c6c0ff903cfe81dd9',
    );
  });

  test('a child signature with publicKey null is filled in from the parent agent key', () => {
    const { runState, passports } = buildTestRunState();
    const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
    const sig = state.agents[2]!.signature as unknown as Record<string, unknown>;
    sig.publicKey = null;
    const r = parseSavedLiveChain(JSON.stringify(state));
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    expect(r.chain.price.signature.publicKey).toBe(passports[1]!.agentPublicKey);
  });
});

describe('liveFactsFor with the real engine', () => {
  function factsForTestChain(chain: SavedLiveChain, rootPublicKey: string) {
    return liveFactsFor(chain, null, {
      rootAccountKeys: [rootPublicKey],
      anchorFingerprints: chain.passports.map((p) => p.fingerprint),
    });
  }

  test('a valid saved chain allows the read and denies the purchase', () => {
    const { runState, passports, rootKp } = buildTestRunState();
    const r = parseSavedLiveChain(JSON.stringify(runState));
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    const facts = factsForTestChain(r.chain, hex(rootKp.publicKey));
    const leaf = { registryContract: { index: 12802, subindex: 0 }, tokenId: TOKEN_IDS[2]! };
    const read = verifyChain(leaf, 'READ_DATA', facts);
    const buy = verifyChain(leaf, 'MAKE_PURCHASE', facts);
    expect(read.decision).toBe('ALLOW');
    expect(buy.decision).toBe('DENY');
    expect(buy.reason).toBe('ACTION_NOT_PERMITTED');
    expect(passports[2]!.passportId).toBe(r.chain.price.passportId);
  });

  test('a tampered root signature denies with BAD_ROOT and never throws', () => {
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
    const r = parseSavedLiveChain(JSON.stringify(state));
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    const facts = factsForTestChain(r.chain, hex(rootKp.publicKey));
    const leaf = { registryContract: { index: 12802, subindex: 0 }, tokenId: TOKEN_IDS[2]! };
    let read;
    expect(() => {
      read = verifyChain(leaf, 'READ_DATA', facts);
    }).not.toThrow();
    expect(read!.decision).toBe('DENY');
    expect(read!.reason).toBe('BAD_ROOT');
  });

  test('liveFactsFor orders the chain from a leaf via parent links', () => {
    const { runState, passports, rootKp } = buildTestRunState();
    const r = parseSavedLiveChain(JSON.stringify(runState));
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    const facts = liveFactsFor(r.chain, r.chain.research, {
      rootAccountKeys: [hex(rootKp.publicKey)],
      anchorFingerprints: r.chain.passports.map((p) => p.fingerprint),
    });
    expect(facts.chain.map((p) => p.passportId)).toEqual([
      passports[1]!.passportId,
      passports[0]!.passportId,
    ]);
  });
});

describe('Rogue Test step 6 mode guard (public stall regression)', () => {
  // Public mode holds no human key, like live mode. Step 6 must take
  // the blast radius preview branch for every non-mock mode; falling
  // into the mock signing path threw on the null key and stalled the
  // test after step 5 with the run button left disabled (9 Dec 2026).
  // Resolve from the repo root so the compiled dist copy of this test
  // reads the same source file as the source copy.
  const appPath = existsSync('src/frontend/app.ts')
    ? 'src/frontend/app.ts'
    : new URL('../src/frontend/app.ts', import.meta.url);
  const app = readFileSync(appPath, 'utf8');

  test('step 6 previews for live and public, signs only in mock', () => {
    expect(app).toContain("if (chain.mode !== 'mock') {");
    expect(app).not.toContain("if (chain.mode === 'live') {\n    const previewOk");
    expect(app).toContain('chain.humanSecretKey === null');
    expect(app).not.toContain('chain.humanSecretKey!');
  });

  test('a run error shows a banner and re-enables the button', () => {
    expect(app).toContain('The test stopped with an error.');
    expect(app).toContain('runBtn.disabled = false;\n  }\n}');
  });
});
