/**
 * Live merchant chain selection tests: Merchant A (Northlight Data,
 * READ_DATA) verifies the procurement agent alone, because the
 * procurement passport is the root of the saved chain, permits
 * READ_DATA and carries no spend cap. Merchant B (Meridian Intel,
 * MAKE_PURCHASE) keeps the price comparison agent with the full saved
 * chain, so the purchase is denied. Throwaway keys only; nothing here
 * touches the real chain, real keys, or Isaiah's saved state.
 */
import nacl from 'tweetnacl';
import { describe, expect, test } from 'vitest';
import { issuePassport } from '../src/passport/issue.js';
import { passportBody } from '../src/passport/canonical.js';
import type { PassportBody } from '../src/passport/types.js';
import { verifyChain } from '../src/engine/verify.js';
import {
  MERCHANT_PAY_URL,
  ROOT_PRINCIPAL,
  liveFactsFor,
  liveMerchantChains,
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

function loadTestChain(): { chain: SavedLiveChain; rootKp: nacl.SignKeyPair } {
  const { runState, rootKp } = buildTestRunState();
  const r = parseSavedLiveChain(JSON.stringify(runState));
  if (r.status !== 'ok') throw new Error(`test chain did not parse: ${r.status}`);
  return { chain: r.chain, rootKp };
}

function factsForTestChain(
  chain: SavedLiveChain,
  rootPublicKey: string,
  leaf: import('../src/passport/types.js').Passport | null,
) {
  return liveFactsFor(chain, leaf, {
    rootAccountKeys: [rootPublicKey],
    anchorFingerprints: chain.passports.map((p) => p.fingerprint),
  });
}

describe('liveMerchantChains', () => {
  test('the live merchant call targets the absolute hosted endpoint, not a relative path', () => {
    // The frontend is served from both GitHub Pages and Vercel. A relative
    // /api/merchant-pay POST works on Vercel but 405s on GitHub Pages, so
    // the live merchant call must use the hosted Vercel endpoint.
    expect(MERCHANT_PAY_URL).toBe('https://rootline-fawn.vercel.app/api/merchant-pay');
    expect(MERCHANT_PAY_URL.startsWith('https://')).toBe(true);
  });

  test('Merchant A uses the procurement agent alone, Merchant B the price agent with the full chain', () => {
    const { chain } = loadTestChain();
    const chains = liveMerchantChains(chain);
    // The procurement passport is the root: its parent is the human
    // principal, not another passport.
    expect(chain.root.parentPassportHash).toBeNull();
    expect(chain.root.agent.tokenId).toBe(TOKEN_IDS[0]);
    expect(chains.merchantA.agent.tokenId).toBe(TOKEN_IDS[0]);
    expect(chains.merchantA.agent).toEqual(chain.root.agent);
    expect(chains.merchantA.passports).toEqual([chain.root]);
    expect(chains.merchantA.passports).toHaveLength(1);
    expect(chains.merchantB.agent.tokenId).toBe(TOKEN_IDS[2]);
    expect(chains.merchantB.agent).toEqual(chain.price.agent);
    expect(chains.merchantB.passports).toEqual(chain.passports);
    expect(chains.merchantB.passports).toHaveLength(3);
    expect(chains.merchantB.passports[0]!.passportId).toBe(chain.price.passportId);
  });
});

describe('live merchant decisions with the real engine at 1 CCD', () => {
  test('Merchant A READ_DATA as procurement is allowed at 1 CCD', () => {
    const { chain, rootKp } = loadTestChain();
    const chains = liveMerchantChains(chain);
    const facts = factsForTestChain(chain, hex(rootKp.publicKey), chains.merchantA.passports[0]!);
    const read = verifyChain(chains.merchantA.agent, 'READ_DATA', facts, { amountCcd: 1 });
    expect(read.decision).toBe('ALLOW');
    expect(read.reason).toBe('ALLOW');
  });

  test('the old Merchant A leaf (price) denies the same 1 CCD read with SPEND_LIMIT_EXCEEDED', () => {
    const { chain, rootKp } = loadTestChain();
    const facts = factsForTestChain(chain, hex(rootKp.publicKey), chain.price);
    const read = verifyChain(chain.price.agent, 'READ_DATA', facts, { amountCcd: 1 });
    expect(read.decision).toBe('DENY');
    expect(read.reason).toBe('SPEND_LIMIT_EXCEEDED');
  });

  test('Merchant B MAKE_PURCHASE as price is denied with ACTION_NOT_PERMITTED at 1 CCD', () => {
    const { chain, rootKp } = loadTestChain();
    const chains = liveMerchantChains(chain);
    const facts = factsForTestChain(chain, hex(rootKp.publicKey), chain.price);
    const buy = verifyChain(chains.merchantB.agent, 'MAKE_PURCHASE', facts, { amountCcd: 1 });
    expect(buy.decision).toBe('DENY');
    expect(buy.reason).toBe('ACTION_NOT_PERMITTED');
  });

  test('Merchant A READ_DATA without an amount is also allowed', () => {
    const { chain, rootKp } = loadTestChain();
    const chains = liveMerchantChains(chain);
    const facts = factsForTestChain(chain, hex(rootKp.publicKey), chains.merchantA.passports[0]!);
    const read = verifyChain(chains.merchantA.agent, 'READ_DATA', facts);
    expect(read.decision).toBe('ALLOW');
  });
});
