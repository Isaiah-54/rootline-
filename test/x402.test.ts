/**
 * x402 dataset service tests. No live chain, no network: the verify
 * function is a stub returning a canned ALLOW or DENY decision, and the
 * service runs on an ephemeral local port.
 *
 * The facilitator is not configured in these tests (no CCD_FACILITATOR_*
 * env vars), so no payment can settle through the real facilitator —
 * the merchant-gate tests cover the 402/403 paths, and the
 * pay-per-access tests inject a mock facilitator (see mockFacilitator)
 * that mirrors the real @x402/concordium exact facilitator's one
 * observable rule that matters here: a spent nonce can never verify
 * again (preflight_nonce_mismatch), so a settled payload cannot be
 * re-presented to get a second serving.
 *
 * The real-verifier wiring (createRegistryVerify) is unit tested here
 * too, with a stub PublicVerifierClient — never the live chain.
 */
import express from 'express';
import { describe, test, expect } from 'vitest';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { createDatasetService, paidReceiptKey, type DatasetFacilitator, type DatasetServiceApp, type DatasetServiceOptions } from '../src/x402/service.js';
import type { PaymentPayload } from '@x402/core/types';
import type { Passport, TokenAddress, VerifyDecision } from '../src/passport/types.js';
import { createRegistryVerify, type PublicVerifierClient } from '../api/verify-authority.js';
import { makeChain, hex, ROOT_PRINCIPAL } from './helpers.js';

const AGENT: TokenAddress = {
  registryContract: { index: 12802, subindex: 0 },
  tokenId: '0300000000000000',
};
// The payee address in the README example. Tests only: no payment is ever sent.
const PAY_TO = '4FmiTW2L4RvCsSVTjFAavYvrgnPLGNj43eiwPYmbhNqtAcMbWW';
const TESTNET_CAIP2 = 'ccd:4221332d34e1694168c2a0c0b3fd0f27';
// Payer addresses (test-only stand-ins for Concordium accounts).
const PAYER_A = '4PayerAAddress00000000000000000000000000000000001';
const PAYER_B = '4PayerBAddress00000000000000000000000000000000002';

function decision(decision: 'ALLOW' | 'DENY', reason: VerifyDecision['reason']): VerifyDecision {
  return {
    decision,
    reason,
    explanation: decision === 'ALLOW' ? 'Chain valid. Action inside authority.' : 'The agent was never granted MAKE_PURCHASE.',
    chain: [],
    rootPrincipal: '3RootPrincipalTestAddress00000000000000000000000001',
    revocationDataAsOf: new Date().toISOString(),
  };
}

const allowVerify = async (): Promise<VerifyDecision> => decision('ALLOW', 'ALLOW');
const denyVerify = async (): Promise<VerifyDecision> =>
  decision('DENY', 'ACTION_NOT_PERMITTED');

/**
 * A payment payload in the shape the @x402/concordium client builds:
 * the signed V1 transaction sits under payload.signedTransaction and
 * its header names the sender and the nonce. The mock facilitator
 * reads exactly those two fields, as the real one does.
 */
function paymentPayload(sender: string, nonce: number): PaymentPayload {
  return {
    x402Version: 2,
    accepted: { scheme: 'exact', network: TESTNET_CAIP2 },
    payload: {
      signedTransaction: {
        version: 1,
        header: {
          sender,
          nonce,
          expiry: Math.floor(Date.now() / 1000) + 600,
          sponsor: { address: '3FacilitatorTestAddress00000000000000000000000001' },
        },
        payload: { type: 'transfer', toAddress: PAY_TO, amount: '1000000' },
        signatures: { sender: {} },
      },
    },
  } as unknown as PaymentPayload;
}

/**
 * Mock facilitator mirroring the real ExactConcordiumScheme's behavior
 * that the per-payer fix depends on: verify() reports the payer (the
 * transaction header's sender) and rejects a nonce that has already
 * been settled (the real preflight checks tx.header.nonce against the
 * sender's current on-chain nonce, so a spent payload re-verifies as
 * preflight_nonce_mismatch); settle() re-verifies, then spends the
 * nonce and returns a transaction hash. It never touches a chain.
 */
function mockFacilitator(): DatasetFacilitator & { spent: Set<string> } {
  const spent = new Set<string>();
  const extract = (payload: PaymentPayload): { sender: string; nonce: number | undefined } => {
    const tx = (payload.payload as unknown as { signedTransaction?: { header?: { sender?: string; nonce?: number } } })
      .signedTransaction;
    return { sender: tx?.header?.sender ?? '', nonce: tx?.header?.nonce };
  };
  const verify = async (payload: PaymentPayload) => {
    const { sender, nonce } = extract(payload);
    if (!sender) return { isValid: false, invalidReason: 'missing_sender', payer: '' };
    if (nonce === undefined) return { isValid: false, invalidReason: 'missing_nonce', payer: sender };
    if (spent.has(`${sender}:${nonce}`)) {
      return { isValid: false, invalidReason: 'preflight_nonce_mismatch', payer: sender };
    }
    return { isValid: true, payer: sender };
  };
  return {
    spent,
    verify,
    settle: async (payload: PaymentPayload) => {
      const { sender, nonce } = extract(payload);
      const checked = await verify(payload);
      if (!checked.isValid) return { success: false, transaction: '', payer: sender };
      spent.add(`${sender}:${nonce}`);
      return { success: true, transaction: `tx-${sender.slice(1, 7)}-${nonce}`, payer: sender };
    },
  };
}

async function startService(
  verify: (agent: TokenAddress, action: string, amountCcd?: number, passports?: Passport[]) => Promise<VerifyDecision>,
  options?: DatasetServiceOptions,
): Promise<{ url: string; app: DatasetServiceApp; close: () => Promise<void> }> {
  const app = createDatasetService({ verify }, { payTo: PAY_TO, ...options });
  const outer = express();
  outer.use(app);
  return new Promise((resolvePromise) => {
    const server: Server = outer.listen(0, () => {
      const port = (server.address() as AddressInfo).port;
      resolvePromise({
        url: `http://127.0.0.1:${port}`,
        app,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

async function getDataset(url: string, datasetId: string, sender?: string, nonce?: number): Promise<Response> {
  const headers: Record<string, string> = {};
  if (sender !== undefined && nonce !== undefined) {
    headers['x-payment'] = JSON.stringify(paymentPayload(sender, nonce));
  }
  return fetch(`${url}/dataset/${datasetId}`, { headers });
}

describe('x402 dataset service', () => {
  test('deny path returns 403 with the reason and no 402', async () => {
    const { url, close } = await startService(denyVerify);
    try {
      const res = await fetch(`${url}/dataset/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ agent: AGENT, action: 'MAKE_PURCHASE', datasetId: 'price-history' }),
      });
      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.decision).toBe('DENY');
      expect(body.reason).toBe('ACTION_NOT_PERMITTED');
      expect(body.explanation).toContain('MAKE_PURCHASE');
      expect(body).not.toHaveProperty('accepts');
    } finally {
      await close();
    }
  });

  test('allow path returns a 402 priced at 1 test CCD', async () => {
    const { url, close } = await startService(allowVerify);
    try {
      const res = await fetch(`${url}/dataset/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ agent: AGENT, action: 'READ_DATA', datasetId: 'price-history' }),
      });
      expect(res.status).toBe(402);
      const body = await res.json();
      expect(body.decision).toBe('ALLOW');
      expect(body.accepts).toHaveLength(1);
      const requirements = body.accepts[0];
      expect(requirements.scheme).toBe('exact');
      expect(requirements.network).toBe(TESTNET_CAIP2);
      expect(requirements.amount).toBe('1000000');
      expect(requirements.asset).toBe('CCD');
      expect(requirements.payTo).toBe(PAY_TO);
    } finally {
      await close();
    }
  });

  test('the merchant verifies the exact price it is about to charge', async () => {
    // P0 fix: the amount the verifier checks must be the amount the
    // merchant charges (1 test CCD), not an omitted amount that skips
    // the spend limit entirely.
    const seen: { agent: TokenAddress; action: string; amountCcd?: number }[] = [];
    const recordingVerify = async (
      agent: TokenAddress,
      action: string,
      amountCcd?: number,
    ): Promise<VerifyDecision> => {
      seen.push({ agent, action, amountCcd });
      return decision('ALLOW', 'ALLOW');
    };
    const { url, close } = await startService(recordingVerify);
    try {
      const res = await fetch(`${url}/dataset/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ agent: AGENT, action: 'READ_DATA', datasetId: 'price-history' }),
      });
      expect(res.status).toBe(402);
      expect(seen).toHaveLength(1);
      expect(seen[0]?.amountCcd).toBe(1);
      expect(seen[0]?.action).toBe('READ_DATA');
    } finally {
      await close();
    }
  });

  test('dataset metadata is not served without a payment', async () => {
    const { url, close } = await startService(allowVerify);
    try {
      const res = await fetch(`${url}/dataset/price-history`);
      expect(res.status).toBe(402);
      const body = await res.json();
      expect(body.facilitatorConfigured).toBe(false);
      expect(body.accepts[0].amount).toBe('1000000');
    } finally {
      await close();
    }
  });

  test('a GET with a payment header but no facilitator still gets a 402', async () => {
    // No facilitator is configured in these tests, so even a presented
    // payload settles nothing and serves nothing.
    const { url, close } = await startService(allowVerify);
    try {
      const res = await getDataset(url, 'price-history', PAYER_A, 1);
      expect(res.status).toBe(402);
      const body = await res.json();
      expect(body.facilitatorConfigured).toBe(false);
      expect(body.note).toContain('No facilitator is configured');
    } finally {
      await close();
    }
  });

  test('bad request body returns 400 and unknown dataset returns 404', async () => {
    const { url, close } = await startService(allowVerify);
    try {
      const bad = await fetch(`${url}/dataset/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'READ_DATA' }),
      });
      expect(bad.status).toBe(400);

      const unknown = await fetch(`${url}/dataset/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ agent: AGENT, action: 'READ_DATA', datasetId: 'no-such-dataset' }),
      });
      expect(unknown.status).toBe(404);

      const missing = await fetch(`${url}/dataset/no-such-dataset`);
      expect(missing.status).toBe(404);
    } finally {
      await close();
    }
  });

  test('service refuses to start with no payee account configured', () => {
    const savedPayTo = process.env.DATASET_PAY_TO;
    const savedFacilitator = process.env.CCD_FACILITATOR_ADDRESS;
    delete process.env.DATASET_PAY_TO;
    delete process.env.CCD_FACILITATOR_ADDRESS;
    try {
      expect(() => createDatasetService({ verify: allowVerify })).toThrow(/DATASET_PAY_TO/);
    } finally {
      if (savedPayTo !== undefined) process.env.DATASET_PAY_TO = savedPayTo;
      if (savedFacilitator !== undefined) process.env.CCD_FACILITATOR_ADDRESS = savedFacilitator;
    }
  });

  test('POST /dataset/request passes supplied passports through to verify', async () => {
    const seen: { agent: TokenAddress; action: string; amountCcd?: number; passports?: Passport[] }[] = [];
    const recordingVerify = async (
      agent: TokenAddress,
      action: string,
      amountCcd?: number,
      passports?: Passport[],
    ): Promise<VerifyDecision> => {
      seen.push({ agent, action, amountCcd, passports });
      return decision('ALLOW', 'ALLOW');
    };
    const { url, close } = await startService(recordingVerify);
    try {
      const chain = makeChain();
      const passports = [chain.price, chain.research, chain.root];
      const res = await fetch(`${url}/dataset/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ agent: AGENT, action: 'READ_DATA', datasetId: 'price-history', passports }),
      });
      expect(res.status).toBe(402);
      expect(seen).toHaveLength(1);
      expect(seen[0]?.passports).toHaveLength(3);
      expect(seen[0]?.passports?.[0]?.fingerprint).toBe(chain.price.fingerprint);
      expect(seen[0]?.passports?.[2]?.fingerprint).toBe(chain.root.fingerprint);
      expect(seen[0]?.amountCcd).toBe(1);
    } finally {
      await close();
    }
  });

  test('POST /dataset/request without passports passes undefined through', async () => {
    const seen: { passports?: Passport[] }[] = [];
    const recordingVerify = async (
      _agent: TokenAddress,
      _action: string,
      _amountCcd?: number,
      passports?: Passport[],
    ): Promise<VerifyDecision> => {
      seen.push({ passports });
      return decision('ALLOW', 'ALLOW');
    };
    const { url, close } = await startService(recordingVerify);
    try {
      const res = await fetch(`${url}/dataset/request`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ agent: AGENT, action: 'READ_DATA', datasetId: 'price-history' }),
      });
      expect(res.status).toBe(402);
      expect(seen).toHaveLength(1);
      expect(seen[0]?.passports).toBeUndefined();
    } finally {
      await close();
    }
  });

  test('POST /dataset/request rejects malformed passports with 400', async () => {
    const { url, close } = await startService(allowVerify);
    try {
      for (const badPassports of ['not-an-array', [], [{}], [{ version: 'rootline/1' }]]) {
        const res = await fetch(`${url}/dataset/request`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ agent: AGENT, action: 'READ_DATA', datasetId: 'price-history', passports: badPassports }),
        });
        expect(res.status).toBe(400);
        const body = await res.json();
        expect(body.error).toBe('INVALID_INPUT');
      }
    } finally {
      await close();
    }
  });
});

describe('x402 dataset service: per-payer gating (pay-per-access)', () => {
  test('one payment no longer unlocks the dataset for everyone', async () => {
    const facilitator = mockFacilitator();
    const { url, app, close } = await startService(allowVerify, { facilitator });
    try {
      // Payer A pays fresh and is served in the same response.
      const paidA = await getDataset(url, 'price-history', PAYER_A, 1);
      expect(paidA.status).toBe(200);
      const bodyA = await paidA.json();
      expect(bodyA.paid).toBe(true);
      expect(bodyA.txHash).toBeTruthy();
      expect(bodyA.payer).toBe(PAYER_A);
      // The receipt is keyed by payer + dataset, not by dataset alone.
      expect(app.paidRequests.get(paidReceiptKey(PAYER_A, 'price-history'))?.txHash).toBe(bodyA.txHash);
      expect(app.paidRequests.has(paidReceiptKey(PAYER_B, 'price-history'))).toBe(false);

      // The old hole: an anonymous GET used to be served paid content
      // merely because a receipt existed for the dataset. Now it is
      // always a 402.
      const anon = await fetch(`${url}/dataset/price-history`);
      expect(anon.status).toBe(402);

      // Payer B re-presenting A's spent payload gets a 402, not A's
      // dataset: the nonce is spent, so the payload cannot verify
      // again — and no GET ever serves from the receipt log alone.
      const replay = await getDataset(url, 'price-history', PAYER_A, 1);
      expect(replay.status).toBe(402);
      const replayBody = await replay.json();
      expect(replayBody.note).toContain('preflight_nonce_mismatch');

      // Payer B paying fresh (own nonce, own account) is served, and
      // the two receipts stay separate.
      const paidB = await getDataset(url, 'price-history', PAYER_B, 1);
      expect(paidB.status).toBe(200);
      const bodyB = await paidB.json();
      expect(bodyB.paid).toBe(true);
      expect(bodyB.payer).toBe(PAYER_B);
      expect(bodyB.txHash).not.toBe(bodyA.txHash);
      expect(app.paidRequests.get(paidReceiptKey(PAYER_B, 'price-history'))?.txHash).toBe(bodyB.txHash);
      expect(app.paidRequests.get(paidReceiptKey(PAYER_A, 'price-history'))?.txHash).toBe(bodyA.txHash);
    } finally {
      await close();
    }
  });

  test('the same payer must pay again for a second access', async () => {
    const facilitator = mockFacilitator();
    const { url, app, close } = await startService(allowVerify, { facilitator });
    try {
      const first = await getDataset(url, 'market-overview', PAYER_A, 5);
      expect(first.status).toBe(200);
      // Same payload, same nonce: spent, so no second serving.
      const replay = await getDataset(url, 'market-overview', PAYER_A, 5);
      expect(replay.status).toBe(402);
      // A fresh payment (next nonce) serves again.
      const second = await getDataset(url, 'market-overview', PAYER_A, 6);
      expect(second.status).toBe(200);
      const secondBody = await second.json();
      expect(secondBody.txHash).not.toBe((await first.json().catch(() => ({}))).txHash);
      // One receipt per payer+dataset: the latest settle overwrites it.
      expect(app.paidRequests.size).toBe(1);
      expect(app.paidRequests.get(paidReceiptKey(PAYER_A, 'market-overview'))?.txHash).toBe(secondBody.txHash);
    } finally {
      await close();
    }
  });

  test('a failed verification serves nothing and records no receipt', async () => {
    const facilitator = mockFacilitator();
    const { url, app, close } = await startService(allowVerify, { facilitator });
    try {
      // A payload with no sender cannot verify.
      const res = await fetch(`${url}/dataset/price-history`, {
        headers: { 'x-payment': JSON.stringify({ x402Version: 2, accepted: {}, payload: {} }) },
      });
      expect(res.status).toBe(402);
      expect(app.paidRequests.size).toBe(0);
    } finally {
      await close();
    }
  });

  test('an invalid payment payload header is a 400, not a 402', async () => {
    const facilitator = mockFacilitator();
    const { url, close } = await startService(allowVerify, { facilitator });
    try {
      const res = await fetch(`${url}/dataset/price-history`, {
        headers: { 'x-payment': '%%%not-json-or-base64%%%' },
      });
      expect(res.status).toBe(400);
      const body = await res.json();
      expect(body.error).toBe('INVALID_INPUT');
    } finally {
      await close();
    }
  });
});

describe('createRegistryVerify (real-verifier wiring)', () => {
  function stubClient(opts: { throwOnRead?: boolean } = {}): { client: PublicVerifierClient; chain: ReturnType<typeof makeChain> } {
    const chain = makeChain();
    const client: PublicVerifierClient = {
      getAgent: async () => {
        if (opts.throwOnRead) throw new Error('node unreachable');
        return { owner: ROOT_PRINCIPAL, status: 'active' as const };
      },
      getBadgeFact: async () => {
        if (opts.throwOnRead) throw new Error('node unreachable');
        return { badge: 'JyP9TestBadgeStub', status: 'valid' as const, issues: [] };
      },
      hasAnchor: async () => {
        if (opts.throwOnRead) throw new Error('node unreachable');
        return true;
      },
      getRevocation: async () => {
        if (opts.throwOnRead) throw new Error('node unreachable');
        return null;
      },
      getAccountKeys: async () => {
        if (opts.throwOnRead) throw new Error('node unreachable');
        return [hex(chain.human.publicKey)];
      },
      getConsensusStatus: async () => {
        if (opts.throwOnRead) throw new Error('node unreachable');
        return {
          lastFinalizedBlockHeight: 51701868n,
          lastFinalizedTime: new Date(),
          lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
        };
      },
    };
    return { client, chain };
  }

  test('allows a real chain verified against the registry (mock client)', async () => {
    const { client, chain } = stubClient();
    const verify = createRegistryVerify(client);
    // Research agent: READ_DATA permitted, maxSpendCcd 50, so the
    // 1 CCD dataset price is inside the limit.
    const decision = await verify(chain.researchAgent, 'READ_DATA', 1, [chain.research, chain.root]);
    expect(decision.decision).toBe('ALLOW');
    expect(decision.reason).toBe('ALLOW');
  });

  test('denies when no passports are supplied', async () => {
    const { client, chain } = stubClient();
    const verify = createRegistryVerify(client);
    const noPassports = await verify(chain.researchAgent, 'READ_DATA', 1, undefined);
    expect(noPassports.decision).toBe('DENY');
    expect(noPassports.reason).toBe('CHAIN_BROKEN');
    const empty = await verify(chain.researchAgent, 'READ_DATA', 1, []);
    expect(empty.decision).toBe('DENY');
    expect(empty.reason).toBe('CHAIN_BROKEN');
  });

  test('denies (never guesses ALLOW) when the registry cannot be reached', async () => {
    const { client, chain } = stubClient({ throwOnRead: true });
    const verify = createRegistryVerify(client);
    const decision = await verify(chain.researchAgent, 'READ_DATA', 1, [chain.research, chain.root]);
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('REGISTRY_UNAVAILABLE');
  });

  test('a spend over the leaf limit is still denied by the real engine', async () => {
    const { client, chain } = stubClient();
    const verify = createRegistryVerify(client);
    // Price agent: maxSpendCcd 0, so even the 1 CCD dataset price is over.
    const decision = await verify(chain.priceAgent, 'READ_DATA', 1, [chain.price, chain.research, chain.root]);
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('SPEND_LIMIT_EXCEEDED');
  });
});
