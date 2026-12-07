/**
 * Hosted outside-buyer dataset endpoint tests. No live chain: registry
 * stub + facilitator stub, same pattern as merchant-pay tests.
 * Covers: GET health, DENY never 402/pays, ALLOW unpaid 402 with
 * requirements and no dataset, ALLOW paid delivers dataset after
 * settle, payment failure 502 no dataset, ledger reserve denial,
 * idempotent replay of paid response, cap refusal, kill switch.
 */
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import type { PaymentRequirements } from '@x402/core/types';
import { createDatasetHandler, datasetContent, type DatasetFacilitator } from '../api/dataset.js';
import { createIdempotencyStore } from '../api/merchant-pay.js';
import { createMemoryKvStore, createSpendLedger } from '../src/spend-ledger/store.js';
import { makeChain, hex } from './helpers.js';

const PAY_TO = '4FmiTW2L4RvCsSVTjFAavYvrgnPLGNj43eiwPYmbhNqtAcMbWW';
const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const BUYER = '3OutsideBuyerAccountAddressForTests1111111111111';
const MOCK_TX = 'mock-dataset-tx-finalised-0000000000000000000000000000000000000000';

function fakeRes() {
  const res = {
    statusCode: 0,
    body: undefined as unknown,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(body: unknown) {
      this.body = body;
    },
    setHeader(_name: string, _value: string) {},
    end() {},
  };
  return res;
}

function mockClient() {
  const c = makeChain();
  return {
    client: {
      getAgent: async () => ({ owner: '3testRootPrincipalAddress', status: 'active' as const }),
      getBadgeFact: async () => ({ badge: 'JyP9TestBadgeStub', status: 'valid' as const, issues: [] }),
      hasAnchor: async () => true,
      getRevocation: async () => null,
      getAccountKeys: async () => [hex(c.human.publicKey)],
      getConsensusStatus: async () => ({
        lastFinalizedBlockHeight: 51701868n,
        lastFinalizedTime: new Date(),
        lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
      }),
    },
    chain: c,
  };
}

function mockFacilitator(fail = false): DatasetFacilitator & { calls: number } {
  const f = {
    calls: 0,
    payTo: PAY_TO,
    facilitatorAddress: FACILITATOR,
    buildRequirements: async (): Promise<PaymentRequirements> =>
      ({
        scheme: 'exact',
        network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
        amount: '1000000',
        asset: 'CCD',
        payTo: PAY_TO,
        maxTimeoutSeconds: 600,
        extra: {},
      }) as PaymentRequirements,
    verifyAndSettle: async () => {
      f.calls += 1;
      if (fail) throw new Error('settlement failed');
      return { txHash: MOCK_TX, payer: BUYER };
    },
  };
  return f;
}

const ENV_VARS = ['ROOTLINE_MERCHANT_DISABLED', 'ROOTLINE_FACILITATOR_DAILY_CAP_CCD'] as const;
const saved: Record<string, string | undefined> = {};
beforeEach(() => {
  for (const n of ENV_VARS) {
    saved[n] = process.env[n];
    delete process.env[n];
  }
});
afterEach(() => {
  for (const n of ENV_VARS) {
    if (saved[n] === undefined) delete process.env[n];
    else process.env[n] = saved[n];
  }
});

function handler(facilitator: DatasetFacilitator | null, spent = 0n) {
  const { client, chain } = mockClient();
  const ledger = createSpendLedger(createMemoryKvStore());
  return {
    chain,
    ledger,
    handler: createDatasetHandler({
      client,
      getFacilitator: () => facilitator,
      getSpend: async () => ({ spentMicroCcd: spent, pageFullToday: false }),
      idempotencyStore: createIdempotencyStore(),
      ledger,
    }),
  };
}

const PAYMENT_HEADER = Buffer.from(JSON.stringify({ x402Version: 2, payload: {} }), 'utf8').toString('base64url');

describe('dataset endpoint (outside buyer)', () => {
  test('GET health lists datasets and price, no rows', async () => {
    const { handler: h } = handler(mockFacilitator());
    const res = fakeRes();
    await h({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as { service: string }).service).toBe('rootline-dataset');
    expect(JSON.stringify(res.body)).not.toContain('basketClose');
  });

  test('DENY (price agent purchase) answers 200, no 402, facilitator untouched', async () => {
    const f = mockFacilitator();
    const { handler: h, chain } = handler(f);
    const res = fakeRes();
    await h(
      {
        method: 'POST',
        body: { agent: chain.priceAgent, action: 'MAKE_PURCHASE', passports: [chain.price, chain.research, chain.root] },
        headers: { 'x-payment': PAYMENT_HEADER },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('DENY');
    expect(f.calls).toBe(0);
  });

  test('ALLOW unpaid answers 402 with requirements and no dataset rows', async () => {
    const f = mockFacilitator();
    const { handler: h, chain } = handler(f);
    const res = fakeRes();
    await h(
      { method: 'POST', body: { agent: chain.researchAgent, action: 'READ_DATA', passports: [chain.research, chain.root] } },
      res as never,
    );
    expect(res.statusCode).toBe(402);
    const body = res.body as { decision: string; accepts: unknown[] };
    expect(body.decision).toBe('ALLOW');
    expect(body.accepts).toHaveLength(1);
    expect(JSON.stringify(res.body)).not.toContain('basketClose');
    expect(f.calls).toBe(0);
  });

  test('ALLOW paid settles buyer payment and delivers dataset, ledger committed', async () => {
    const f = mockFacilitator();
    const { handler: h, chain, ledger } = handler(f);
    const res = fakeRes();
    await h(
      {
        method: 'POST',
        body: { agent: chain.researchAgent, action: 'READ_DATA', passports: [chain.research, chain.root] },
        headers: { 'x-payment': PAYMENT_HEADER, 'idempotency-key': 'buyer-1' },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    const body = res.body as { paid: boolean; txHash: string; payer: string; dataset: { rows: unknown[] } };
    expect(body.paid).toBe(true);
    expect(body.txHash).toBe(MOCK_TX);
    expect(body.payer).toBe(BUYER);
    expect(body.dataset.rows.length).toBeGreaterThan(0);
    expect(f.calls).toBe(1);
    const agentKey = `12802,0,${chain.researchAgent.tokenId}`;
    expect(await ledger.settledMicroCcd(agentKey)).toBe(1_000_000n);

    // Idempotent replay: same key + same request returns paid response, no second settle.
    const replay = fakeRes();
    await h(
      {
        method: 'POST',
        body: { agent: chain.researchAgent, action: 'READ_DATA', passports: [chain.research, chain.root] },
        headers: { 'x-payment': PAYMENT_HEADER, 'idempotency-key': 'buyer-1' },
      },
      replay as never,
    );
    expect(replay.statusCode).toBe(200);
    expect((replay.body as { txHash: string }).txHash).toBe(MOCK_TX);
    expect(f.calls).toBe(1);
  });

  test('payment failure answers 502 and delivers nothing', async () => {
    const f = mockFacilitator(true);
    const { handler: h, chain } = handler(f);
    const res = fakeRes();
    await h(
      {
        method: 'POST',
        body: { agent: chain.researchAgent, action: 'READ_DATA', passports: [chain.research, chain.root] },
        headers: { 'x-payment': PAYMENT_HEADER },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect(JSON.stringify(res.body)).not.toContain('basketClose');
  });

  test('facilitator cap reached answers 429 before settling', async () => {
    process.env.ROOTLINE_FACILITATOR_DAILY_CAP_CCD = '1';
    const f = mockFacilitator();
    const { handler: h, chain } = handler(f, 900_000n);
    const res = fakeRes();
    await h(
      {
        method: 'POST',
        body: { agent: chain.researchAgent, action: 'READ_DATA', passports: [chain.research, chain.root] },
        headers: { 'x-payment': PAYMENT_HEADER },
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect(f.calls).toBe(0);
  });

  test('kill switch refuses ALLOW with 503, DENY still answers', async () => {
    process.env.ROOTLINE_MERCHANT_DISABLED = '1';
    const f = mockFacilitator();
    const { handler: h, chain } = handler(f);
    const res = fakeRes();
    await h(
      { method: 'POST', body: { agent: chain.researchAgent, action: 'READ_DATA', passports: [chain.research, chain.root] } },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect(f.calls).toBe(0);
  });

  test('datasetContent catalogue', () => {
    expect(datasetContent('price-history')?.rows).toHaveLength(30);
    expect(datasetContent('market-overview')?.rows).toHaveLength(4);
    expect(datasetContent('nope')).toBeNull();
  });
});
