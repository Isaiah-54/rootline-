/**
 * Live merchant endpoint tests. No live chain, no network, no real keys:
 * the registry client is a stub (same pattern as the public verifier
 * tests) and the payment settler is a mock that records whether it was
 * called. The real settle path is proven separately by the live payment
 * script, which runs the same createPaymentSettler code against testnet.
 *
 * What is covered:
 * - GET health, malformed input (400), unknown dataset (400).
 * - ALLOW pays: a leaf that may spend 1 CCD gets a real-shaped ALLOW
 *   with paid true and the settler's transaction hash.
 * - DENY never pays: the price agent is denied READ_DATA on its 0 CCD
 *   spend limit (SPEND_LIMIT_EXCEEDED) and MAKE_PURCHASE on its
 *   permissions (ACTION_NOT_PERMITTED), and the settler is not called.
 * - ALLOW with no payment configured answers 503, never a fake payment.
 * - A throwing settler answers 502, never a fake payment.
 * - A dead registry answers 502 (fail closed).
 * - A tampered passport is denied and never pays.
 * - Kill switch: ROOTLINE_MERCHANT_DISABLED=1 makes ALLOW answer 503
 *   MERCHANT_DISABLED with no payment, while DENY still answers 200;
 *   GET health reports disabled.
 * - Idempotency: a repeated key replays the recorded response without
 *   re-verifying or re-settling; a different key settles again; the
 *   header wins over the body field; requests without a key settle
 *   every time. A key is bound to the request that first used it:
 *   the same key with different action, agent or dataset answers 409
 *   IDEMPOTENCY_KEY_CONFLICT and leaves the original record intact.
 *   (The amount cannot vary: the endpoint charges a fixed 1 test CCD,
 *   never an amount from the request.) The in-memory store is
 *   exercised directly for its 1-hour TTL and 1000-entry cap.
 * - Daily caps: payer or facilitator spend today plus the new payment
 *   over the cap answers 429 SPEND_CAP_REACHED with no payment; a
 *   spend-read failure answers 502 fail closed; a full page still in
 *   today counts as cap reached. The spend reader is injected, so no
 *   test touches the live proxy.
 */
import { afterEach, beforeEach, describe, test, expect, vi } from 'vitest';
import type { PaymentRequirements } from '@x402/core/types';
import {
  checkDailySpendCap,
  createIdempotencyStore,
  createMerchantPayHandler,
  paymentConfigFromEnv,
  type MerchantPayIdempotencyStore,
  type MerchantPaymentSettler,
} from '../api/merchant-pay.js';
import { createMemoryKvStore, createSpendLedger } from '../src/spend-ledger/store.js';
import { makeChain, hex, clone } from './helpers.js';

const PAY_TO = '4FmiTW2L4RvCsSVTjFAavYvrgnPLGNj43eiwPYmbhNqtAcMbWW';
const PAYER = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';
const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const MOCK_TX = 'mock-tx-hash-finalised-000000000000000000000000000000000000000000000000';

function fakeRes(): {
  statusCode: number;
  body: unknown;
  status(code: number): unknown;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
  end(): void;
} {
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

function mockClient(owner?: string, anchors = true) {
  const c = makeChain();
  let verifyCalls = 0;
  const count = () => {
    verifyCalls += 1;
  };
  return {
    client: {
      getAgent: async () => {
        count();
        return { owner: owner ?? '3testRootPrincipalAddress', status: 'active' as const };
      },
      getBadgeFact: async () => {
        count();
        return { badge: 'JyP9TestBadgeStub', status: 'valid' as const, issues: [] };
      },
      hasAnchor: async () => {
        count();
        return anchors;
      },
      getRevocation: async () => {
        count();
        return null;
      },
      getAccountKeys: async () => {
        count();
        return [hex(c.human.publicKey)];
      },
      getConsensusStatus: async () => {
        count();
        return {
          lastFinalizedBlockHeight: 51701868n,
          lastFinalizedTime: new Date(),
          lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
        };
      },
    },
    chain: c,
    verifyCalls: () => verifyCalls,
  };
}

/** Spend reader mock: every account spent `spentMicroCcd` today unless overridden per account. */
function mockSpend(
  spentMicroCcd: bigint | Record<string, bigint> = 0n,
  pageFullToday = false,
): (accountAddress: string) => Promise<{ spentMicroCcd: bigint; pageFullToday: boolean }> {
  return async (accountAddress: string) => ({
    spentMicroCcd:
      typeof spentMicroCcd === 'bigint' ? spentMicroCcd : (spentMicroCcd[accountAddress] ?? 0n),
    pageFullToday,
  });
}

/** Spend reader mock that throws, simulating an unreadable wallet proxy. */
function throwingSpend(): (
  accountAddress: string,
) => Promise<{ spentMicroCcd: bigint; pageFullToday: boolean }> {
  return async () => {
    throw new Error('proxy unreachable');
  };
}

/** The env vars this endpoint reads; saved and restored around every test. */
const MERCHANT_ENV_VARS = [
  'ROOTLINE_MERCHANT_DISABLED',
  'ROOTLINE_MERCHANT_DAILY_CAP_CCD',
  'ROOTLINE_FACILITATOR_DAILY_CAP_CCD',
] as const;
const savedMerchantEnv: Record<string, string | undefined> = {};
beforeEach(() => {
  for (const name of MERCHANT_ENV_VARS) {
    savedMerchantEnv[name] = process.env[name];
    delete process.env[name];
  }
});
afterEach(() => {
  for (const name of MERCHANT_ENV_VARS) {
    if (savedMerchantEnv[name] === undefined) delete process.env[name];
    else process.env[name] = savedMerchantEnv[name];
  }
});

/** Fresh idempotency store per handler, so tests never share recorded responses. */
function freshStore(): MerchantPayIdempotencyStore {
  return createIdempotencyStore();
}

function mockSettler(): MerchantPaymentSettler & { calls: number } {
  const settler = {
    calls: 0,
    payTo: PAY_TO,
    payerAddress: PAYER,
    facilitatorAddress: FACILITATOR,
    buildRequirements: async (_datasetId: string): Promise<PaymentRequirements> =>
      ({
        scheme: 'exact',
        network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
        amount: '1000000',
        asset: 'CCD',
        payTo: PAY_TO,
        maxTimeoutSeconds: 600,
        extra: {},
      }) as PaymentRequirements,
    settle: async (_requirements: PaymentRequirements) => {
      settler.calls += 1;
      return { txHash: MOCK_TX, payer: PAYER };
    },
  };
  return settler;
}

describe('merchant-pay endpoint', () => {
  test('GET returns the health check', async () => {
    const { client } = mockClient();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()),  client, getSettler: () => null });
    const res = fakeRes();
    await handler({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as { service: string }).service).toBe('rootline-merchant-pay');
    expect((res.body as { priceCcd: number }).priceCcd).toBe(1);
    expect((res.body as { disabled: boolean }).disabled).toBe(false);
  });

  test('GET reports disabled when the kill switch is on', async () => {
    process.env.ROOTLINE_MERCHANT_DISABLED = '1';
    const { client } = mockClient();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()),  client, getSettler: () => null });
    const res = fakeRes();
    await handler({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as { disabled: boolean }).disabled).toBe(true);
  });

  test('POST with a malformed body returns 400, unknown dataset returns 400', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const bad = fakeRes();
    await handler({ method: 'POST', body: { action: 'READ_DATA' } }, bad as never);
    expect(bad.statusCode).toBe(400);
    expect((bad.body as { error: string }).error).toBe('INVALID_INPUT');

    const unknown = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          datasetId: 'no-such-dataset',
          passports: [chain.research, chain.root],
        },
      },
      unknown as never,
    );
    expect(unknown.statusCode).toBe(400);
    expect((unknown.body as { error: string }).error).toBe('DATASET_NOT_FOUND');
    expect(settler.calls).toBe(0);
  });

  test('POST READ_DATA with a leaf that may spend 1 CCD allows and pays', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    const body = res.body as {
      decision: string;
      paid: boolean;
      txHash: string;
      payer: string;
      payTo: string;
      amountCcd: number;
    };
    expect(body.decision).toBe('ALLOW');
    expect(body.paid).toBe(true);
    expect(body.txHash).toBe(MOCK_TX);
    expect(body.payer).toBe(PAYER);
    expect(body.payTo).toBe(PAY_TO);
    expect(body.amountCcd).toBe(1);
    expect(settler.calls).toBe(1);
  });

  test('POST READ_DATA for the 0 limit price agent denies on spend limit and never pays', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()),  client, getSettler: () => settler });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('DENY');
    expect((res.body as { reason: string }).reason).toBe('SPEND_LIMIT_EXCEEDED');
    expect(res.body as object).not.toHaveProperty('paid');
    expect(res.body as object).not.toHaveProperty('txHash');
    expect(settler.calls).toBe(0);
  });

  test('POST MAKE_PURCHASE for the price agent denies and never pays', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()),  client, getSettler: () => settler });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'MAKE_PURCHASE',
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('DENY');
    expect((res.body as { reason: string }).reason).toBe('ACTION_NOT_PERMITTED');
    expect(res.body as object).not.toHaveProperty('paid');
    expect(settler.calls).toBe(0);
  });

  test('POST ALLOW with no payment configured returns 503, never a fake payment', async () => {
    const { client, chain } = mockClient();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()),  client, getSettler: () => null });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('MERCHANT_NOT_CONFIGURED');
    expect(res.body as object).not.toHaveProperty('paid');
  });

  test('POST ALLOW with a failing settler returns 502, never a fake payment', async () => {
    const { client, chain } = mockClient();
    const failing: MerchantPaymentSettler = {
      payTo: PAY_TO,
      payerAddress: PAYER,
      facilitatorAddress: FACILITATOR,
      buildRequirements: async () => ({}) as PaymentRequirements,
      settle: async () => {
        throw new Error('facilitator unreachable');
      },
    };
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => failing,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('PAYMENT_FAILED');
    expect(res.body as object).not.toHaveProperty('paid');
  });

  test('POST with a dead registry returns 502', async () => {
    const { chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client: {
        getAgent: async () => {
          throw new Error('node unreachable');
        },
        getBadgeFact: async () => {
          throw new Error('node unreachable');
        },
        hasAnchor: async () => true,
        getRevocation: async () => null,
        getAccountKeys: async () => [],
        getConsensusStatus: async () => {
          throw new Error('node unreachable');
        },
      },
      getSettler: () => settler,
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('REGISTRY_UNAVAILABLE');
    expect(settler.calls).toBe(0);
  });

  test('POST with a tampered passport denies and never pays', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()),  client, getSettler: () => settler });
    const tampered = clone(chain.price);
    tampered.permitted.push('SEARCH_WEB');
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [tampered, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('DENY');
    expect((res.body as { reason: string }).reason).toBe('FINGERPRINT_MISMATCH');
    expect(settler.calls).toBe(0);
  });

  test('kill switch on: ALLOW answers 503 MERCHANT_DISABLED and takes no payment', async () => {
    process.env.ROOTLINE_MERCHANT_DISABLED = '1';
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('MERCHANT_DISABLED');
    expect(res.body as object).not.toHaveProperty('paid');
    expect(settler.calls).toBe(0);
  });

  test('kill switch on: DENY still answers 200 and never pays', async () => {
    process.env.ROOTLINE_MERCHANT_DISABLED = '1';
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('DENY');
    expect(settler.calls).toBe(0);
  });

  test('kill switch value other than exactly 1 does not disable', async () => {
    process.env.ROOTLINE_MERCHANT_DISABLED = 'true';
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('ALLOW');
    expect(settler.calls).toBe(1);
  });

  test('idempotency: a repeated header key replays the recorded response without re-verifying or re-settling', async () => {
    const { client, chain, verifyCalls } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const body = {
      agent: chain.researchAgent,
      action: 'READ_DATA',
      passports: [chain.research, chain.root],
    };
    const first = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'key-1' }, body }, first as never);
    expect(first.statusCode).toBe(200);
    expect((first.body as { decision: string }).decision).toBe('ALLOW');
    const callsAfterFirst = verifyCalls();
    expect(settler.calls).toBe(1);

    const second = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'key-1' }, body }, second as never);
    expect(second.statusCode).toBe(first.statusCode);
    expect(second.body).toEqual(first.body);
    expect(settler.calls).toBe(1);
    expect(verifyCalls()).toBe(callsAfterFirst);
  });

  test('idempotency: a different key settles again, and a request without a key settles every time', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const body = {
      agent: chain.researchAgent,
      action: 'READ_DATA',
      passports: [chain.research, chain.root],
    };
    const first = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'key-a' }, body }, first as never);
    expect(settler.calls).toBe(1);
    const second = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'key-b' }, body }, second as never);
    expect(second.statusCode).toBe(200);
    expect(settler.calls).toBe(2);

    const third = fakeRes();
    await handler({ method: 'POST', body }, third as never);
    expect(third.statusCode).toBe(200);
    const fourth = fakeRes();
    await handler({ method: 'POST', body }, fourth as never);
    expect(fourth.statusCode).toBe(200);
    expect(settler.calls).toBe(4);
  });

  test('idempotency: the body field works, and the header wins over the body field', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const base = {
      agent: chain.researchAgent,
      action: 'READ_DATA',
      passports: [chain.research, chain.root],
    };
    const first = fakeRes();
    await handler(
      { method: 'POST', headers: { 'idempotency-key': 'hdr-1' }, body: { ...base, idempotencyKey: 'body-1' } },
      first as never,
    );
    expect(settler.calls).toBe(1);
    // Same header, different body key: replayed, because the header wins.
    const replay = fakeRes();
    await handler(
      { method: 'POST', headers: { 'idempotency-key': 'hdr-1' }, body: { ...base, idempotencyKey: 'body-2' } },
      replay as never,
    );
    expect(replay.body).toEqual(first.body);
    expect(settler.calls).toBe(1);
    // Same body key, different header: a new operation, settles again.
    const second = fakeRes();
    await handler(
      { method: 'POST', headers: { 'idempotency-key': 'hdr-2' }, body: { ...base, idempotencyKey: 'body-1' } },
      second as never,
    );
    expect(second.statusCode).toBe(200);
    expect(settler.calls).toBe(2);
    // Body-only key replays too.
    const bodyOnly = fakeRes();
    await handler({ method: 'POST', body: { ...base, idempotencyKey: 'body-9' } }, bodyOnly as never);
    expect(settler.calls).toBe(3);
    const bodyOnlyReplay = fakeRes();
    await handler({ method: 'POST', body: { ...base, idempotencyKey: 'body-9' } }, bodyOnlyReplay as never);
    expect(bodyOnlyReplay.body).toEqual(bodyOnly.body);
    expect(settler.calls).toBe(3);
  });

  test('idempotency: a repeated key replays a DENY without re-verifying', async () => {
    const { client, chain, verifyCalls } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const body = {
      agent: chain.priceAgent,
      action: 'READ_DATA',
      passports: [chain.price, chain.research, chain.root],
    };
    const first = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'deny-1' }, body }, first as never);
    expect((first.body as { decision: string }).decision).toBe('DENY');
    const callsAfterFirst = verifyCalls();
    const second = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'deny-1' }, body }, second as never);
    expect(second.body).toEqual(first.body);
    expect(verifyCalls()).toBe(callsAfterFirst);
    expect(settler.calls).toBe(0);
  });

  test('idempotency: the same key with different request contents answers 409 IDEMPOTENCY_KEY_CONFLICT', async () => {
    const { client, chain, verifyCalls } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const base = {
      agent: chain.researchAgent,
      action: 'READ_DATA',
      passports: [chain.research, chain.root],
    };
    // First use of the key settles.
    const first = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'shared-1' }, body: base }, first as never);
    expect(first.statusCode).toBe(200);
    expect(settler.calls).toBe(1);
    const callsAfterFirst = verifyCalls();

    // Same key, different action: conflict, no second settle, no re-verify.
    const otherAction = fakeRes();
    await handler(
      { method: 'POST', headers: { 'idempotency-key': 'shared-1' }, body: { ...base, action: 'MAKE_PURCHASE' } },
      otherAction as never,
    );
    expect(otherAction.statusCode).toBe(409);
    expect((otherAction.body as { error: string }).error).toBe('IDEMPOTENCY_KEY_CONFLICT');
    expect(settler.calls).toBe(1);
    expect(verifyCalls()).toBe(callsAfterFirst);

    // Same key, different agent: conflict.
    const otherAgent = fakeRes();
    await handler(
      {
        method: 'POST',
        headers: { 'idempotency-key': 'shared-1' },
        body: { agent: chain.priceAgent, action: 'READ_DATA', passports: [chain.price, chain.research, chain.root] },
      },
      otherAgent as never,
    );
    expect(otherAgent.statusCode).toBe(409);
    expect(settler.calls).toBe(1);

    // Same key, different dataset: conflict.
    const otherDataset = fakeRes();
    await handler(
      { method: 'POST', headers: { 'idempotency-key': 'shared-1' }, body: { ...base, datasetId: 'market-overview' } },
      otherDataset as never,
    );
    expect(otherDataset.statusCode).toBe(409);
    expect(settler.calls).toBe(1);

    // The original record is untouched: the same request still replays.
    const replay = fakeRes();
    await handler({ method: 'POST', headers: { 'idempotency-key': 'shared-1' }, body: base }, replay as never);
    expect(replay.statusCode).toBe(200);
    expect(replay.body).toEqual(first.body);
    expect(settler.calls).toBe(1);
    expect(verifyCalls()).toBe(callsAfterFirst);
  });

  test('payer cap reached: 429 SPEND_CAP_REACHED and no payment', async () => {
    // Default payer cap is 15 CCD; 14.5 spent today + 1 CCD payment exceeds it.
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const seen: string[] = [];
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: async (address: string) => {
        seen.push(address);
        return { spentMicroCcd: 14_500_000n, pageFullToday: false };
      },
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect(settler.calls).toBe(0);
    expect(seen).toContain(PAYER);
  });

  test('payer cap boundary: spent plus the payment exactly at the cap is allowed', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(14_000_000n),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('ALLOW');
    expect(settler.calls).toBe(1);
  });

  test('payer cap from env: a lower configured cap is honoured', async () => {
    process.env.ROOTLINE_MERCHANT_DAILY_CAP_CCD = '2';
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(1_500_000n),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect((res.body as { capCcd: number }).capCcd).toBe(2);
    expect(settler.calls).toBe(0);
  });

  test('facilitator cap reached: 429 SPEND_CAP_REACHED and no payment', async () => {
    // Default facilitator cap is 25 CCD; 20 spent today + ~6 CCD estimated
    // settle gas exceeds it, even though the payer is far under its cap.
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const seen: string[] = [];
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: async (address: string) => {
        seen.push(address);
        return {
          spentMicroCcd: address === FACILITATOR ? 20_000_000n : 0n,
          pageFullToday: false,
        };
      },
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect(settler.calls).toBe(0);
    expect(seen).toContain(PAYER);
    expect(seen).toContain(FACILITATOR);
  });

  test('facilitator cap from env is honoured', async () => {
    process.env.ROOTLINE_FACILITATOR_DAILY_CAP_CCD = '10';
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend({ [FACILITATOR]: 5_000_000n }),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect(settler.calls).toBe(0);
  });

  test('spend read failure: 502 SPEND_READ_FAILED and no payment (fail closed)', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: throwingSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('SPEND_READ_FAILED');
    expect(settler.calls).toBe(0);
  });

  test('a full listing page still in today counts as cap reached: 429 and no payment', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ledger: createSpendLedger(createMemoryKvStore()), 
      client,
      getSettler: () => settler,
      getSpend: mockSpend(0n, true),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect(settler.calls).toBe(0);
  });
});

describe('checkDailySpendCap', () => {
  test('allows when spent plus upcoming is under the cap', async () => {
    const result = await checkDailySpendCap(
      mockSpend(1_000_000n),
      PAYER,
      15_000_000n,
      1_000_000n,
      'payer',
    );
    expect(result.allowed).toBe(true);
  });

  test('refuses 429 when spent plus upcoming exceeds the cap', async () => {
    const result = await checkDailySpendCap(
      mockSpend(14_500_000n),
      PAYER,
      15_000_000n,
      1_000_000n,
      'payer',
    );
    expect(result.allowed).toBe(false);
    expect(result.status).toBe(429);
    expect((result.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
  });

  test('refuses 502 when the spend read throws', async () => {
    const result = await checkDailySpendCap(
      throwingSpend(),
      PAYER,
      15_000_000n,
      1_000_000n,
      'payer',
    );
    expect(result.allowed).toBe(false);
    expect(result.status).toBe(502);
    expect((result.body as { error: string }).error).toBe('SPEND_READ_FAILED');
  });

  test('a full page still in today refuses 429 even with zero measured spend', async () => {
    const result = await checkDailySpendCap(
      mockSpend(0n, true),
      PAYER,
      15_000_000n,
      1_000_000n,
      'payer',
    );
    expect(result.allowed).toBe(false);
    expect(result.status).toBe(429);
  });
});

describe('createIdempotencyStore', () => {
  test('returns what was recorded, and misses unknown keys', () => {
    const store = createIdempotencyStore();
    expect(store.get('nope')).toBeUndefined();
    store.set('k', { status: 200, body: { decision: 'ALLOW' }, requestHash: 'hash-allow' });
    expect(store.get('k')).toEqual({ status: 200, body: { decision: 'ALLOW' }, requestHash: 'hash-allow' });
  });

  test('entries expire after one hour', () => {
    vi.useFakeTimers();
    try {
      const store = createIdempotencyStore();
      store.set('k', { status: 200, body: { decision: 'ALLOW' }, requestHash: 'hash-allow' });
      vi.advanceTimersByTime(60 * 60 * 1000);
      expect(store.get('k')).toEqual({ status: 200, body: { decision: 'ALLOW' }, requestHash: 'hash-allow' });
      vi.advanceTimersByTime(1);
      expect(store.get('k')).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  test('the 1000-entry cap evicts the oldest entry first', () => {
    const store = createIdempotencyStore();
    for (let i = 0; i < 1000; i += 1) {
      store.set(`k${i}`, { status: 200, body: { n: i }, requestHash: `hash-${i}` });
    }
    expect(store.get('k0')).toEqual({ status: 200, body: { n: 0 }, requestHash: 'hash-0' });
    store.set('k1000', { status: 200, body: { n: 1000 }, requestHash: 'hash-1000' });
    expect(store.get('k0')).toBeUndefined();
    expect(store.get('k1')).toEqual({ status: 200, body: { n: 1 }, requestHash: 'hash-1' });
    expect(store.get('k1000')).toEqual({ status: 200, body: { n: 1000 }, requestHash: 'hash-1000' });
  });
});

describe('paymentConfigFromEnv', () => {
  test('returns null when any value is missing or a seed is malformed', () => {
    expect(paymentConfigFromEnv({}, true)).toBeNull();
    expect(
      paymentConfigFromEnv(
        {
          CCD_PAYER_ADDRESS: PAYER,
          CCD_PAYER_SEED: 'not-hex',
          CCD_FACILITATOR_ADDRESS: '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2',
          CCD_FACILITATOR_PRIVATE_KEY: 'a'.repeat(64),
          DATASET_PAY_TO: PAY_TO,
        },
        true,
      ),
    ).toBeNull();
  });

  test('returns the config when all five values are present and well formed', () => {
    const config = paymentConfigFromEnv(
      {
        CCD_PAYER_ADDRESS: PAYER,
        CCD_PAYER_SEED: 'a'.repeat(64),
        CCD_FACILITATOR_ADDRESS: '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2',
        CCD_FACILITATOR_PRIVATE_KEY: 'b'.repeat(64),
        DATASET_PAY_TO: PAY_TO,
      },
      true,
    );
    expect(config).not.toBeNull();
    expect(config?.payTo).toBe(PAY_TO);
    expect(config?.payerAddress).toBe(PAYER);
  });
});

describe('merchant-pay request limits', () => {
  test('a passport chain longer than 4 answers 400 and never pays', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({
      ledger: createSpendLedger(createMemoryKvStore()),
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          datasetId: 'price-history',
          passports: [chain.research, chain.research, chain.research, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_INPUT');
    expect(settler.calls).toBe(0);
  });

  test('an action name longer than 64 characters answers 400 and never pays', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({
      ledger: createSpendLedger(createMemoryKvStore()),
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'A'.repeat(65),
          datasetId: 'price-history',
          passports: [chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_INPUT');
    expect(settler.calls).toBe(0);
  });

  test('a body over 256KB answers 413 and never pays', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({
      ledger: createSpendLedger(createMemoryKvStore()),
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: freshStore(),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.researchAgent,
          action: 'READ_DATA',
          datasetId: 'price-history',
          passports: [chain.research, chain.root],
          padding: 'x'.repeat(300 * 1024),
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(413);
    expect((res.body as { error: string }).error).toBe('REQUEST_TOO_LARGE');
    expect(settler.calls).toBe(0);
  });
});
