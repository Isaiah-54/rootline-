/**
 * Merchant-pay ledger integration: the ALLOW path reserves against the
 * agent's remaining budget, records the settled payment by txHash, and
 * fails closed when the ledger is missing or down. No live chain, no
 * network, no real keys: the registry client is a stub (same pattern
 * as test/merchant-pay.test.ts) and the settler is a mock.
 *
 * What is covered:
 * - ALLOW records a settled ledger entry (agent key, 1 CCD, the
 *   settler's txHash) exactly once.
 * - A second ALLOW past the passport limit denies SPEND_LIMIT_EXCEEDED
 *   and never settles: the ledger, not just the single-call limit,
 *   binds cumulative spend.
 * - No ledger configured (ledger: null) answers 503
 *   LEDGER_NOT_CONFIGURED and never settles.
 * - A store failure answers 502 LEDGER_UNAVAILABLE and never settles.
 * - A settler failure answers 502 PAYMENT_FAILED and releases the
 *   reservation, so the budget frees.
 * - An idempotent replay settles once and records once.
 */
import { describe, test, expect } from 'vitest';
import type { PaymentRequirements } from '@x402/core/types';
import {
  createIdempotencyStore,
  createMerchantPayHandler,
  type MerchantPaymentSettler,
} from '../../api/merchant-pay.js';
import {
  createMemoryKvStore,
  createSpendLedger,
  type KvStore,
  type SpendLedger,
} from '../../src/spend-ledger/store.js';
import { makeChain, hex } from '../helpers.js';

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

function mockSpend() {
  return async (_address: string) => ({ spentMicroCcd: 0n, pageFullToday: false });
}

function mockSettler(fail = false): MerchantPaymentSettler & { calls: number } {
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
      if (fail) throw new Error('settlement exploded');
      return { txHash: MOCK_TX, payer: PAYER };
    },
  };
  return settler;
}

function agentKey(chain: ReturnType<typeof makeChain>): string {
  return `12802,0,${chain.researchAgent.tokenId}`;
}

function payBody(chain: ReturnType<typeof makeChain>) {
  return {
    agent: chain.researchAgent,
    action: 'READ_DATA',
    passports: [chain.research, chain.root],
  };
}

describe('merchant-pay ledger', () => {
  test('ALLOW records a settled ledger entry exactly once', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const ledger = createSpendLedger(createMemoryKvStore());
    const handler = createMerchantPayHandler({
      ledger,
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: payBody(chain) }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('ALLOW');
    expect(settler.calls).toBe(1);
    const key = agentKey(chain);
    expect(await ledger.settledMicroCcd(key)).toBe(1_000_000n);
    const entries = await ledger.listSettled(key);
    expect(entries).toHaveLength(1);
    expect(entries[0]!.txHash).toBe(MOCK_TX);
    expect(entries[0]!.amountMicroCcd).toBe(1_000_000n);
    expect(entries[0]!.source).toBe('merchant-pay');
    expect(await ledger.reservedMicroCcd(key)).toBe(0n);
  });

  test('cumulative spend past the passport limit denies and never settles', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const ledger = createSpendLedger(createMemoryKvStore());
    const key = agentKey(chain);
    // The research passport caps spend at 50 CCD. Pre-record 49 CCD of
    // settled spend: one more 1 CCD payment fits, the next does not.
    for (let i = 0; i < 49; i++) {
      await ledger.recordSettled({
        agent: key,
        amountMicroCcd: 1_000_000n,
        txHash: `backfill-tx-${i}`,
        timestamp: '2026-12-04T10:00:00.000Z',
        source: 'merchant-pay',
      });
    }
    const handler = createMerchantPayHandler({
      ledger,
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: createIdempotencyStore(),
    });
    const first = fakeRes();
    await handler({ method: 'POST', body: payBody(chain) }, first as never);
    expect(first.statusCode).toBe(200);
    expect((first.body as { decision: string }).decision).toBe('ALLOW');
    expect(settler.calls).toBe(1);
    expect(await ledger.settledMicroCcd(key)).toBe(50_000_000n);
    const second = fakeRes();
    await handler({ method: 'POST', body: payBody(chain) }, second as never);
    expect(second.statusCode).toBe(200);
    expect((second.body as { decision: string }).decision).toBe('DENY');
    expect((second.body as { reason: string }).reason).toBe('SPEND_LIMIT_EXCEEDED');
    expect(settler.calls).toBe(1);
    expect(await ledger.settledMicroCcd(key)).toBe(50_000_000n);
    expect(await ledger.reservedMicroCcd(key)).toBe(0n);
  });

  test('no ledger configured answers 503 and never settles', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({
      ledger: null,
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: payBody(chain) }, res as never);
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('LEDGER_NOT_CONFIGURED');
    expect(settler.calls).toBe(0);
  });

  test('a store failure answers 502 and never settles', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const failing: KvStore = {
      get: async () => {
        throw new Error('store down');
      },
      set: async () => {
        throw new Error('store down');
      },
      del: async () => {
        throw new Error('store down');
      },
      incrBy: async () => {
        throw new Error('store down');
      },
      keys: async () => {
        throw new Error('store down');
      },
      expire: async () => {
        throw new Error('store down');
      },
    };
    const ledger = createSpendLedger(failing);
    const handler = createMerchantPayHandler({
      ledger,
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: payBody(chain) }, res as never);
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('LEDGER_UNAVAILABLE');
    expect(settler.calls).toBe(0);
  });

  test('a settler failure releases the reservation', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler(true);
    const ledger = createSpendLedger(createMemoryKvStore());
    const handler = createMerchantPayHandler({
      ledger,
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: createIdempotencyStore(),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: payBody(chain) }, res as never);
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('PAYMENT_FAILED');
    expect(settler.calls).toBe(1);
    expect(await ledger.settledMicroCcd(agentKey(chain))).toBe(0n);
    expect(await ledger.reservedMicroCcd(agentKey(chain))).toBe(0n);
  });

  test('an idempotent replay settles once and records once', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const ledger = createSpendLedger(createMemoryKvStore());
    const handler = createMerchantPayHandler({
      ledger,
      client,
      getSettler: () => settler,
      getSpend: mockSpend(),
      idempotencyStore: createIdempotencyStore(),
    });
    const body = { ...payBody(chain), idempotencyKey: 'ledger-replay-key' };
    const first = fakeRes();
    await handler({ method: 'POST', body, headers: {} }, first as never);
    expect(first.statusCode).toBe(200);
    expect((first.body as { decision: string }).decision).toBe('ALLOW');
    const second = fakeRes();
    await handler({ method: 'POST', body, headers: {} }, second as never);
    expect(second.statusCode).toBe(200);
    expect((second.body as { decision: string }).decision).toBe('ALLOW');
    expect(settler.calls).toBe(1);
    expect(await ledger.settledMicroCcd(agentKey(chain))).toBe(1_000_000n);
    expect(await ledger.listSettled(agentKey(chain))).toHaveLength(1);
  });
});
