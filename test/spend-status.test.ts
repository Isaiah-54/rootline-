/**
 * Spend status endpoint tests. No live chain, no network: the spend
 * and balance readers are injected, so no test touches the wallet
 * proxy. The real read is proven separately by a live script against
 * testnet.
 *
 * What is covered:
 * - GET returns the caps, today's spend, both balances and
 *   canRunMerchantA true when the budget leaves room for one run.
 * - Facilitator cap reached answers canRunMerchantA false with the
 *   facilitator reason; payer cap reached answers false with the
 *   payer reason.
 * - Kill switch answers canRunMerchantA false with the kill switch
 *   reason and merchantDisabled true.
 * - A balance too low for one run answers false with the balance
 *   reason.
 * - A full transaction listing still inside today answers false
 *   with the unmeasured reason, never a guessed budget.
 * - A spend or balance read failure answers 502, never a stale
 *   budget.
 * - Missing account addresses answer 502 PAYMENT_NOT_CONFIGURED.
 * - Non GET methods answer 405.
 * - microCcdToCcdString formats whole and fractional amounts.
 */
import { describe, test, expect } from 'vitest';
import {
  createSpendStatusHandler,
  microCcdToCcdString,
} from '../api/spend-status.js';
import { createMemoryKvStore, createSpendLedger } from '../src/spend-ledger/store.js';

const PAYER = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';
const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';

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

function baseEnv(): NodeJS.ProcessEnv {
  return {
    CCD_FACILITATOR_ADDRESS: FACILITATOR,
    CCD_PAYER_ADDRESS: PAYER,
  };
}

describe('microCcdToCcdString', () => {
  test('formats whole and fractional amounts', () => {
    expect(microCcdToCcdString(0n)).toBe('0');
    expect(microCcdToCcdString(1_000_000n)).toBe('1');
    expect(microCcdToCcdString(25_000_000n)).toBe('25');
    expect(microCcdToCcdString(5_218_732n)).toBe('5.218732');
    expect(microCcdToCcdString(1_062_971_886n)).toBe('1062.971886');
    expect(microCcdToCcdString(1_500_000n)).toBe('1.5');
  });
});

describe('createSpendStatusHandler', () => {
  test('GET returns caps, spend, balances and can run true', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async (address: string) =>
        address === FACILITATOR
          ? { spentMicroCcd: 5_218_732n, pageFullToday: false }
          : { spentMicroCcd: 1_000_000n, pageFullToday: false },
      getBalance: async (address: string) =>
        address === FACILITATOR ? 1_062_971_886n : 97_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(200);
    const body = res.body as any;
    expect(body.service).toBe('rootline-spend-status');
    expect(body.status).toBe('ok');
    expect(body.merchantDisabled).toBe(false);
    expect(body.facilitator.address).toBe(FACILITATOR);
    expect(body.facilitator.spentTodayCcd).toBe('5.218732');
    expect(body.facilitator.capCcd).toBe('25');
    expect(body.facilitator.remainingCcd).toBe('19.781268');
    expect(body.facilitator.balanceCcd).toBe('1062.971886');
    expect(body.payer.spentTodayCcd).toBe('1');
    expect(body.payer.capCcd).toBe('15');
    expect(body.payer.remainingCcd).toBe('14');
    expect(body.payer.balanceCcd).toBe('97');
    expect(body.runCostCcd).toEqual({ payer: '1', facilitatorGasEstimate: '6' });
    expect(body.canRunMerchantA).toBe(true);
    expect(body.unavailableReason).toBeNull();
  });

  test('facilitator cap reached answers can run false with the facilitator reason', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async (address: string) =>
        address === FACILITATOR
          ? { spentMicroCcd: 20_000_000n, pageFullToday: false }
          : { spentMicroCcd: 0n, pageFullToday: false },
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(200);
    const body = res.body as any;
    expect(body.canRunMerchantA).toBe(false);
    expect(body.unavailableReason).toContain('facilitator daily cap');
    expect(body.facilitator.remainingCcd).toBe('5');
  });

  test('payer cap reached answers can run false with the payer reason', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async (address: string) =>
        address === FACILITATOR
          ? { spentMicroCcd: 0n, pageFullToday: false }
          : { spentMicroCcd: 15_000_000n, pageFullToday: false },
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    const body = res.body as any;
    expect(body.canRunMerchantA).toBe(false);
    expect(body.unavailableReason).toContain('payer daily cap');
  });

  test('kill switch answers can run false and merchantDisabled true', async () => {
    const handler = createSpendStatusHandler({
      env: { ...baseEnv(), ROOTLINE_MERCHANT_DISABLED: '1' },
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    const body = res.body as any;
    expect(body.merchantDisabled).toBe(true);
    expect(body.canRunMerchantA).toBe(false);
    expect(body.unavailableReason).toContain('kill switch');
  });

  test('a balance too low for one run answers can run false with the balance reason', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async (address: string) =>
        address === FACILITATOR ? 5_000_000n : 97_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    const body = res.body as any;
    expect(body.canRunMerchantA).toBe(false);
    expect(body.unavailableReason).toContain('facilitator balance');
  });

  test('a full listing still inside today answers false, never a guessed budget', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async (address: string) =>
        address === FACILITATOR
          ? { spentMicroCcd: 0n, pageFullToday: true }
          : { spentMicroCcd: 0n, pageFullToday: false },
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    const body = res.body as any;
    expect(body.canRunMerchantA).toBe(false);
    expect(body.unavailableReason).toContain('cannot be measured');
  });

  test('a spend read failure answers 502, never a stale budget', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async () => {
        throw new Error('proxy down');
      },
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(502);
    expect((res.body as any).error).toBe('SPEND_STATUS_UNAVAILABLE');
  });

  test('a balance read failure answers 502, never a stale budget', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async () => {
        throw new Error('proxy down');
      },
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(502);
    expect((res.body as any).error).toBe('SPEND_STATUS_UNAVAILABLE');
  });

  test('missing account addresses answer 502', async () => {
    const handler = createSpendStatusHandler({
      env: {},
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(502);
    expect((res.body as any).error).toBe('PAYMENT_NOT_CONFIGURED');
  });

  test('a non GET method answers 405', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'POST' }, res);
    expect(res.statusCode).toBe(405);
    expect((res.body as any).error).toBe('METHOD_NOT_ALLOWED');
  });

  test('the ledger section returns per-agent settled and reserved spend with the token id', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    // Token 1703 in the registry wire form is the little-endian hex of 1703.
    const agentKey = '12802,0,a706000000000000';
    await ledger.recordSettled({
      agent: agentKey,
      amountMicroCcd: 1_000_000n,
      txHash: 'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910',
      timestamp: '2026-12-04T10:00:00.000Z',
      datasetId: 'price-history',
      source: 'merchant-pay',
    });
    await ledger.reserve(agentKey, 2_000_000n, null);
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      ledger,
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(200);
    const body = res.body as any;
    expect(body.ledger.available).toBe(true);
    expect(body.ledger.perAgent).toHaveLength(1);
    expect(body.ledger.perAgent[0].agent).toBe(agentKey);
    expect(body.ledger.perAgent[0].tokenId).toBe('1703');
    expect(body.ledger.perAgent[0].settledCcd).toBe('1');
    expect(body.ledger.perAgent[0].reservedCcd).toBe('2');
    expect(body.ledger.perAgent[0].entries).toHaveLength(1);
    expect(body.ledger.perAgent[0].entries[0].txHash).toBe(
      'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910',
    );
  });

  test('no ledger configured marks the ledger section unavailable and still returns the budget', async () => {
    const handler = createSpendStatusHandler({
      env: baseEnv(),
      ledger: null,
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    expect(res.statusCode).toBe(200);
    const body = res.body as any;
    expect(body.ledger).toEqual({ available: false, perAgent: [] });
    expect(body.canRunMerchantA).toBe(true);
  });

  test('user facing strings carry no hyphens or dashes', async () => {
    const handler = createSpendStatusHandler({
      env: { ...baseEnv(), ROOTLINE_MERCHANT_DISABLED: '1' },
      getSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
      getBalance: async () => 1_000_000_000n,
    });
    const res = fakeRes();
    await handler({ method: 'GET' }, res);
    const body = res.body as any;
    expect(body.unavailableReason).not.toContain('-');
    expect(body.unavailableReason).not.toContain('–');
    expect(body.unavailableReason).not.toContain('—');
  });
});
