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
 */
import { describe, test, expect } from 'vitest';
import type { PaymentRequirements } from '@x402/core/types';
import {
  createMerchantPayHandler,
  paymentConfigFromEnv,
  type MerchantPaymentSettler,
} from '../api/merchant-pay.js';
import { makeChain, hex, clone } from './helpers.js';

const PAY_TO = '4FmiTW2L4RvCsSVTjFAavYvrgnPLGNj43eiwPYmbhNqtAcMbWW';
const PAYER = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';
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
  return {
    client: {
      getAgent: async () => ({ owner: owner ?? '3testRootPrincipalAddress', status: 'active' as const }),
      hasAnchor: async () => anchors,
      getRevocation: async () => null,
      getAccountKeys: async () => [hex(c.human.publicKey)],
    },
    chain: c,
  };
}

function mockSettler(): MerchantPaymentSettler & { calls: number } {
  const settler = {
    calls: 0,
    payTo: PAY_TO,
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
    const handler = createMerchantPayHandler({ client, getSettler: () => null });
    const res = fakeRes();
    await handler({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as { service: string }).service).toBe('rootline-merchant-pay');
    expect((res.body as { priceCcd: number }).priceCcd).toBe(1);
  });

  test('POST with a malformed body returns 400, unknown dataset returns 400', async () => {
    const { client, chain } = mockClient();
    const settler = mockSettler();
    const handler = createMerchantPayHandler({ client, getSettler: () => settler });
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
    const handler = createMerchantPayHandler({ client, getSettler: () => settler });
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
    const handler = createMerchantPayHandler({ client, getSettler: () => settler });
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
    const handler = createMerchantPayHandler({ client, getSettler: () => settler });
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
    const handler = createMerchantPayHandler({ client, getSettler: () => null });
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
      buildRequirements: async () => ({}) as PaymentRequirements,
      settle: async () => {
        throw new Error('facilitator unreachable');
      },
    };
    const handler = createMerchantPayHandler({ client, getSettler: () => failing });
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
    const handler = createMerchantPayHandler({
      client: {
        getAgent: async () => {
          throw new Error('node unreachable');
        },
        hasAnchor: async () => true,
        getRevocation: async () => null,
        getAccountKeys: async () => [],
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
    const handler = createMerchantPayHandler({ client, getSettler: () => settler });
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
