/**
 * x402 dataset service tests. No live chain, no network: the verify
 * function is a stub returning a canned ALLOW or DENY decision, and the
 * service runs on an ephemeral local port.
 *
 * The facilitator is not configured in these tests (no CCD_FACILITATOR_*
 * env vars), so no payment can settle here — the tests cover the merchant
 * gate itself: deny returns 403 with no 402, allow returns a 402 priced
 * at 1 test CCD.
 */
import express from 'express';
import { describe, test, expect } from 'vitest';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { createDatasetService } from '../src/x402/service.js';
import type { TokenAddress, VerifyDecision } from '../src/passport/types.js';

const AGENT: TokenAddress = {
  registryContract: { index: 12802, subindex: 0 },
  tokenId: '0300000000000000',
};
// The payee address in the README example. Tests only: no payment is ever sent.
const PAY_TO = '4FmiTW2L4RvCsSVTjFAavYvrgnPLGNj43eiwPYmbhNqtAcMbWW';
const TESTNET_CAIP2 = 'ccd:4221332d34e1694168c2a0c0b3fd0f27';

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

async function startService(
  verify: (agent: TokenAddress, action: string, amountCcd?: number) => Promise<VerifyDecision>,
): Promise<{ url: string; close: () => Promise<void> }> {
  const app = express();
  app.use(createDatasetService({ verify }, { payTo: PAY_TO }));
  return new Promise((resolvePromise) => {
    const server: Server = app.listen(0, () => {
      const port = (server.address() as AddressInfo).port;
      resolvePromise({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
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
});
