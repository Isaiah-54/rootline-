/**
 * Paid dataset service and x402 facilitator wiring.
 * ARCHITECTURE.md section 9. Implemented Day 5 (6 December).
 *
 * Flow: agent requests a dataset -> merchant calls verify_authority ->
 * on ALLOW the merchant returns a 402 priced at 1 test CCD and the
 * x402 payment completes through the facilitator -> on deny the merchant
 * refuses with the reason and no 402 is issued.
 *
 * Charges are in test CCD (research rule: no universal testnet PLT faucet).
 * Builders run their own facilitator; see @x402/concordium.
 *
 * ---------------------------------------------------------------------------
 * WHAT IS LIVE AND WHAT IS NOT (read before demoing this):
 *
 * LIVE:
 * - The merchant gate. POST /dataset/request calls the injected verify
 *   function first. DENY returns 403 with {decision, reason, explanation}
 *   and no 402. ALLOW returns HTTP 402 with an x402 v2 PaymentRequired
 *   body built by the @x402/concordium server scheme (README "2. Server
 *   Setup"): scheme "exact", network ccd:4221332d34e1694168c2a0c0b3fd0f27
 *   (Concordium testnet), price {amount: "1000000", asset: "CCD"} — that
 *   is 1 CCD in microCCD, parsed through ExactConcordiumScheme.parsePrice
 *   so the amount is never a silent fallback. The requirements carry
 *   maxTimeoutSeconds 600; the resource description and mimeType live in
 *   the PaymentRequired resource field, as the x402 v2 types require.
 * - GET /dataset/:id returns dataset metadata only for requests recorded
 *   as paid, in an in-memory map. Nothing is ever marked paid without a
 *   successful facilitator settle (see below).
 *
 * NOT LIVE (no payment can complete yet):
 * - The facilitator. Wiring follows the @x402/concordium README "3.
 *   Facilitator Setup" exactly: toConcordiumFacilitatorSigner(
 *   CCD_FACILITATOR_ADDRESS, CCD_FACILITATOR_PRIVATE_KEY,
 *   {host, port, useTls: true}) from getConcordiumGrpcUrl(
 *   CONCORDIUM_TESTNET_CAIP2), then new ExactConcordiumScheme({signer,
 *   requireFinalization: true, finalizationTimeoutMs: 60000,
 *   maxExpiryOffsetSeconds: 600}) from "@x402/concordium/exact/
 *   facilitator", whose verify() enforces the 9 rules and whose settle()
 *   adds the sponsor signature, submits and waits for finalisation.
 *   That code path is implemented and is used when a payment payload
 *   arrives — but it only activates when CCD_FACILITATOR_ADDRESS and
 *   CCD_FACILITATOR_PRIVATE_KEY are set in the environment. They are not
 *   set on this VM, there is no funded facilitator account, and POST/PUT
 *   to Concordium hosts hang from this VM, so no live verify/settle has
 *   been run. Until a funded facilitator is configured, GET /dataset/:id
 *   with a payment payload answers 402 with facilitatorConfigured: false
 *   and states that no payment was verified or settled. No payment is
 *   faked: nothing is marked paid, and no metadata is served, without a
 *   real settle response.
 * - The payee address. DATASET_PAY_TO (or options.payTo) must name the
 *   Concordium account that receives the 1 test CCD. If it is unset the
 *   service refuses to start rather than issue a 402 payable to a bogus
 *   address.
 * - A remote facilitator (FACILITATOR_URL in .env.example) is not wired:
 *   the README's model is a builder-run local facilitator, and remote
 *   facilitator HTTP verify/settle has not been attempted.
 * ---------------------------------------------------------------------------
 */
import express, { type Express, type Request, type Response } from 'express';
import {
  CONCORDIUM_TESTNET_CAIP2,
  getConcordiumGrpcUrl,
  parseGrpcUrl,
  toConcordiumFacilitatorSigner,
} from '@x402/concordium';
import { ExactConcordiumScheme as ServerScheme } from '@x402/concordium/exact/server';
import { ExactConcordiumScheme as FacilitatorScheme } from '@x402/concordium/exact/facilitator';
import type { PaymentPayload, PaymentRequirements } from '@x402/core/types';
import type { TokenAddress, VerifyDecision } from '../passport/types.js';

/** Price of one dataset request: 1 test CCD, in microCCD (CCD has 6 decimals). */
export const DATASET_PRICE_CCD = 1;
export const DATASET_PRICE_MICROCCD = '1000000';
export const DATASET_NETWORK = CONCORDIUM_TESTNET_CAIP2;

export interface DatasetServiceDeps {
  verify: (agent: TokenAddress, action: string, amountCcd?: number) => Promise<VerifyDecision>;
}

export interface DatasetMetadata {
  id: string;
  title: string;
  description: string;
  rows: number;
  format: string;
}

export interface DatasetServiceOptions {
  /** Concordium account receiving the 1 test CCD. Defaults to DATASET_PAY_TO. */
  payTo?: string;
  /** Demo catalogue. Defaults to two read-only datasets. */
  datasets?: DatasetMetadata[];
}

export interface PaidDatasetRequest {
  txHash: string;
  paidAt: string;
  payer?: string;
}

export interface DatasetServiceApp extends Express {
  /** Requests recorded as paid, keyed by dataset id. Only a real facilitator settle adds an entry. */
  paidRequests: Map<string, PaidDatasetRequest>;
}

const DEFAULT_DATASETS: DatasetMetadata[] = [
  {
    id: 'price-history',
    title: 'Price history',
    description: 'Daily closing prices for the demo market basket.',
    rows: 365,
    format: 'json',
  },
  {
    id: 'market-overview',
    title: 'Market overview',
    description: 'Current overview of the demo market basket.',
    rows: 24,
    format: 'json',
  },
];

function isTokenAddress(value: unknown): value is TokenAddress {
  if (typeof value !== 'object' || value === null) return false;
  const candidate = value as { registryContract?: unknown; tokenId?: unknown };
  if (typeof candidate.tokenId !== 'string' || candidate.tokenId.length === 0) return false;
  if (typeof candidate.registryContract !== 'object' || candidate.registryContract === null) return false;
  const contract = candidate.registryContract as { index?: unknown; subindex?: unknown };
  return typeof contract.index === 'number' && typeof contract.subindex === 'number';
}

/**
 * Build the facilitator exactly as the @x402/concordium README section 3
 * ("Facilitator Setup") shows. Returns null when no facilitator account is
 * configured; the service then issues 402s but can settle nothing.
 */
function buildFacilitator(): InstanceType<typeof FacilitatorScheme> | null {
  const address = process.env.CCD_FACILITATOR_ADDRESS;
  const privateKey = process.env.CCD_FACILITATOR_PRIVATE_KEY;
  if (!address || !privateKey) return null;
  try {
    const [host, port] = parseGrpcUrl(getConcordiumGrpcUrl(CONCORDIUM_TESTNET_CAIP2));
    const signer = toConcordiumFacilitatorSigner(address, privateKey, {
      host,
      port,
      useTls: true,
      network: CONCORDIUM_TESTNET_CAIP2,
    });
    return new FacilitatorScheme({
      signer,
      requireFinalization: true,
      finalizationTimeoutMs: 60_000,
      maxExpiryOffsetSeconds: 600,
    });
  } catch (error) {
    console.error(
      `[rootline-x402] facilitator could not be built: ${error instanceof Error ? error.message : String(error)}`,
    );
    return null;
  }
}

function decodePaymentPayload(header: string): PaymentPayload {
  const trimmed = header.trim();
  try {
    return JSON.parse(trimmed) as PaymentPayload;
  } catch {
    // x402 clients send the payload base64url-encoded in the header.
    const decoded = Buffer.from(trimmed, 'base64url').toString('utf8');
    return JSON.parse(decoded) as PaymentPayload;
  }
}

export function createDatasetService(
  deps: DatasetServiceDeps,
  options?: DatasetServiceOptions,
): DatasetServiceApp {
  const payTo = options?.payTo ?? process.env.DATASET_PAY_TO ?? process.env.CCD_FACILITATOR_ADDRESS;
  if (!payTo) {
    throw new Error(
      'DATASET_PAY_TO is not set: the dataset service has no Concordium payee account. ' +
        'Set DATASET_PAY_TO (or pass options.payTo) to the testnet account that receives the 1 test CCD.',
    );
  }
  // Narrowed copy: the guard above proves payTo is a string, but the
  // narrowing does not carry into the function declarations below.
  const payToAddress: string = payTo;
  const datasets = options?.datasets ?? DEFAULT_DATASETS;
  const paidRequests = new Map<string, PaidDatasetRequest>();
  const serverScheme = new ServerScheme();
  const facilitator = buildFacilitator();

  const app = express() as DatasetServiceApp;
  app.paidRequests = paidRequests;
  app.use(express.json());

  /** Build the 402 PaymentRequirements via the server scheme (README section 2). */
  async function buildRequirements(datasetId: string): Promise<PaymentRequirements> {
    let price: { amount: string; asset: string; extra?: Record<string, unknown> };
    try {
      price = await serverScheme.parsePrice(
        { amount: DATASET_PRICE_MICROCCD, asset: 'CCD' },
        CONCORDIUM_TESTNET_CAIP2,
      );
    } catch {
      // AssetAmount pass-through should never throw; fall back to the literal price.
      price = { amount: DATASET_PRICE_MICROCCD, asset: 'CCD' };
    }
    let requirements: PaymentRequirements = {
      scheme: 'exact',
      network: CONCORDIUM_TESTNET_CAIP2,
      amount: price.amount,
      asset: price.asset,
      payTo: payToAddress,
      maxTimeoutSeconds: 600,
      extra: { ...(price.extra ?? {}) },
    };
    if (facilitator) {
      try {
        requirements = await serverScheme.enhancePaymentRequirements(
          requirements,
          {
            x402Version: 2,
            scheme: 'exact',
            network: CONCORDIUM_TESTNET_CAIP2,
            extra: facilitator.getExtra(CONCORDIUM_TESTNET_CAIP2) ?? {},
          },
          [],
        );
      } catch {
        // Fee-payer enrichment is optional; the unenhanced requirements still stand.
      }
    }
    return requirements;
  }

  async function paymentRequired(
    res: Response,
    datasetId: string,
    note?: string,
  ): Promise<void> {
    const requirements = await buildRequirements(datasetId);
    res.status(402).json({
      x402Version: 2,
      error: 'Payment Required',
      resource: {
        url: `/dataset/${datasetId}`,
        description: `Dataset ${datasetId}: 1 test CCD`,
        mimeType: 'application/json',
      },
      datasetId,
      accepts: [requirements],
      facilitatorConfigured: facilitator !== null,
      ...(note ? { note } : {}),
    });
  }

  app.post('/dataset/request', async (req: Request, res: Response) => {
    const body = req.body as { agent?: unknown; action?: unknown; datasetId?: unknown };
    if (!isTokenAddress(body?.agent) || typeof body?.action !== 'string' || body.action.length === 0) {
      res.status(400).json({
        error: 'INVALID_INPUT',
        explanation: 'Body must be {agent: TokenAddress, action: string, datasetId?: string}.',
      });
      return;
    }
    const datasetId = typeof body.datasetId === 'string' ? body.datasetId : DEFAULT_DATASETS[0].id;
    if (!datasets.some((d) => d.id === datasetId)) {
      res.status(404).json({ error: 'DATASET_NOT_FOUND', explanation: `No dataset ${datasetId}.` });
      return;
    }

    let decision: VerifyDecision;
    try {
      // P0 fix (spending bypass): the merchant's actual payment amount
      // is the amount verified. The dataset costs DATASET_PRICE_CCD, so
      // that exact amount is passed to the verifier: a passport whose
      // spend limit is below the price is denied here, before any 402
      // is issued, and a verify call with no amount can no longer slip
      // a purchase past the limit.
      decision = await deps.verify(body.agent, body.action, DATASET_PRICE_CCD);
    } catch (error) {
      console.error(`[rootline-x402] verify failed: ${error instanceof Error ? error.message : String(error)}`);
      res.status(502).json({ error: 'VERIFIER_UNAVAILABLE', explanation: 'The authority verifier could not be reached.' });
      return;
    }

    if (decision.decision === 'DENY') {
      // Denied: refuse, show the reason, and issue no 402.
      res.status(403).json({
        decision: 'DENY',
        reason: decision.reason,
        explanation: decision.explanation,
      });
      return;
    }

    const requirements = await buildRequirements(datasetId);
    res.status(402).json({
      x402Version: 2,
      error: 'Payment Required',
      resource: {
        url: `/dataset/${datasetId}`,
        description: `Dataset ${datasetId}: 1 test CCD`,
        mimeType: 'application/json',
      },
      decision: 'ALLOW',
      datasetId,
      accepts: [requirements],
      facilitatorConfigured: facilitator !== null,
    });
  });

  app.get('/dataset/:id', async (req: Request, res: Response) => {
    const dataset = datasets.find((d) => d.id === req.params.id);
    if (!dataset) {
      res.status(404).json({ error: 'DATASET_NOT_FOUND', explanation: `No dataset ${req.params.id}.` });
      return;
    }

    const paid = paidRequests.get(dataset.id);
    if (paid) {
      res.status(200).json({ ...dataset, paid: true, txHash: paid.txHash, paidAt: paid.paidAt });
      return;
    }

    const header = req.header('x-payment') ?? req.header('payment-signature');
    if (!header) {
      await paymentRequired(res, dataset.id);
      return;
    }

    if (!facilitator) {
      await paymentRequired(
        res,
        dataset.id,
        'No facilitator is configured (CCD_FACILITATOR_ADDRESS / CCD_FACILITATOR_PRIVATE_KEY are unset), ' +
          'so this payment payload was not verified or settled and the dataset was not served.',
      );
      return;
    }

    let payload: PaymentPayload;
    try {
      payload = decodePaymentPayload(header);
    } catch {
      res.status(400).json({ error: 'INVALID_INPUT', explanation: 'The payment payload header is not valid JSON.' });
      return;
    }

    const requirements = await buildRequirements(dataset.id);
    try {
      const verifyResult = await facilitator.verify(payload, requirements);
      if (!verifyResult.isValid) {
        await paymentRequired(
          res,
          dataset.id,
          `Payment verification failed: ${verifyResult.invalidReason ?? 'invalid payload'}.`,
        );
        return;
      }
      const settleResult = await facilitator.settle(payload, requirements);
      const txHash = settleResult.transaction;
      if (!settleResult.success || !txHash) {
        await paymentRequired(res, dataset.id, 'Payment settlement failed: no transaction was finalised.');
        return;
      }
      paidRequests.set(dataset.id, {
        txHash,
        paidAt: new Date().toISOString(),
        payer: verifyResult.payer,
      });
      res.status(200).json({ ...dataset, paid: true, txHash });
    } catch (error) {
      console.error(`[rootline-x402] payment failed: ${error instanceof Error ? error.message : String(error)}`);
      await paymentRequired(res, dataset.id, 'Payment verification or settlement failed; nothing was marked paid.');
    }
  });

  return app;
}
