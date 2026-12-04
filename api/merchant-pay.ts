/**
 * Live merchant endpoint: POST /api/merchant-pay with
 * {agent, action, datasetId?, passports} (passports leaf first, root last).
 *
 * The merchant gate, on chain, end to end:
 *   1. Verify the chain for real, through the same code path as the
 *      public verifier (api/verify-authority.ts: verifyChainAgainstRegistry
 *      — the same engine plus the same RegistryClient). The amount
 *      verified is the amount actually charged: the dataset costs 1 test
 *      CCD, so amountCcd is 1 here, and a passport whose spend limit is
 *      below the price is denied before any payment.
 *   2. DENY: HTTP 200 with {decision: 'DENY', reason, explanation}. A
 *      DENY is a successful answer, not an error. No payment is made and
 *      no 402 is issued.
 *   3. ALLOW: take a REAL 1 test CCD payment on Concordium testnet via
 *      x402 and return {decision: 'ALLOW', paid: true, txHash, payer,
 *      payTo}. The payment is built as the sponsored demo payer account
 *      with the project's ExactConcordiumScheme client and settled
 *      through the facilitator (FacilitatorScheme verify + settle, which
 *      waits for finalisation) — the exact flow in
 *      scripts/test-x402-live-payment.ts and src/x402/service.ts, run
 *      in process instead of through the localhost dataset service.
 *
 * Keys: the payer seed and the facilitator seed come from Vercel
 * environment variables, never from the repo and never from the browser
 * bundle. CCD_PAYER_ADDRESS, CCD_PAYER_SEED, CCD_FACILITATOR_ADDRESS,
 * CCD_FACILITATOR_PRIVATE_KEY (the 32-byte seed, first 64 hex chars of
 * the stored tweetnacl secret key — the same slicing
 * scripts/run-dataset-service.ts does), DATASET_PAY_TO. When any of
 * them is missing, an ALLOW answers 503 MERCHANT_NOT_CONFIGURED: the
 * merchant refuses rather than pretending a payment happened. A DENY
 * never needs the keys and is answered the same with or without them.
 *
 * Fail closed throughout: malformed input is 400, a registry that cannot
 * be reached is 502, a payment that cannot settle is 502. No decision is
 * ever guessed.
 *
 * Deployment: Vercel picks this file up automatically as a serverless
 * function at /api/merchant-pay, same as api/verify-authority.ts.
 */
import { z } from 'zod';
import { AccountAddress, buildBasicAccountSigner } from '@concordium/web-sdk';
import {
  CONCORDIUM_TESTNET_CAIP2,
  getConcordiumGrpcUrl,
  parseGrpcUrl,
  toConcordiumFacilitatorSigner,
} from '@x402/concordium';
import { ExactConcordiumScheme as ClientScheme } from '@x402/concordium/exact/client';
import { ExactConcordiumScheme as FacilitatorScheme } from '@x402/concordium/exact/facilitator';
import { ExactConcordiumScheme as ServerScheme } from '@x402/concordium/exact/server';
import type { PaymentPayload, PaymentRequirements } from '@x402/core/types';
import { RegistryClient } from '../src/registry/client.js';
import {
  verifyChainAgainstRegistry,
  type PublicVerifierClient,
  type PublicVerifierRequest,
  type PublicVerifierResponse,
} from './verify-authority.js';
import { passportSchema, tokenAddressSchema } from '../src/verifier/mcp.js';
import type { Passport } from '../src/passport/types.js';

/** Price of one dataset request: 1 test CCD, in microCCD (CCD has 6 decimals). */
export const MERCHANT_PRICE_CCD = 1;
export const MERCHANT_PRICE_MICROCCD = '1000000';
export const MERCHANT_NETWORK = CONCORDIUM_TESTNET_CAIP2;
export const MERCHANT_DATASET_ID = 'price-history';
export const MERCHANT_DATASETS = ['price-history', 'market-overview'] as const;

/** What the merchant needs to take a payment. Seeds are 64 hex chars (32 bytes). */
export interface MerchantPaymentConfig {
  payerAddress: string;
  payerSeed: string;
  facilitatorAddress: string;
  facilitatorSeed: string;
  payTo: string;
}

const HEX64 = /^[0-9a-fA-F]{64}$/;

/**
 * Read the payment config from the environment. Returns null when any
 * value is missing or malformed: the merchant is then unconfigured and
 * an ALLOW answers 503 instead of attempting a payment. Logs only the
 * missing NAME, never a value.
 */
export function paymentConfigFromEnv(
  env: NodeJS.ProcessEnv,
  quiet = false,
): MerchantPaymentConfig | null {
  const missing: string[] = [];
  const read = (name: string): string | null => {
    const value = env[name];
    if (typeof value !== 'string' || value.length === 0) {
      missing.push(name);
      return null;
    }
    return value;
  };
  const payerAddress = read('CCD_PAYER_ADDRESS');
  const payerSeed = read('CCD_PAYER_SEED');
  const facilitatorAddress = read('CCD_FACILITATOR_ADDRESS');
  const facilitatorSeed = read('CCD_FACILITATOR_PRIVATE_KEY');
  const payTo = read('DATASET_PAY_TO');
  if (missing.length > 0) {
    if (!quiet) {
      console.error(
        `[rootline-merchant-pay] payment not configured: missing ${missing.join(', ')}`,
      );
    }
    return null;
  }
  if (!HEX64.test(payerSeed!) || !HEX64.test(facilitatorSeed!)) {
    if (!quiet) {
      console.error(
        '[rootline-merchant-pay] payment not configured: CCD_PAYER_SEED or CCD_FACILITATOR_PRIVATE_KEY is not a 64 hex character seed',
      );
    }
    return null;
  }
  return {
    payerAddress: payerAddress!,
    payerSeed: payerSeed!,
    facilitatorAddress: facilitatorAddress!,
    facilitatorSeed: facilitatorSeed!,
    payTo: payTo!,
  };
}

/**
 * The payment step, as one unit: build the 402 requirements for a
 * dataset, then build the payer payload and verify + settle it through
 * the facilitator. The settle waits for finalisation and returns the
 * real finalised transaction hash. Throws when anything in the payment
 * fails; the caller turns that into a 502 and nothing is marked paid.
 */
export interface MerchantPaymentSettler {
  /** Concordium account receiving the 1 test CCD. */
  payTo: string;
  buildRequirements(datasetId: string): Promise<PaymentRequirements>;
  settle(requirements: PaymentRequirements): Promise<{ txHash: string; payer: string }>;
}

export function createPaymentSettler(
  config: MerchantPaymentConfig,
): MerchantPaymentSettler {
  const serverScheme = new ServerScheme();
  const [host, port] = parseGrpcUrl(getConcordiumGrpcUrl(MERCHANT_NETWORK));
  const signer = toConcordiumFacilitatorSigner(config.facilitatorAddress, config.facilitatorSeed, {
    host,
    port,
    useTls: true,
    network: MERCHANT_NETWORK,
  });
  const facilitator = new FacilitatorScheme({
    signer,
    requireFinalization: true,
    finalizationTimeoutMs: 60_000,
    maxExpiryOffsetSeconds: 600,
  });

  async function buildRequirements(datasetId: string): Promise<PaymentRequirements> {
    let price: { amount: string; asset: string; extra?: Record<string, unknown> };
    try {
      price = await serverScheme.parsePrice(
        { amount: MERCHANT_PRICE_MICROCCD, asset: 'CCD' },
        MERCHANT_NETWORK,
      );
    } catch {
      // AssetAmount pass-through should never throw; fall back to the literal price.
      price = { amount: MERCHANT_PRICE_MICROCCD, asset: 'CCD' };
    }
    let requirements: PaymentRequirements = {
      scheme: 'exact',
      network: MERCHANT_NETWORK,
      amount: price.amount,
      asset: price.asset,
      payTo: config.payTo,
      maxTimeoutSeconds: 600,
      extra: { ...(price.extra ?? {}) },
    };
    try {
      requirements = await serverScheme.enhancePaymentRequirements(
        requirements,
        {
          x402Version: 2,
          scheme: 'exact',
          network: MERCHANT_NETWORK,
          extra: facilitator.getExtra(MERCHANT_NETWORK) ?? {},
        },
        [],
      );
    } catch {
      // Fee-payer enrichment is optional; the unenhanced requirements still stand.
    }
    return requirements;
  }

  async function settle(
    requirements: PaymentRequirements,
  ): Promise<{ txHash: string; payer: string }> {
    // Build the payment payload as the payer, exactly as
    // scripts/test-x402-live-payment.ts does: the ExactConcordiumScheme
    // client signs with the payer key (buildBasicAccountSigner takes the
    // 32-byte seed).
    const client = new ClientScheme({
      accountAddress: AccountAddress.fromBase58(config.payerAddress),
      signer: buildBasicAccountSigner(config.payerSeed),
    });
    const { x402Version, payload } = await client.createPaymentPayload(2, requirements);
    const paymentPayload = {
      x402Version,
      accepted: requirements,
      payload,
    } as PaymentPayload;
    const verifyResult = await facilitator.verify(paymentPayload, requirements);
    if (!verifyResult.isValid) {
      throw new Error(
        `Payment verification failed: ${verifyResult.invalidReason ?? 'invalid payload'}`,
      );
    }
    const settleResult = await facilitator.settle(paymentPayload, requirements);
    if (!settleResult.success || !settleResult.transaction) {
      throw new Error('Payment settlement failed: no transaction was finalised.');
    }
    return {
      txHash: settleResult.transaction,
      payer: verifyResult.payer ?? config.payerAddress,
    };
  }

  return { payTo: config.payTo, buildRequirements, settle };
}

const merchantPayBody = z.object({
  agent: tokenAddressSchema,
  action: z.string().min(1),
  datasetId: z.string().optional(),
  passports: z.array(passportSchema).min(1),
});

export interface MerchantPayDeps {
  client: PublicVerifierClient;
  /**
   * Payment settler factory, or null when the merchant is not
   * configured. Defaults to the environment based settler, built lazily
   * on the ALLOW path so a missing config never breaks a DENY.
   */
  getSettler?: () => MerchantPaymentSettler | null;
}

export function createMerchantPayHandler(
  deps: MerchantPayDeps,
): (req: PublicVerifierRequest, res: PublicVerifierResponse) => Promise<void> {
  const getSettler =
    deps.getSettler ??
    ((): MerchantPaymentSettler | null => {
      const config = paymentConfigFromEnv(process.env);
      if (!config) return null;
      try {
        return createPaymentSettler(config);
      } catch (error) {
        console.error(
          `[rootline-merchant-pay] payment settler could not be built: ${error instanceof Error ? error.message : String(error)}`,
        );
        return null;
      }
    });
  return async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    if (req.method === 'GET') {
      res.status(200).json({
        service: 'rootline-merchant-pay',
        status: 'ok',
        network: 'concordium-testnet',
        registryContract: { index: 12802, subindex: 0 },
        dataset: MERCHANT_DATASET_ID,
        priceCcd: MERCHANT_PRICE_CCD,
        paymentConfigured: paymentConfigFromEnv(process.env, true) !== null,
        pay: 'POST /api/merchant-pay with {agent, action, datasetId?, passports} (passports leaf first, root last). ALLOW takes a real 1 test CCD payment on testnet and returns its finalised transaction hash. DENY takes no payment.',
      });
      return;
    }

    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST to pay for a dataset.' });
      return;
    }

    const parsed = merchantPayBody.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'INVALID_INPUT',
        explanation: 'Request body failed validation.',
        issues: parsed.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      });
      return;
    }

    const { agent, action, datasetId, passports } = parsed.data;
    const dataset = datasetId ?? MERCHANT_DATASET_ID;
    if (!(MERCHANT_DATASETS as readonly string[]).includes(dataset)) {
      res.status(400).json({
        error: 'DATASET_NOT_FOUND',
        explanation: `No dataset ${dataset}.`,
      });
      return;
    }

    // Step 1: verify for real, at the amount actually charged.
    let decision;
    try {
      decision = await verifyChainAgainstRegistry(
        deps.client,
        agent,
        action,
        MERCHANT_PRICE_CCD,
        passports as Passport[],
      );
    } catch (error) {
      console.error(
        `[rootline-merchant-pay] registry read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation: 'The registry could not be reached while gathering chain facts. Failing closed.',
      });
      return;
    }

    // Step 2: DENY takes no payment and issues no 402.
    if (decision.decision === 'DENY') {
      res.status(200).json({
        decision: 'DENY',
        reason: decision.reason,
        explanation: decision.explanation,
      });
      return;
    }

    // Step 3: ALLOW takes a real payment. Unconfigured merchant refuses.
    const settler = getSettler();
    if (!settler) {
      res.status(503).json({
        error: 'MERCHANT_NOT_CONFIGURED',
        explanation:
          'The merchant verified the chain and allowed the request, but no payment account is configured on this host, so no payment was taken and the dataset was not served.',
      });
      return;
    }
    try {
      const requirements = await settler.buildRequirements(dataset);
      const { txHash, payer } = await settler.settle(requirements);
      res.status(200).json({
        decision: 'ALLOW',
        reason: decision.reason,
        explanation: decision.explanation,
        paid: true,
        txHash,
        payer,
        payTo: settler.payTo,
        amountCcd: MERCHANT_PRICE_CCD,
        datasetId: dataset,
      });
    } catch (error) {
      console.error(
        `[rootline-merchant-pay] payment failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'PAYMENT_FAILED',
        explanation: 'The payment could not be verified and settled on testnet. Nothing was marked paid.',
      });
      return;
    }
  };
}

/** Default export: the live handler, reading the public testnet registry. */
export default createMerchantPayHandler({ client: new RegistryClient() });
