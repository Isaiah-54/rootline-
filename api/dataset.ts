/**
 * Hosted outside-buyer dataset endpoint: POST /api/dataset with
 * {agent, action?, datasetId?, passports} (passports leaf first, root
 * last), optionally with an `x-payment` header carrying the buyer's
 * signed x402 payment payload.
 *
 * Why this exists: /api/merchant-pay settles from ROOTLINE's own
 * sponsored payer account and returns a receipt. An outside buyer
 * cannot pay there, and no dataset is delivered. This endpoint is the
 * hosted version of the localhost dataset service
 * (src/x402/service.ts) with the merchant gate in front:
 *
 *   1. Verify the buyer agent's authority chain for real (same code
 *      path as the public verifier), at the amount charged (1 test
 *      CCD). DENY answers 200 {decision: 'DENY', reason, explanation},
 *      no 402, no payment, no dataset.
 *   2. ALLOW with no payment payload answers HTTP 402 with x402 v2
 *      payment requirements. The buyer signs the payment from their
 *      OWN Concordium testnet account (they need 1 test CCD; the
 *      facilitator sponsors the settlement gas).
 *   3. ALLOW with a payment payload: the facilitator verifies and
 *      settles the buyer's own payment (waiting for finalisation),
 *      and only then is the dataset delivered in the same response.
 *      Pay per access: every served response follows a fresh settle;
 *      a settled payload cannot be re-presented (facilitator nonce
 *      preflight), so one payment never unlocks the dataset for
 *      anyone else.
 *
 * Protections, same machinery as merchant-pay: kill switch
 * (ROOTLINE_MERCHANT_DISABLED=1 refuses the ALLOW path), idempotency
 * key bound to the request hash (a paid response replays verbatim,
 * dataset included, without re-settling), facilitator daily cap
 * checked before settling (the payer is the buyer, so no payer cap),
 * per-agent spend ledger reservation before settle and commit after,
 * fail closed on registry, ledger, cap-read or payment failure.
 * Request body and chain length guards match the other endpoints.
 *
 * Keys: CCD_FACILITATOR_ADDRESS, CCD_FACILITATOR_PRIVATE_KEY and
 * DATASET_PAY_TO from the environment. No payer seed is needed or
 * read: the buyer pays. Unconfigured answers 503 on the ALLOW path;
 * a DENY never needs keys.
 */
import { z } from 'zod';
import {
  CONCORDIUM_TESTNET_CAIP2,
  getConcordiumGrpcUrl,
  parseGrpcUrl,
  toConcordiumFacilitatorSigner,
} from '@x402/concordium';
import { ExactConcordiumScheme as FacilitatorScheme } from '@x402/concordium/exact/facilitator';
import { ExactConcordiumScheme as ServerScheme } from '@x402/concordium/exact/server';
import type { PaymentPayload, PaymentRequirements } from '@x402/core/types';
import { RegistryClient } from '../src/registry/client.js';
import {
  verifyChainAgainstRegistry,
  type PublicVerifierClient,
  type PublicVerifierResponse,
} from './verify-authority.js';
import {
  checkDailySpendCap,
  createIdempotencyStore,
  ESTIMATED_SETTLE_GAS_MICROCCD,
  FACILITATOR_DAILY_CAP_ENV,
  FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD,
  MERCHANT_DATASET_ID,
  MERCHANT_DATASETS,
  MERCHANT_DISABLED_ENV,
  MERCHANT_NETWORK,
  MERCHANT_PRICE_CCD,
  MERCHANT_PRICE_MICROCCD,
  merchantPayRequestHash,
  readIdempotencyKey,
  type MerchantPayIdempotencyStore,
  type MerchantPayRequest,
  type MerchantPaySpendReader,
} from './merchant-pay.js';
import { passportSchema, tokenAddressSchema } from '../src/verifier/mcp.js';
import type { Passport } from '../src/passport/types.js';
import { ccdToMicroCcd } from '../src/engine/money.js';
import {
  createSpendLedger,
  spendLedgerStoreFromEnv,
  type SpendLedger,
} from '../src/spend-ledger/store.js';
import {
  ancestorKeysFromChain,
  branchCapsFromChain,
} from '../src/spend-ledger/branch-cap.js';
import { dailyCapMicroCcdFromEnv, fetchTodaysSpendMicroCcd, spendDisabled } from '../src/spend-ledger/spend-cap.js';
import {
  MAX_ACTION_LENGTH,
  MAX_PASSPORT_CHAIN_LENGTH,
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';

export interface DatasetContent {
  id: string;
  title: string;
  description: string;
  format: 'json';
  rows: Array<Record<string, string | number>>;
}

/**
 * The demo catalogue, delivered only after settled payment. Rows are
 * deterministic demo data, labelled as such; the point of the
 * endpoint is the authority plus payment gate, not the data itself.
 */
export function datasetContent(datasetId: string): DatasetContent | null {
  if (datasetId === 'price-history') {
    const rows = Array.from({ length: 30 }, (_, i) => ({
      day: i + 1,
      basketClose: Math.round((100 + Math.sin(i / 4) * 6 + i * 0.35) * 100) / 100,
    }));
    return {
      id: datasetId,
      title: 'Price history',
      description: 'Demo dataset: 30 daily closing values for the demo market basket.',
      format: 'json',
      rows,
    };
  }
  if (datasetId === 'market-overview') {
    const rows = ['alpha', 'beta', 'gamma', 'delta'].map((symbol, i) => ({
      symbol,
      lastPrice: Math.round((42 + i * 17.5) * 100) / 100,
      changePct: Math.round(Math.sin(i + 1) * 400) / 100,
    }));
    return {
      id: datasetId,
      title: 'Market overview',
      description: 'Demo dataset: current overview of the demo market basket.',
      format: 'json',
      rows,
    };
  }
  return null;
}

/** Facilitator surface: verify + settle the buyer's payload. Tests inject a stub. */
export interface DatasetFacilitator {
  payTo: string;
  facilitatorAddress: string;
  buildRequirements(datasetId: string): Promise<PaymentRequirements>;
  verifyAndSettle(
    payload: PaymentPayload,
    requirements: PaymentRequirements,
  ): Promise<{ txHash: string; payer: string }>;
}

const HEX64 = /^[0-9a-fA-F]{64}$/;

/** Build the real facilitator from env; null when unconfigured (ALLOW then 503s). */
export function facilitatorFromEnv(env: NodeJS.ProcessEnv): DatasetFacilitator | null {
  const facilitatorAddress = env.CCD_FACILITATOR_ADDRESS;
  const facilitatorSeed = env.CCD_FACILITATOR_PRIVATE_KEY;
  const payTo = env.DATASET_PAY_TO;
  if (!facilitatorAddress || !facilitatorSeed || !payTo || !HEX64.test(facilitatorSeed)) {
    return null;
  }
  const serverScheme = new ServerScheme();
  const [host, port] = parseGrpcUrl(getConcordiumGrpcUrl(MERCHANT_NETWORK));
  const signer = toConcordiumFacilitatorSigner(facilitatorAddress, facilitatorSeed, {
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
  return {
    payTo,
    facilitatorAddress,
    async buildRequirements(datasetId: string): Promise<PaymentRequirements> {
      let price: { amount: string; asset: string; extra?: Record<string, unknown> };
      try {
        price = await serverScheme.parsePrice(
          { amount: MERCHANT_PRICE_MICROCCD, asset: 'CCD' },
          MERCHANT_NETWORK,
        );
      } catch {
        price = { amount: MERCHANT_PRICE_MICROCCD, asset: 'CCD' };
      }
      let requirements: PaymentRequirements = {
        scheme: 'exact',
        network: MERCHANT_NETWORK,
        amount: price.amount,
        asset: price.asset,
        payTo,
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
        // Fee-payer enrichment is optional.
      }
      return requirements;
    },
    async verifyAndSettle(payload, requirements) {
      const verifyResult = await facilitator.verify(payload, requirements);
      if (!verifyResult.isValid) {
        throw new Error(
          `Payment verification failed: ${verifyResult.invalidReason ?? 'invalid payload'}`,
        );
      }
      const settleResult = await facilitator.settle(payload, requirements);
      if (!settleResult.success || !settleResult.transaction) {
        throw new Error('Payment settlement failed: no transaction was finalised.');
      }
      return {
        txHash: settleResult.transaction,
        payer: settleResult.payer ?? verifyResult.payer ?? 'unknown',
      };
    },
  };
}

const datasetBody = z.object({
  agent: tokenAddressSchema,
  action: z.string().min(1).max(MAX_ACTION_LENGTH).default('MAKE_PURCHASE'),
  datasetId: z.string().max(64).optional(),
  passports: z.array(passportSchema).min(1).max(MAX_PASSPORT_CHAIN_LENGTH),
  idempotencyKey: z.string().min(1).max(256).optional(),
});

export interface DatasetDeps {
  client: PublicVerifierClient;
  getFacilitator?: () => DatasetFacilitator | null;
  getSpend?: MerchantPaySpendReader;
  idempotencyStore?: MerchantPayIdempotencyStore;
  ledger?: SpendLedger | null;
}

const defaultIdempotencyStore = createIdempotencyStore();

function decodePaymentPayload(header: string): PaymentPayload {
  const trimmed = header.trim();
  try {
    return JSON.parse(trimmed) as PaymentPayload;
  } catch {
    return JSON.parse(Buffer.from(trimmed, 'base64url').toString('utf8')) as PaymentPayload;
  }
}

export function createDatasetHandler(
  deps: DatasetDeps,
): (req: MerchantPayRequest, res: PublicVerifierResponse) => Promise<void> {
  const getFacilitator =
    deps.getFacilitator ??
    ((): DatasetFacilitator | null => {
      try {
        return facilitatorFromEnv(process.env);
      } catch (error) {
        console.error(
          `[rootline-dataset] facilitator could not be built: ${error instanceof Error ? error.message : String(error)}`,
        );
        return null;
      }
    });
  const getSpend: MerchantPaySpendReader =
    deps.getSpend ?? ((address: string) => fetchTodaysSpendMicroCcd(address));
  const idempotencyStore = deps.idempotencyStore ?? defaultIdempotencyStore;
  const ledger: SpendLedger | null =
    deps.ledger !== undefined
      ? deps.ledger
      : (() => {
          const store = spendLedgerStoreFromEnv(process.env);
          return store ? createSpendLedger(store) : null;
        })();

  return async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type, idempotency-key, x-payment, payment-signature');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (req.method === 'GET') {
      res.status(200).json({
        service: 'rootline-dataset',
        status: 'ok',
        network: 'concordium-testnet',
        datasets: [...MERCHANT_DATASETS],
        priceCcd: MERCHANT_PRICE_CCD,
        paymentConfigured: facilitatorFromEnv(process.env) !== null,
        disabled: spendDisabled(process.env, MERCHANT_DISABLED_ENV),
        buy: 'POST /api/dataset with {agent, action?, datasetId?, passports} (passports leaf first, root last). DENY answers 200 with the reason and no payment. ALLOW answers 402 with x402 payment requirements: sign the 1 test CCD payment from your own account and repeat the POST with the signed payload in the x-payment header. The dataset is delivered only after the payment settles. Facilitator sponsors settlement gas.',
      });
      return;
    }
    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST to buy a dataset.' });
      return;
    }
    if (requestBodyTooLarge(req.body)) {
      res.status(413).json({
        error: 'REQUEST_TOO_LARGE',
        explanation: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`,
      });
      return;
    }
    const parsed = datasetBody.safeParse(req.body);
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
    const { agent, action, datasetId, passports, idempotencyKey: bodyKey } = parsed.data;
    const dataset = datasetId ?? MERCHANT_DATASET_ID;
    const content = datasetContent(dataset);
    const requestHash = merchantPayRequestHash(agent, action, dataset, passports);

    const idempotencyKey = readIdempotencyKey(req, bodyKey);
    if (idempotencyKey !== undefined) {
      const recorded = idempotencyStore.get(idempotencyKey);
      if (recorded !== undefined) {
        if (recorded.requestHash !== requestHash) {
          res.status(409).json({
            error: 'IDEMPOTENCY_KEY_CONFLICT',
            explanation:
              'This idempotency key was already used for a different request. No payment was taken.',
          });
          return;
        }
        res.status(recorded.status).json(recorded.body);
        return;
      }
    }
    // Only the final paid response is recorded under the key: a 402
    // must not replay, because the buyer still has to pay.
    const respondPaid = (status: number, body: unknown): void => {
      if (idempotencyKey !== undefined) {
        idempotencyStore.set(idempotencyKey, { status, body, requestHash });
      }
      res.status(status).json(body);
    };

    if (!content) {
      res.status(400).json({ error: 'DATASET_NOT_FOUND', explanation: `No dataset ${dataset}.` });
      return;
    }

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
        `[rootline-dataset] registry read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation: 'The registry could not be reached while gathering chain facts. Failing closed.',
      });
      return;
    }
    if (decision.decision === 'DENY') {
      res.status(200).json({
        decision: 'DENY',
        reason: decision.reason,
        explanation: decision.explanation,
      });
      return;
    }
    if (spendDisabled(process.env, MERCHANT_DISABLED_ENV)) {
      res.status(503).json({
        error: 'MERCHANT_DISABLED',
        explanation:
          'The merchant is disabled by the operator (ROOTLINE_MERCHANT_DISABLED=1), so no payment was taken and the dataset was not served.',
      });
      return;
    }
    const facilitator = getFacilitator();
    if (!facilitator) {
      res.status(503).json({
        error: 'MERCHANT_NOT_CONFIGURED',
        explanation:
          'The chain verified and allowed the request, but no facilitator is configured on this host, so no payment was taken and the dataset was not served.',
      });
      return;
    }

    const headers = req.headers ?? {};
    const rawHeader = headers['x-payment'] ?? headers['payment-signature'];
    const paymentHeader = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    const requirements = await facilitator.buildRequirements(dataset);
    if (!paymentHeader) {
      res.status(402).json({
        x402Version: 2,
        error: 'Payment Required',
        decision: 'ALLOW',
        reason: decision.reason,
        resource: {
          url: '/api/dataset',
          description: `Dataset ${dataset}: 1 test CCD`,
          mimeType: 'application/json',
        },
        datasetId: dataset,
        priceCcd: MERCHANT_PRICE_CCD,
        accepts: [requirements],
        note: 'Sign the payment from your own Concordium testnet account and repeat this POST with the signed payload in the x-payment header. The facilitator sponsors settlement gas. The dataset is delivered only after settlement.',
      });
      return;
    }

    let payload: PaymentPayload;
    try {
      payload = decodePaymentPayload(paymentHeader);
    } catch {
      res.status(400).json({ error: 'INVALID_INPUT', explanation: 'The x-payment header is not a valid payment payload.' });
      return;
    }

    const facilitatorCap =
      dailyCapMicroCcdFromEnv(process.env, FACILITATOR_DAILY_CAP_ENV) ??
      FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD;
    const facilitatorCheck = await checkDailySpendCap(
      getSpend,
      facilitator.facilitatorAddress,
      facilitatorCap,
      ESTIMATED_SETTLE_GAS_MICROCCD,
      'facilitator',
    );
    if (!facilitatorCheck.allowed) {
      res.status(facilitatorCheck.status ?? 429).json(facilitatorCheck.body);
      return;
    }

    if (!ledger) {
      res.status(503).json({
        error: 'LEDGER_NOT_CONFIGURED',
        explanation:
          'The per-agent spend ledger is not configured on this deployment, so no payment was taken and the dataset was not served.',
      });
      return;
    }
    const agentKey = `${agent.registryContract.index},${agent.registryContract.subindex},${agent.tokenId}`;
    const leafPassport = (passports as Passport[])[0]!;
    const limitCcd = leafPassport.constraints?.maxSpendCcd;
    const limitMicroCcd = limitCcd === undefined ? null : ccdToMicroCcd(limitCcd);
    if (limitCcd !== undefined && limitMicroCcd === null) {
      res.status(502).json({
        error: 'LEDGER_UNAVAILABLE',
        explanation: 'The passport spend limit could not be read as a CCD amount. Failing closed.',
      });
      return;
    }
    // Branch cumulative caps: every ancestor limit binds the whole
    // branch, so sibling spend sums against the parent cap. An
    // unreadable ancestor limit fails closed, like the leaf limit.
    const branchCaps = branchCapsFromChain(passports as Passport[]);
    if (branchCaps === null) {
      res.status(502).json({
        error: 'LEDGER_UNAVAILABLE',
        explanation: 'An ancestor spend limit could not be read as a CCD amount. Failing closed.',
      });
      return;
    }
    const ancestorKeys = ancestorKeysFromChain(passports as Passport[]);
    let reservationId: string;
    try {
      const outcome = await ledger.reserveWithBranchCaps(
        agentKey,
        BigInt(MERCHANT_PRICE_MICROCCD),
        limitMicroCcd,
        { ancestorKeys, branchCaps },
      );
      if (!outcome.ok) {
        res.status(200).json({
          decision: 'DENY',
          reason: outcome.reason,
          explanation:
            outcome.reason === 'BRANCH_SPEND_LIMIT_EXCEEDED'
              ? `Amount ${MERCHANT_PRICE_CCD} CCD would take branch spend to ${Number(outcome.violation.branchTotalMicroCcd) / 1e6} CCD, over the ancestor branch cap of ${Number(outcome.violation.limitMicroCcd) / 1e6} CCD. Sibling spend counts against the parent cap.`
              : `Amount ${MERCHANT_PRICE_CCD} CCD exceeds the remaining spend budget for agent ${agent.tokenId}.`,
        });
        return;
      }
      reservationId = outcome.reservationId;
    } catch (error) {
      console.error(
        `[rootline-dataset] ledger reserve failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'LEDGER_UNAVAILABLE',
        explanation: 'The per-agent spend ledger could not be reached, so no payment was taken. Failing closed.',
      });
      return;
    }
    try {
      const { txHash, payer } = await facilitator.verifyAndSettle(payload, requirements);
      try {
        await ledger.commitReservation(agentKey, reservationId, {
          agent: agentKey,
          amountMicroCcd: BigInt(MERCHANT_PRICE_MICROCCD),
          txHash,
          timestamp: new Date().toISOString(),
          datasetId: dataset,
          source: 'dataset',
          ancestors: ancestorKeys,
        });
      } catch (error) {
        console.error(
          `[rootline-dataset] ledger commit failed after settlement ${txHash}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      respondPaid(200, {
        decision: 'ALLOW',
        reason: decision.reason,
        explanation: decision.explanation,
        paid: true,
        txHash,
        payer,
        payTo: facilitator.payTo,
        amountCcd: MERCHANT_PRICE_CCD,
        datasetId: dataset,
        dataset: content,
      });
    } catch (error) {
      try {
        await ledger.release(agentKey, reservationId);
      } catch {
        // Reservation expires on its own.
      }
      console.error(
        `[rootline-dataset] payment failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'PAYMENT_FAILED',
        explanation: 'The payment could not be verified and settled on testnet. Nothing was marked paid and the dataset was not served.',
      });
    }
  };
}

export default createDatasetHandler({ client: new RegistryClient() });
