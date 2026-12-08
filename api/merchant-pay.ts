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
 * Endpoint protection (this file):
 *   - Kill switch: env ROOTLINE_MERCHANT_DISABLED exactly '1' makes the
 *     ALLOW path answer 503 MERCHANT_DISABLED and take no payment. A
 *     DENY never needs the keys and keeps working with the switch on.
 *   - Idempotency: an `Idempotency-Key` request header (or a body field
 *     `idempotencyKey`; the header wins) replays the recorded response
 *     verbatim on repeat, without re-verifying the chain or re-settling
 *     a payment — but only for the same request. The key is bound to
 *     the canonical hash of the request that first used it (agent,
 *     action, dataset, passports); the same key with different
 *     contents answers 409 IDEMPOTENCY_KEY_CONFLICT. The store is
 *     in-memory, 1-hour TTL, 1000-entry cap: best-effort per warm
 *     serverless instance, it does NOT survive recycling. The daily
 *     caps below are the durable backstop.
 *   - Daily caps, enforced before settling, read off chain through the
 *     wallet proxy (src/spend-ledger/spend-cap.ts): the payer's spend today plus the
 *     1 CCD payment against ROOTLINE_MERCHANT_DAILY_CAP_CCD (default
 *     15 CCD), and the facilitator's spend today plus an estimated
 *     6 CCD of settlement gas against ROOTLINE_FACILITATOR_DAILY_CAP_CCD
 *     (default 25 CCD — the SHARED facilitator cap also used by the
 *     anchor endpoint). The facilitator's own accTransactions listing
 *     DOES carry its sponsored settles (verified live 2026-12-05: both
 *     known settles cf07bc90… and 66feea56… appear there as transfers
 *     whose total is exactly minus the gas cost, ~5.4 CCD each), so its
 *     spend is summed directly, anchors included. A proxy read failure
 *     is 502 fail closed; a full page still in today counts as cap
 *     reached. A cap refusal is 429 SPEND_CAP_REACHED.
 *   - Per-agent spent ledger (src/spend-ledger/store.ts): before
 *     settling, the 1 CCD is reserved atomically against the agent's
 *     remaining budget (the passport spend limit minus settled spend
 *     minus live reservations), with a 5-minute TTL. On settlement the
 *     reservation converts into a settled ledger entry keyed by the
 *     finalised transaction hash (idempotent: a retried payment
 *     records once); on failure the reservation is released. The
 *     ledger needs a persistent store (Upstash Redis REST:
 *     UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN, or the Vercel
 *     KV names KV_REST_API_URL / KV_REST_API_TOKEN). No store means no
 *     payment: an ALLOW with no ledger answers 503
 *     LEDGER_NOT_CONFIGURED, and a store failure answers 502
 *     LEDGER_UNAVAILABLE. A reservation the budget cannot cover
 *     answers 200 DENY with reason SPEND_LIMIT_EXCEEDED, the same
 *     vocabulary the verifier uses. The ledger does not change
 *     custody: an agent holding its own key can still spend directly;
 *     enforcement for this flow is the reservation plus the caps.
 *     Enforced control of the agent's own funds is the contract
 *     wallet (contracts/spend-wallet/), a separate path.
 *
 * Deployment: Vercel picks this file up automatically as a serverless
 * function at /api/merchant-pay, same as api/verify-authority.ts.
 */
import canonicalize from 'canonicalize';
import { createHash } from 'node:crypto';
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
import type { Passport, TokenAddress } from '../src/passport/types.js';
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
import {
  dailyCapMicroCcdFromEnv,
  fetchTodaysSpendMicroCcd,
  spendDisabled,
} from '../src/spend-ledger/spend-cap.js';
import {
  MAX_ACTION_LENGTH,
  MAX_PASSPORT_CHAIN_LENGTH,
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';

/** Price of one dataset request: 1 test CCD, in microCCD (CCD has 6 decimals). */
export const MERCHANT_PRICE_CCD = 1;
export const MERCHANT_PRICE_MICROCCD = '1000000';
export const MERCHANT_NETWORK = CONCORDIUM_TESTNET_CAIP2;
export const MERCHANT_DATASET_ID = 'price-history';
export const MERCHANT_DATASETS = ['price-history', 'market-overview'] as const;

/** Env var that disables the merchant outright when exactly '1'. */
export const MERCHANT_DISABLED_ENV = 'ROOTLINE_MERCHANT_DISABLED';
/** Env var for the payer's daily cap in CCD; default 15. */
export const MERCHANT_DAILY_CAP_ENV = 'ROOTLINE_MERCHANT_DAILY_CAP_CCD';
/** Env var for the facilitator's daily cap in CCD; default 25. Shared with the anchor endpoint. */
export const FACILITATOR_DAILY_CAP_ENV = 'ROOTLINE_FACILITATOR_DAILY_CAP_CCD';
/** Default daily caps, in microCCD. */
export const MERCHANT_DEFAULT_DAILY_CAP_MICROCCD = 15_000_000n;
export const FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD = 25_000_000n;
/**
 * Conservative estimate of one sponsored settle's gas, in microCCD.
 * Both settles observed live (cf07bc90… 5,561,565; 66feea56… 5,375,053)
 * are below this, so the facilitator cap check reserves headroom.
 */
export const ESTIMATED_SETTLE_GAS_MICROCCD = 6_000_000n;

/** One recorded idempotent response: the status and body to replay verbatim, plus the canonical hash of the request that produced it. A key is bound to the one request that first used it: a replay with the same key but a different hash is a conflict, never a replay. */
export interface RecordedMerchantPayResponse {
  status: number;
  body: unknown;
  requestHash: string;
}

/** In-memory idempotency store: key → recorded response. */
export interface MerchantPayIdempotencyStore {
  get(key: string): RecordedMerchantPayResponse | undefined;
  set(key: string, response: RecordedMerchantPayResponse): void;
}

const IDEMPOTENCY_TTL_MS = 60 * 60 * 1000;
const IDEMPOTENCY_MAX_ENTRIES = 1000;

/**
 * Create an in-memory idempotency store with a 1-hour TTL and a
 * 1000-entry cap (oldest evicted first). Each record carries the
 * canonical hash of the request that produced it, so a key reused
 * for a different request is detected by the handler (409
 * IDEMPOTENCY_KEY_CONFLICT) instead of replaying the wrong response.
 * Honest limit: this is best-effort dedup per warm serverless
 * instance. It does NOT survive instance recycling, and two
 * concurrent instances do not share it; the daily spend caps are
 * the durable backstop against a double payment, not this map.
 * Making the store durable across instances is a mainnet step.
 */
export function createIdempotencyStore(): MerchantPayIdempotencyStore {
  const entries = new Map<
    string,
    { response: RecordedMerchantPayResponse; recordedAtMs: number }
  >();
  return {
    get(key: string): RecordedMerchantPayResponse | undefined {
      const entry = entries.get(key);
      if (!entry) return undefined;
      if (Date.now() - entry.recordedAtMs > IDEMPOTENCY_TTL_MS) {
        entries.delete(key);
        return undefined;
      }
      return entry.response;
    },
    set(key: string, response: RecordedMerchantPayResponse): void {
      const now = Date.now();
      for (const [k, v] of entries) {
        if (now - v.recordedAtMs > IDEMPOTENCY_TTL_MS) entries.delete(k);
      }
      while (entries.size >= IDEMPOTENCY_MAX_ENTRIES) {
        const oldest = entries.keys().next().value;
        if (oldest === undefined) break;
        entries.delete(oldest);
      }
      entries.set(key, { response, recordedAtMs: now });
    },
  };
}

/** One warm instance's idempotency store, shared by every request it serves. */
const defaultIdempotencyStore = createIdempotencyStore();

/** Read an account's spend today, through the wallet proxy (fail closed on throw). */
export type MerchantPaySpendReader = (accountAddress: string) => Promise<{
  spentMicroCcd: bigint;
  pageFullToday: boolean;
}>;

export interface SpendCapCheck {
  allowed: boolean;
  /** HTTP status to answer when not allowed (429 cap reached, 502 read failed). */
  status?: number;
  body?: unknown;
}

/**
 * Enforce one daily cap before a payment: read the account's spend
 * today and refuse when the spend plus the upcoming amount exceeds
 * the cap. A proxy read failure refuses with 502 (fail closed); a
 * listing page that is full and still in today counts as cap reached.
 * Pure except for the injected reader, so tests never touch the proxy.
 */
export async function checkDailySpendCap(
  getSpend: MerchantPaySpendReader,
  accountAddress: string,
  capMicroCcd: bigint,
  upcomingMicroCcd: bigint,
  accountLabel: string,
): Promise<SpendCapCheck> {
  let spent: { spentMicroCcd: bigint; pageFullToday: boolean };
  try {
    spent = await getSpend(accountAddress);
  } catch {
    return {
      allowed: false,
      status: 502,
      body: {
        error: 'SPEND_READ_FAILED',
        explanation: `The ${accountLabel} account's spend today could not be read, so the payment is refused rather than risking an over-cap spend.`,
      },
    };
  }
  if (spent.pageFullToday || spent.spentMicroCcd + upcomingMicroCcd > capMicroCcd) {
    return {
      allowed: false,
      status: 429,
      body: {
        error: 'SPEND_CAP_REACHED',
        explanation: `The ${accountLabel} account's daily cap of ${Number(capMicroCcd) / 1e6} CCD would be exceeded by this payment (spent today: ${Number(spent.spentMicroCcd) / 1e6} CCD). Try again tomorrow.`,
        spentTodayCcd: Number(spent.spentMicroCcd) / 1e6,
        capCcd: Number(capMicroCcd) / 1e6,
      },
    };
  }
  return { allowed: true };
}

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
  /** Payer account funding the 1 CCD (its daily spend is capped). */
  payerAddress: string;
  /** Facilitator account paying the settlement gas (its daily spend is capped). */
  facilitatorAddress: string;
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

  return {
    payTo: config.payTo,
    payerAddress: config.payerAddress,
    facilitatorAddress: config.facilitatorAddress,
    buildRequirements,
    settle,
  };
}

const merchantPayBody = z.object({
  agent: tokenAddressSchema,
  action: z.string().min(1).max(MAX_ACTION_LENGTH),
  datasetId: z.string().max(64).optional(),
  passports: z.array(passportSchema).min(1).max(MAX_PASSPORT_CHAIN_LENGTH),
  /** Optional idempotency key in the body; the Idempotency-Key header wins. */
  idempotencyKey: z.string().min(1).max(256).optional(),
});

/** The verifier request shape plus the headers a serverless runtime supplies. */
export interface MerchantPayRequest extends PublicVerifierRequest {
  headers?: Record<string, string | string[] | undefined>;
}

export interface MerchantPayDeps {
  client: PublicVerifierClient;
  /**
   * Payment settler factory, or null when the merchant is not
   * configured. Defaults to the environment based settler, built lazily
   * on the ALLOW path so a missing config never breaks a DENY.
   */
  getSettler?: () => MerchantPaymentSettler | null;
  /**
   * Spend reader for the daily caps. Defaults to the live wallet-proxy
   * read (src/spend-ledger/spend-cap.ts); tests inject a mock so they never touch
   * the proxy or the chain.
   */
  getSpend?: MerchantPaySpendReader;
  /**
   * Idempotency store. Defaults to the module-level in-memory store
   * (one per warm instance); tests inject a fresh store per handler.
   */
  idempotencyStore?: MerchantPayIdempotencyStore;
  /**
   * Per-agent spent ledger. Defaults to the Upstash store from the
   * environment (spendLedgerStoreFromEnv); null when the store is not
   * configured. An ALLOW with no ledger is refused (503
   * LEDGER_NOT_CONFIGURED) and a store failure refuses (502
   * LEDGER_UNAVAILABLE): the merchant never pays without the ledger.
   * Tests inject an in-memory ledger.
   */
  ledger?: SpendLedger | null;
}

/**
 * Canonical hash of a merchant-pay operation: the agent, the action,
 * the dataset and the full passport chain. Two requests that differ
 * in any of these hash differently, so a reused idempotency key
 * cannot return another request's response. The hash is RFC 8785
 * canonical JSON (the same canonicalisation the passport fingerprint
 * uses), SHA-256 hex. The amount is not part of the hash: the
 * endpoint charges a fixed 1 test CCD, never an amount from the
 * request, so there is no amount to vary.
 */
export function merchantPayRequestHash(
  agent: TokenAddress | string,
  action: string,
  datasetId: string,
  passports: unknown,
): string {
  const text = canonicalize({ action, agent, datasetId, passports });
  if (text === undefined) {
    throw new Error('merchant-pay request cannot be canonicalised');
  }
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** The idempotency key for a request: the Idempotency-Key header wins over the body field. */
export function readIdempotencyKey(
  req: MerchantPayRequest,
  bodyKey?: string,
): string | undefined {
  const headers = req.headers ?? {};
  const raw = headers['idempotency-key'] ?? headers['Idempotency-Key'];
  const fromHeader = Array.isArray(raw) ? raw[0] : raw;
  const key =
    typeof fromHeader === 'string' && fromHeader.trim() !== ''
      ? fromHeader.trim()
      : bodyKey?.trim();
  return key !== undefined && key !== '' ? key : undefined;
}

export function createMerchantPayHandler(
  deps: MerchantPayDeps,
): (req: MerchantPayRequest, res: PublicVerifierResponse) => Promise<void> {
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
    res.setHeader('Access-Control-Allow-Headers', 'content-type, idempotency-key');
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
        disabled: spendDisabled(process.env, MERCHANT_DISABLED_ENV),
        pay: 'POST /api/merchant-pay with {agent, action, datasetId?, passports} (passports leaf first, root last). ALLOW takes a real 1 test CCD payment on testnet and returns its finalised transaction hash. DENY takes no payment.',
      });
      return;
    }

    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST to pay for a dataset.' });
      return;
    }

    if (requestBodyTooLarge(req.body)) {
      res.status(413).json({
        error: 'REQUEST_TOO_LARGE',
        explanation: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`,
      });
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

    const { agent, action, datasetId, passports, idempotencyKey: bodyKey } = parsed.data;
    const dataset = datasetId ?? MERCHANT_DATASET_ID;
    const requestHash = merchantPayRequestHash(agent, action, dataset, passports);

    // Idempotency: a repeated key replays the recorded response verbatim,
    // without re-verifying the chain or re-settling a payment — but
    // only when the request is the same one. The key is bound to the
    // request that first used it: the same key with different
    // contents answers 409 IDEMPOTENCY_KEY_CONFLICT and the original
    // record is left untouched. Only requests that supplied a key are
    // recorded; a request without a key behaves exactly as before.
    const idempotencyKey = readIdempotencyKey(req, bodyKey);
    if (idempotencyKey !== undefined) {
      const recorded = idempotencyStore.get(idempotencyKey);
      if (recorded !== undefined) {
        if (recorded.requestHash !== requestHash) {
          res.status(409).json({
            error: 'IDEMPOTENCY_KEY_CONFLICT',
            explanation:
              'This idempotency key was already used for a different request (different agent, action, dataset or passports). A key is bound to the one request that first used it; send a new key for a different request. No payment was taken.',
          });
          return;
        }
        res.status(recorded.status).json(recorded.body);
        return;
      }
    }
    // Every response from here on is sent through `respond`, which
    // records it under the key (when one was supplied) before sending.
    const respond = (status: number, body: unknown): void => {
      if (idempotencyKey !== undefined) {
        idempotencyStore.set(idempotencyKey, { status, body, requestHash });
      }
      res.status(status).json(body);
    };


    if (!(MERCHANT_DATASETS as readonly string[]).includes(dataset)) {
      respond(400, {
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
      respond(502, {
        error: 'REGISTRY_UNAVAILABLE',
        explanation: 'The registry could not be reached while gathering chain facts. Failing closed.',
      });
      return;
    }

    // Step 2: DENY takes no payment and issues no 402.
    if (decision.decision === 'DENY') {
      respond(200, {
        decision: 'DENY',
        reason: decision.reason,
        explanation: decision.explanation,
      });
      return;
    }

    // Step 3: kill switch. An ALLOW is refused outright; a DENY above
    // already answered and never reaches this point.
    if (spendDisabled(process.env, MERCHANT_DISABLED_ENV)) {
      respond(503, {
        error: 'MERCHANT_DISABLED',
        explanation:
          'The merchant is disabled by the operator (ROOTLINE_MERCHANT_DISABLED=1), so no payment was taken and the dataset was not served.',
      });
      return;
    }

    // Step 4: ALLOW takes a real payment. Unconfigured merchant refuses.
    const settler = getSettler();
    if (!settler) {
      respond(503, {
        error: 'MERCHANT_NOT_CONFIGURED',
        explanation:
          'The merchant verified the chain and allowed the request, but no payment account is configured on this host, so no payment was taken and the dataset was not served.',
      });
      return;
    }

    // Step 5: daily caps, enforced before settling. The payer's spend
    // today plus this 1 CCD payment against its cap; the facilitator's
    // spend today (its own listing carries its sponsored settlement
    // gas directly, anchors included) plus the estimated gas of this
    // settle against the shared facilitator cap. A proxy read failure
    // is 502 fail closed; a cap refusal is 429.
    const payerCap =
      dailyCapMicroCcdFromEnv(process.env, MERCHANT_DAILY_CAP_ENV) ??
      MERCHANT_DEFAULT_DAILY_CAP_MICROCCD;
    const payerCheck = await checkDailySpendCap(
      getSpend,
      settler.payerAddress,
      payerCap,
      BigInt(MERCHANT_PRICE_MICROCCD),
      'payer',
    );
    if (!payerCheck.allowed) {
      respond(payerCheck.status ?? 429, payerCheck.body);
      return;
    }
    const facilitatorCap =
      dailyCapMicroCcdFromEnv(process.env, FACILITATOR_DAILY_CAP_ENV) ??
      FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD;
    const facilitatorCheck = await checkDailySpendCap(
      getSpend,
      settler.facilitatorAddress,
      facilitatorCap,
      ESTIMATED_SETTLE_GAS_MICROCCD,
      'facilitator',
    );
    if (!facilitatorCheck.allowed) {
      respond(facilitatorCheck.status ?? 429, facilitatorCheck.body);
      return;
    }

    // Step 6: per-agent spent ledger. Reserve the 1 CCD against the
    // agent's remaining budget before settling, so two simultaneous
    // payments cannot both spend the same remaining budget. The budget
    // is the passport spend limit minus settled spend minus live
    // reservations. Fail closed: no ledger means no payment, and a
    // store failure means no payment. A reservation the budget cannot
    // cover is a DENY: SPEND_LIMIT_EXCEEDED for the agent budget,
    // BRANCH_SPEND_LIMIT_EXCEEDED when sibling spend breaks an ancestor cap.
    if (!ledger) {
      respond(503, {
        error: 'LEDGER_NOT_CONFIGURED',
        explanation:
          'The per-agent spend ledger is not configured on this deployment, so no payment was taken and the dataset was not served.',
      });
      return;
    }
    const agentKey = `${agent.registryContract.index},${agent.registryContract.subindex},${agent.tokenId}`;
    const leafPassport = (passports as Passport[])[0]!;
    const limitCcd = leafPassport.constraints?.maxSpendCcd;
    const limitMicroCcd =
      limitCcd === undefined ? null : ccdToMicroCcd(limitCcd);
    if (limitCcd !== undefined && limitMicroCcd === null) {
      respond(502, {
        error: 'LEDGER_UNAVAILABLE',
        explanation:
          'The passport spend limit could not be read as a CCD amount, so no payment was taken. Failing closed.',
      });
      return;
    }
    // Branch cumulative caps: every ancestor limit binds the whole
    // branch, so sibling spend sums against the parent cap. An
    // unreadable ancestor limit fails closed, like the leaf limit.
    const branchCaps = branchCapsFromChain(passports as Passport[]);
    if (branchCaps === null) {
      respond(502, {
        error: 'LEDGER_UNAVAILABLE',
        explanation:
          'An ancestor spend limit could not be read as a CCD amount, so no payment was taken. Failing closed.',
      });
      return;
    }
    const ancestorKeys = ancestorKeysFromChain(passports as Passport[]);
    let reservationId: string;
    let reserveOutcome;
    try {
      reserveOutcome = await ledger.reserveWithBranchCaps(
        agentKey,
        BigInt(MERCHANT_PRICE_MICROCCD),
        limitMicroCcd,
        { ancestorKeys, branchCaps },
      );
    } catch (error) {
      console.error(
        `[rootline-merchant-pay] ledger reserve failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      respond(502, {
        error: 'LEDGER_UNAVAILABLE',
        explanation:
          'The per-agent spend ledger could not be reached, so no payment was taken. Failing closed.',
      });
      return;
    }
    if (!reserveOutcome.ok) {
      if (reserveOutcome.reason === 'BRANCH_SPEND_LIMIT_EXCEEDED') {
        respond(200, {
          decision: 'DENY',
          reason: 'BRANCH_SPEND_LIMIT_EXCEEDED',
          explanation: `Amount ${MERCHANT_PRICE_CCD} CCD would take branch spend to ${Number(reserveOutcome.violation.branchTotalMicroCcd) / 1e6} CCD, over the ancestor branch cap of ${Number(reserveOutcome.violation.limitMicroCcd) / 1e6} CCD. Sibling spend counts against the parent cap.`,
        });
        return;
      }
      let settledCcd = 'unknown';
      try {
        settledCcd = String(Number(await ledger.settledMicroCcd(agentKey)) / 1e6);
      } catch {
        // Keep 'unknown': the denial stands without the figure.
      }
      respond(200, {
        decision: 'DENY',
        reason: 'SPEND_LIMIT_EXCEEDED',
        explanation: `Amount ${MERCHANT_PRICE_CCD} CCD exceeds the remaining spend budget for agent ${agent.tokenId} (passport limit ${limitCcd} CCD, settled ${settledCcd} CCD).`,
      });
      return;
    }
    reservationId = reserveOutcome.reservationId;

    try {
      const requirements = await settler.buildRequirements(dataset);
      const { txHash, payer } = await settler.settle(requirements);
      try {
        await ledger.commitReservation(agentKey, reservationId, {
          agent: agentKey,
          amountMicroCcd: BigInt(MERCHANT_PRICE_MICROCCD),
          txHash,
          timestamp: new Date().toISOString(),
          datasetId: dataset,
          source: 'merchant-pay',
          ancestors: ancestorKeys,
        });
      } catch (error) {
        // The payment is real and finalised; only the ledger write
        // failed. Log the hash so the backfill can record it; the
        // response still carries the real hash.
        console.error(
          `[rootline-merchant-pay] ledger commit failed after settlement ${txHash}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      respond(200, {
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
      try {
        await ledger.release(agentKey, reservationId);
      } catch {
        // A failed release frees itself when the reservation expires.
      }
      console.error(
        `[rootline-merchant-pay] payment failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      respond(502, {
        error: 'PAYMENT_FAILED',
        explanation: 'The payment could not be verified and settled on testnet. Nothing was marked paid.',
      });
      return;
    }
  };
}

/** Default export: the live handler, reading the public testnet registry. */
export default createMerchantPayHandler({ client: new RegistryClient() });
