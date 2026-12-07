/**
 * POST /api/contract-purchase — one merchant purchase that settles
 * through the contract wallet, in a single call.
 *
 * The merchant-pay endpoint settles from a sponsored payer account;
 * this endpoint settles from the spend-wallet contract instead, so the
 * contract's on-chain budget is what bounds the spend. The sequence:
 *
 *   1. Verify the passport chain through the existing verifier, at the
 *      amount actually charged, and issue a signed authorisation
 *      through the contract-approve logic (imported, never over HTTP),
 *      for the CONFIGURED contract only. The Part A binding applies:
 *      a request for any other contract is refused before signing.
 *   2. Check the facilitator daily cap before submitting: the
 *      facilitator pays the reserve and settle gas, so its spend today
 *      plus a conservative gas estimate must fit under the cap.
 *   3. Check the contract holds the 1 CCD and the agent's budget
 *      covers it (total, per transaction maximum, daily limit, not
 *      revoked, contract not paused). All read live from the contract.
 *   4. Submit reserve to the contract, then settle, both signed by
 *      the facilitator. The contract requires the reserve sender to be
 *      the agent account in the authorisation, so the endpoint refuses
 *      with 502 when the verified agent wallet is not the facilitator
 *      instead of paying a fee for a call the contract must reject.
 *   5. Return the reserve and settle transaction hashes with the
 *      contract address and the budget state before and after.
 *
 * Fixed for the demo: amount 1 test CCD, recipient the human root
 * account (the demo merchant), action MAKE_PURCHASE, resource id
 * `contract-purchase`. Nothing about the amount or the recipient comes
 * from the request: the caller supplies only the agent and the
 * passport chain.
 *
 * Idempotent exactly like merchant-pay: an Idempotency-Key header (or
 * the idempotencyKey body field) is bound to the canonical hash of the
 * request that first used it. The same key with different contents
 * answers 409 IDEMPOTENCY_KEY_CONFLICT; the same key with the same
 * contents replays the recorded purchase without spending again. Only
 * a completed purchase is recorded: a denial or a failure is re-run,
 * because the budget or the cap may have changed since.
 *
 * Fail closed throughout: any step that cannot be verified answers
 * with a reason and spends nothing. A settle rejection is reported
 * with the reservation id and a release is attempted to free the
 * budget; a settle whose outcome is unknown (transport failure) is
 * reported as unknown with the reservation id, and no release is
 * attempted, because the settle may in fact have landed.
 *
 * The live purchase agent is facilitator-rooted, so its agent wallet
 * is the facilitator account. The four demo agents are never used
 * here, and the purchase never touches them.
 */
import { z } from 'zod';
import canonicalize from 'canonicalize';
import { createHash } from 'node:crypto';
import { RegistryClient, tokenIdFromHex } from '../src/registry/client.js';
import {
  MAX_PASSPORT_CHAIN_LENGTH,
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';
import {
  SPEND_WALLET_CONTRACT_ENV,
  issueContractAuthorisation,
  spendWalletContractFromEnv,
  type ContractApproveClient,
} from './contract-approve.js';
import {
  FACILITATOR_DAILY_CAP_ENV,
  FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD,
  checkDailySpendCap,
  createIdempotencyStore,
  type MerchantPayIdempotencyStore,
  type MerchantPaySpendReader,
} from './merchant-pay.js';
import {
  dailyCapMicroCcdFromEnv,
  fetchTodaysSpendMicroCcd,
} from '../src/spend-ledger/spend-cap.js';
import { DEFAULT_WALLET_PROXY_URL } from '../src/registry/client.js';
import { passportSchema, tokenAddressSchema } from '../src/verifier/mcp.js';
import type { Passport } from '../src/passport/types.js';
import {
  createGrpcWebSpendWalletSubmitter,
  readSpendWalletBudget,
  readSpendWalletStatus,
  releaseSpend,
  reserveSpend,
  settleSpend,
  type SpendWalletBudget,
  type SpendWalletStatus,
  type SpendWalletSubmitter,
} from '../src/contract-wallet/submit.js';

/** The demo merchant: the human root account, paid by the contract. */
export const CONTRACT_PURCHASE_MERCHANT = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
/** Fixed purchase amount: 1 test CCD. */
export const CONTRACT_PURCHASE_AMOUNT_CCD = 1;
export const CONTRACT_PURCHASE_AMOUNT_MICROCCD = 1_000_000n;
/** Fixed action and resource id for the authorisation. */
export const CONTRACT_PURCHASE_ACTION = 'MAKE_PURCHASE';
export const CONTRACT_PURCHASE_RESOURCE_ID = 'contract-purchase';
/** Conservative gas estimate for reserve plus settle, in microCCD.
 * Measured live: reserve 18.15 CCD, settle 16.48 CCD, 34.63 CCD
 * together. 50 CCD leaves headroom for a busier block. The
 * facilitator cap check reserves this before submitting. */
export const ESTIMATED_PURCHASE_GAS_MICROCCD = 50_000_000n;
/**
 * Measured energy price, in microCCD per NRG: 0.010553 CCD, stable
 * across every measured call in the contract proof (register 2179
 * NRG for 22.995257 CCD, settle 1562 NRG for 16.483980 CCD).
 */
export const ENERGY_PRICE_MICROCCD_PER_NRG = 10_553n;
/**
 * The node refuses a submission whose worst-case fee exceeds the
 * sender balance. The worst case is the TOTAL energy (transaction
 * base energy plus the contract execution cap) times the energy
 * price, so the execution cap is sized from the facilitator's live
 * balance with the base energy subtracted: 90% of the balance,
 * converted to NRG at the measured price, minus the base allowance.
 * 90% absorbs a small price drift; a larger drift fails closed at
 * submission, spending nothing. The cap never exceeds the 5,000 NRG
 * submitter default. Sizing without the base allowance was refused
 * live on 2026-12-07 (balance 36.46 CCD, cap 3,109 NRG).
 */
export const MAX_SPEND_WALLET_ENERGY = 5_000n;
/** Allowance for the transaction base energy the node adds on top of
 * the execution cap. A small contract update measured 1,190 NRG total
 * (setBudget, 57-byte message); 1,000 NRG covers the base share of a
 * reserve or settle call with its 344-byte message. */
export const BASE_ENERGY_ALLOWANCE = 1_000n;
/**
 * Minimum viable execution cap. Reserve uses about 1,720 NRG total
 * and settle about 1,562 NRG total measured, so 1,700 NRG of
 * execution headroom is generous; below it a call is refused with
 * 502 instead of paying a fee for a call the node must reject.
 */
export const MIN_SPEND_WALLET_ENERGY = 1_700n;

/**
 * Size the execution energy cap for one call from the sender's live
 * balance. Null when the balance cannot size a viable cap: the
 * caller must refuse instead of submitting.
 */
export function energyCapForBalance(balanceMicroCcd: bigint): bigint | null {
  const cap =
    (balanceMicroCcd * 9n) / 10n / ENERGY_PRICE_MICROCCD_PER_NRG -
    BASE_ENERGY_ALLOWANCE;
  if (cap < MIN_SPEND_WALLET_ENERGY) return null;
  return cap > MAX_SPEND_WALLET_ENERGY ? MAX_SPEND_WALLET_ENERGY : cap;
}

/** Read one account's balance from the wallet proxy, in microCCD. */
export async function fetchBalanceMicroCcd(
  accountAddress: string,
  proxyUrl: string = DEFAULT_WALLET_PROXY_URL,
): Promise<bigint> {
  const res = await fetch(`${proxyUrl}/v0/accBalance/${accountAddress}`);
  if (!res.ok) {
    throw new Error(`GET ${proxyUrl}/v0/accBalance/${accountAddress} returned HTTP ${res.status}`);
  }
  const data = (await res.json()) as { currentBalance?: { accountAmount?: unknown } };
  const raw = data?.currentBalance?.accountAmount;
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
    throw new Error(`accBalance for ${accountAddress} did not carry an accountAmount`);
  }
  return BigInt(raw);
}

const HEX64 = /^[0-9a-fA-F]{64}$/;

const contractPurchaseBody = z.object({
  agent: tokenAddressSchema,
  passports: z.array(passportSchema).min(1).max(MAX_PASSPORT_CHAIN_LENGTH),
  /** Optional idempotency key in the body; the Idempotency-Key header wins. */
  idempotencyKey: z.string().min(1).max(256).optional(),
});

export interface ContractPurchaseDeps {
  client?: ContractApproveClient;
  env?: NodeJS.ProcessEnv;
  submitter?: SpendWalletSubmitter;
  getSpend?: MerchantPaySpendReader;
  /** Read one account's balance in microCCD. Defaults to the wallet proxy accBalance read. */
  getBalance?: (accountAddress: string) => Promise<bigint>;
  idempotencyStore?: MerchantPayIdempotencyStore;
  nowMs?: () => number;
}

export interface ContractPurchaseConfig {
  facilitatorAddress: string;
  facilitatorPrivateKey: string;
}

/** Read the facilitator signing pair from the environment. Null when missing or malformed. */
export function facilitatorConfigFromEnv(env: NodeJS.ProcessEnv): ContractPurchaseConfig | null {
  const facilitatorAddress = env['CCD_FACILITATOR_ADDRESS'];
  const facilitatorPrivateKey = env['CCD_FACILITATOR_PRIVATE_KEY'];
  if (
    typeof facilitatorAddress !== 'string' ||
    facilitatorAddress.length === 0 ||
    typeof facilitatorPrivateKey !== 'string' ||
    !HEX64.test(facilitatorPrivateKey)
  ) {
    return null;
  }
  return { facilitatorAddress, facilitatorPrivateKey };
}

/** Canonical hash of a purchase request: the agent plus the passport chain. */
export function contractPurchaseRequestHash(agent: unknown, passports: unknown): string {
  const text = canonicalize({ agent, passports });
  if (text === undefined) throw new Error('contract-purchase request cannot be canonicalised');
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function budgetJson(budget: SpendWalletBudget): Record<string, string | boolean> {
  return {
    totalMicroCcd: budget.totalMicroCcd.toString(),
    perTxMaxMicroCcd: budget.perTxMaxMicroCcd.toString(),
    dailyLimitMicroCcd: budget.dailyLimitMicroCcd.toString(),
    spentMicroCcd: budget.spentMicroCcd.toString(),
    dailySpentMicroCcd: budget.dailySpentMicroCcd.toString(),
    reservedMicroCcd: budget.reservedMicroCcd.toString(),
    revoked: budget.revoked,
  };
}

function statusJson(status: SpendWalletStatus): Record<string, string | boolean> {
  return {
    paused: status.paused,
    balanceMicroCcd: status.balanceMicroCcd.toString(),
    verifierPublicKey: status.verifierPublicKey,
    nextReservationId: status.nextReservationId.toString(),
  };
}

const defaultIdempotencyStore = createIdempotencyStore();

export function createContractPurchaseHandler(deps: ContractPurchaseDeps = {}) {
  const env = deps.env ?? process.env;
  const client = deps.client ?? new RegistryClient();
  const submitter = deps.submitter ?? createGrpcWebSpendWalletSubmitter();
  const getSpend = deps.getSpend ?? fetchTodaysSpendMicroCcd;
  const getBalance =
    deps.getBalance ??
    ((accountAddress: string) =>
      fetchBalanceMicroCcd(
        accountAddress,
        env['CONCORDIUM_WALLET_PROXY_URL'] ?? DEFAULT_WALLET_PROXY_URL,
      ));
  const idempotencyStore = deps.idempotencyStore ?? defaultIdempotencyStore;
  const nowMs = deps.nowMs ?? Date.now;

  return async (req: any, res: any) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type, idempotency-key');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    if (req.method === 'GET') {
      const contract = spendWalletContractFromEnv(env);
      res.status(200).json({
        service: 'rootline-contract-purchase',
        network: 'concordium-testnet',
        amountCcd: CONTRACT_PURCHASE_AMOUNT_CCD,
        merchant: CONTRACT_PURCHASE_MERCHANT,
        contract:
          contract === null
            ? null
            : { index: Number(contract.index), subindex: Number(contract.subindex) },
        facilitatorDailyCapCcd: Number(
          (dailyCapMicroCcdFromEnv(env, FACILITATOR_DAILY_CAP_ENV) ??
            FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD) / 1_000_000n,
        ),
      });
      return;
    }

    if (req.method !== 'POST') {
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED',
        explanation: 'Use GET for status or POST to settle one purchase through the contract wallet.',
      });
      return;
    }

    if (requestBodyTooLarge(req.body)) {
      res.status(413).json({
        error: 'REQUEST_TOO_LARGE',
        explanation: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`,
      });
      return;
    }

    const parsed = contractPurchaseBody.safeParse(req.body);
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
    const { agent, passports } = parsed.data;

    // Idempotency, exactly like merchant-pay: the key is bound to the
    // request that first used it. A replay returns the recorded
    // purchase; a conflict is refused before anything is verified.
    const idempotencyKey =
      typeof req.headers?.['idempotency-key'] === 'string'
        ? req.headers['idempotency-key']
        : (parsed.data.idempotencyKey ?? null);
    const requestHash = contractPurchaseRequestHash(agent, passports);
    if (idempotencyKey !== null) {
      const recorded = idempotencyStore.get(idempotencyKey);
      if (recorded !== undefined) {
        if (recorded.requestHash !== requestHash) {
          res.status(409).json({
            error: 'IDEMPOTENCY_KEY_CONFLICT',
            explanation:
              'This idempotency key was already used for a different purchase request. Use a fresh key.',
          });
          return;
        }
        res.status(recorded.status).json(recorded.body);
        return;
      }
    }

    const configured = spendWalletContractFromEnv(env);
    if (configured === null) {
      res.status(503).json({
        error: 'SPEND_WALLET_NOT_CONFIGURED',
        explanation:
          'The spend-wallet contract is not configured on this deployment, so no purchase can settle through it.',
      });
      return;
    }
    const contract = { index: BigInt(configured.index), subindex: BigInt(configured.subindex) };

    const facilitator = facilitatorConfigFromEnv(env);
    if (facilitator === null) {
      res.status(503).json({
        error: 'FACILITATOR_NOT_CONFIGURED',
        explanation:
          'The facilitator signing pair is not configured on this deployment, so no contract call can be submitted.',
      });
      return;
    }

    // Step 1: verify the chain and issue the authorisation, for the
    // configured contract only. The binding is enforced inside
    // issueContractAuthorisation; the fixed fields here are what the
    // demo purchase always is.
    const issued = await issueContractAuthorisation(
      { client, env, nowMs },
      {
        agent,
        action: CONTRACT_PURCHASE_ACTION,
        amountCcd: CONTRACT_PURCHASE_AMOUNT_CCD,
        recipient: CONTRACT_PURCHASE_MERCHANT,
        walletContract: { index: Number(contract.index), subindex: Number(contract.subindex) },
        resourceId: CONTRACT_PURCHASE_RESOURCE_ID,
        passports: passports as Passport[],
      },
    );
    if (issued.kind === 'error') {
      res.status(issued.status).json({ error: issued.error, explanation: issued.explanation });
      return;
    }
    if (issued.kind === 'deny') {
      res.status(200).json({
        decision: 'DENY',
        reason: issued.reason,
        explanation: issued.explanation,
        paid: false,
      });
      return;
    }

    // The contract requires the reserve sender to be the agent account
    // in the authorisation. Refuse here, before paying any fee, when
    // the verified agent wallet is not the facilitator.
    if (issued.authorisation.agentAccount !== facilitator.facilitatorAddress) {
      res.status(502).json({
        error: 'CONTRACT_SENDER_MISMATCH',
        explanation:
          'The verified agent wallet is not the facilitator account, so the contract would reject the reserve. No fee was spent.',
      });
      return;
    }

    // Step 2: the facilitator daily cap, before submitting. The
    // facilitator pays the reserve and settle gas; the 1 CCD itself
    // comes from the contract balance, not the facilitator.
    const capMicroCcd =
      dailyCapMicroCcdFromEnv(env, FACILITATOR_DAILY_CAP_ENV) ??
      FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD;
    const cap = await checkDailySpendCap(
      getSpend,
      facilitator.facilitatorAddress,
      capMicroCcd,
      ESTIMATED_PURCHASE_GAS_MICROCCD,
      'facilitator',
    );
    if (!cap.allowed) {
      res.status(cap.status ?? 429).json(cap.body);
      return;
    }

    // Step 3: the contract must hold the 1 CCD and the agent budget
    // must cover it. Both are read live; a read failure fails closed.
    let statusBefore: SpendWalletStatus;
    let budgetBefore: SpendWalletBudget;
    try {
      statusBefore = await readSpendWalletStatus(submitter, contract);
      budgetBefore = await readSpendWalletBudget(
        submitter,
        contract,
        tokenIdFromHex(agent.tokenId),
      );
    } catch (error) {
      console.error(
        `[rootline-contract-purchase] contract read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'CONTRACT_UNAVAILABLE',
        explanation: 'The contract wallet could not be read. Failing closed.',
      });
      return;
    }
    if (statusBefore.paused) {
      res.status(200).json({
        decision: 'DENY',
        reason: 'CONTRACT_PAUSED',
        explanation: 'The spend-wallet contract is paused, so no purchase can settle through it.',
        paid: false,
      });
      return;
    }
    if (statusBefore.balanceMicroCcd < CONTRACT_PURCHASE_AMOUNT_MICROCCD) {
      res.status(200).json({
        decision: 'DENY',
        reason: 'CONTRACT_INSUFFICIENT_BALANCE',
        explanation: `The contract holds ${statusBefore.balanceMicroCcd.toString()} microCCD, less than the 1 CCD purchase.`,
        paid: false,
      });
      return;
    }
    if (budgetBefore.revoked) {
      res.status(200).json({
        decision: 'DENY',
        reason: 'AGENT_REVOKED',
        explanation: 'The agent budget is revoked in the contract, so no purchase can settle for it.',
        paid: false,
      });
      return;
    }
    if (CONTRACT_PURCHASE_AMOUNT_MICROCCD > budgetBefore.perTxMaxMicroCcd) {
      res.status(200).json({
        decision: 'DENY',
        reason: 'EXCEEDS_PER_TX_MAX',
        explanation: 'The 1 CCD purchase exceeds the agent per transaction maximum in the contract.',
        paid: false,
      });
      return;
    }
    if (budgetBefore.spentMicroCcd + CONTRACT_PURCHASE_AMOUNT_MICROCCD > budgetBefore.totalMicroCcd) {
      res.status(200).json({
        decision: 'DENY',
        reason: 'BUDGET_EXCEEDED',
        explanation: 'The 1 CCD purchase exceeds the agent remaining budget in the contract.',
        paid: false,
      });
      return;
    }
    if (
      budgetBefore.dailySpentMicroCcd + CONTRACT_PURCHASE_AMOUNT_MICROCCD >
      budgetBefore.dailyLimitMicroCcd
    ) {
      res.status(200).json({
        decision: 'DENY',
        reason: 'DAILY_LIMIT_EXCEEDED',
        explanation: 'The 1 CCD purchase exceeds the agent daily limit in the contract.',
        paid: false,
      });
      return;
    }

    // Step 4: reserve, then settle. Each call's energy cap is sized
    // from the facilitator's live balance, read fresh before the call
    // (see energyCapForBalance): a cap whose worst-case fee exceeds
    // the balance is refused by the node, so a balance that cannot
    // size a viable cap refuses here, before any fee is spent.
    let reserveCap: bigint;
    try {
      const balance = await getBalance(facilitator.facilitatorAddress);
      const cap = energyCapForBalance(balance);
      if (cap === null) {
        res.status(502).json({
          error: 'INSUFFICIENT_BALANCE_FOR_GAS',
          explanation: `The facilitator balance (${balance.toString()} microCCD) cannot size a viable energy cap for the reserve, so the purchase is refused before any fee is spent.`,
          paid: false,
        });
        return;
      }
      reserveCap = cap;
    } catch (error) {
      console.error(
        `[rootline-contract-purchase] facilitator balance read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'CONTRACT_BALANCE_UNAVAILABLE',
        explanation: 'The facilitator balance could not be read, so the energy cap cannot be sized. Failing closed.',
        paid: false,
      });
      return;
    }

    let reserved;
    try {
      reserved = await reserveSpend(submitter, {
        sender: facilitator.facilitatorAddress,
        signerKeyHex: facilitator.facilitatorPrivateKey,
        contract,
        authorisation: issued.authorisation,
        signatureHex: issued.signature,
        maxEnergy: reserveCap,
      });
    } catch (error) {
      console.error(
        `[rootline-contract-purchase] reserve submission failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'CONTRACT_SUBMISSION_FAILED',
        explanation: 'The reserve could not be submitted. No CCD moved; the purchase did not settle.',
      });
      return;
    }
    if (!reserved.ok) {
      res.status(502).json({
        error: 'CONTRACT_RESERVE_REJECTED',
        explanation: `The contract rejected the reserve: ${reserved.rejectReason}. Fee paid for the rejected call only.`,
        reserveTransactionHash: reserved.transactionHash,
        reserveCostMicroCcd: reserved.costMicroCcd.toString(),
        paid: false,
      });
      return;
    }

    let settleCap: bigint;
    try {
      const balance = await getBalance(facilitator.facilitatorAddress);
      const cap = energyCapForBalance(balance);
      if (cap === null) {
        res.status(502).json({
          error: 'INSUFFICIENT_BALANCE_FOR_GAS',
          explanation: `The facilitator balance (${balance.toString()} microCCD) cannot size a viable energy cap for the settle, so the purchase stops with reservation ${reserved.reservationId.toString()} still live. Release it before retrying.`,
          reserveTransactionHash: reserved.transactionHash,
          reservationId: reserved.reservationId.toString(),
          paid: false,
        });
        return;
      }
      settleCap = cap;
    } catch (error) {
      console.error(
        `[rootline-contract-purchase] facilitator balance read failed before settle: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'CONTRACT_SETTLE_UNKNOWN',
        explanation: `The facilitator balance could not be read before the settle, so its outcome is unknown. Reservation ${reserved.reservationId.toString()} may still be live; check it on chain before retrying.`,
        reserveTransactionHash: reserved.transactionHash,
        reservationId: reserved.reservationId.toString(),
        paid: false,
      });
      return;
    }

    let settled;
    try {
      settled = await settleSpend(submitter, {
        sender: facilitator.facilitatorAddress,
        signerKeyHex: facilitator.facilitatorPrivateKey,
        contract,
        reservationId: reserved.reservationId,
        maxEnergy: settleCap,
      });
    } catch (error) {
      console.error(
        `[rootline-contract-purchase] settle submission failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'CONTRACT_SETTLE_UNKNOWN',
        explanation:
          `The settle could not be submitted cleanly, so its outcome is unknown. Reservation ${reserved.reservationId.toString()} may still be live; check it on chain before retrying.`,
        reserveTransactionHash: reserved.transactionHash,
        reservationId: reserved.reservationId.toString(),
        paid: false,
      });
      return;
    }
    if (!settled.ok) {
      let release: { ok: boolean; transactionHash?: string; rejectReason?: string } | null = null;
      try {
        const releaseBalance = await getBalance(facilitator.facilitatorAddress);
        const releaseCap = energyCapForBalance(releaseBalance);
        if (releaseCap !== null) {
          const released = await releaseSpend(submitter, {
            sender: facilitator.facilitatorAddress,
            signerKeyHex: facilitator.facilitatorPrivateKey,
            contract,
            reservationId: reserved.reservationId,
            maxEnergy: releaseCap,
          });
          release = released.ok
            ? { ok: true, transactionHash: released.transactionHash }
            : { ok: false, transactionHash: released.transactionHash, rejectReason: released.rejectReason };
        }
      } catch (error) {
        console.error(
          `[rootline-contract-purchase] release after failed settle failed: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      res.status(502).json({
        error: 'CONTRACT_SETTLE_REJECTED',
        explanation: `The contract rejected the settle: ${settled.rejectReason}. The reservation was ${release?.ok ? 'released' : 'not released'}; check reservation ${reserved.reservationId.toString()} on chain.`,
        reserveTransactionHash: reserved.transactionHash,
        settleTransactionHash: settled.transactionHash,
        reservationId: reserved.reservationId.toString(),
        releaseTransactionHash: release?.transactionHash ?? null,
        paid: false,
      });
      return;
    }

    // Step 5: read the budget and the contract state after settling.
    // A read failure here does not undo the purchase: the hashes are
    // the proof, and the state is reported as unreadable.
    let budgetAfter: SpendWalletBudget | null = null;
    let statusAfter: SpendWalletStatus | null = null;
    try {
      budgetAfter = await readSpendWalletBudget(submitter, contract, tokenIdFromHex(agent.tokenId));
      statusAfter = await readSpendWalletStatus(submitter, contract);
    } catch (error) {
      console.error(
        `[rootline-contract-purchase] post-settle contract read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }

    const body = {
      paid: true,
      decision: 'ALLOW',
      reason: issued.reason,
      explanation: issued.explanation,
      agentTokenId: agent.tokenId,
      amountCcd: CONTRACT_PURCHASE_AMOUNT_CCD,
      recipient: CONTRACT_PURCHASE_MERCHANT,
      contract: { index: Number(contract.index), subindex: Number(contract.subindex) },
      reservationId: reserved.reservationId.toString(),
      reserveTransactionHash: reserved.transactionHash,
      reserveCostMicroCcd: reserved.costMicroCcd.toString(),
      settleTransactionHash: settled.transactionHash,
      settleCostMicroCcd: settled.costMicroCcd.toString(),
      budgetBefore: budgetJson(budgetBefore),
      budgetAfter: budgetAfter === null ? null : budgetJson(budgetAfter),
      contractBalanceBeforeMicroCcd: statusBefore.balanceMicroCcd.toString(),
      contractBalanceAfterMicroCcd:
        statusAfter === null ? null : statusAfter.balanceMicroCcd.toString(),
    };
    if (idempotencyKey !== null) {
      idempotencyStore.set(idempotencyKey, { status: 200, body, requestHash });
    }
    res.status(200).json(body);
  };
}

export default createContractPurchaseHandler();
