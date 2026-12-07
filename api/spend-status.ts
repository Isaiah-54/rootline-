/**
 * GET /api/spend-status — read only budget status for the merchant
 * trigger on the Live flow page.
 *
 * The page must show the remaining budget honestly and say plainly
 * when the trigger is unavailable because a cap is hit, instead of
 * showing a dead button. This endpoint is the read only source for
 * that: today's spend and the daily caps for the facilitator and the
 * payer, both balances, and whether one more Merchant A run fits.
 * It never spends, never signs, never settles, and never returns a
 * secret: the two account addresses are public, the caps are the
 * same public defaults the merchant endpoint enforces.
 *
 * The response also carries a `ledger` section: per-agent settled and
 * reserved spend from the persistent spend ledger
 * (src/spend-ledger/store.ts), one entry per settled payment, each
 * linked to its finalised transaction hash. A missing or unreadable
 * ledger store marks the section unavailable; it never fails the
 * budget read, and the panel says so instead of showing a stale
 * figure.
 *
 * Fail closed: a missing account address in the environment answers
 * 502, and a spend or balance read failure answers 502, never a
 * stale or invented budget. A full transaction listing still inside
 * today means the remaining budget cannot be measured, so the run is
 * reported unavailable rather than guessed.
 *
 * Copy rule: no hyphens or dashes in any user facing string in this
 * module. Code, URLs and file names keep theirs.
 */
import {
  DEFAULT_WALLET_PROXY_URL,
  dailyCapMicroCcdFromEnv,
  fetchTodaysSpendMicroCcd,
  spendDisabled,
} from '../src/spend-ledger/spend-cap.js';
import {
  ESTIMATED_SETTLE_GAS_MICROCCD,
  FACILITATOR_DAILY_CAP_ENV,
  FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD,
  MERCHANT_DAILY_CAP_ENV,
  MERCHANT_DEFAULT_DAILY_CAP_MICROCCD,
  MERCHANT_DISABLED_ENV,
  MERCHANT_PRICE_MICROCCD,
} from './merchant-pay.js';
import {
  createSpendLedger,
  spendLedgerStoreFromEnv,
  type SpendLedger,
} from '../src/spend-ledger/store.js';
import { tokenIdFromHex } from '../src/registry/client.js';

/** The payer price of one Merchant A run, in microCCD (1 test CCD). */
export const SPEND_STATUS_RUN_PRICE_MICROCCD = BigInt(MERCHANT_PRICE_MICROCCD);

/** The facilitator gas reserved for one run, in microCCD. */
export const SPEND_STATUS_RUN_GAS_MICROCCD = ESTIMATED_SETTLE_GAS_MICROCCD;

export interface SpendStatusDeps {
  /** Injectable spend reader for tests. Defaults to the wallet proxy. */
  getSpend?: (address: string) => Promise<{ spentMicroCcd: bigint; pageFullToday: boolean }>;
  /** Injectable balance reader for tests. Defaults to the wallet proxy. */
  getBalance?: (address: string) => Promise<bigint>;
  /** Injectable environment for tests. Defaults to process.env. */
  env?: NodeJS.ProcessEnv;
  walletProxyUrl?: string;
  /**
   * Per-agent spent ledger. Defaults to the Upstash store from the
   * environment; null when the store is not configured. The ledger
   * section is read-only here: a missing or unreadable store marks
   * the section unavailable, it never fails the budget read.
   */
  ledger?: SpendLedger | null;
}

/** Render a microCCD amount as a CCD string with up to 6 decimals. */
export function microCcdToCcdString(micro: bigint): string {
  const negative = micro < 0n;
  const abs = negative ? -micro : micro;
  const whole = abs / 1_000_000n;
  const frac = abs % 1_000_000n;
  const fracStr = frac.toString().padStart(6, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole.toString()}${fracStr === '' ? '' : `.${fracStr}`}`;
}

async function fetchBalanceMicroCcd(
  address: string,
  proxy: string = DEFAULT_WALLET_PROXY_URL,
): Promise<bigint> {
  const res = await fetch(`${proxy}/v0/accBalance/${address}`);
  if (!res.ok) {
    throw new Error(`GET ${proxy}/v0/accBalance/${address} returned HTTP ${res.status}`);
  }
  const data = (await res.json()) as {
    currentBalance?: { accountAmount?: unknown };
  };
  const raw = data?.currentBalance?.accountAmount;
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
    throw new Error(`accBalance for ${address} did not carry an accountAmount`);
  }
  return BigInt(raw);
}

export function createSpendStatusHandler(deps: SpendStatusDeps = {}) {
  const env = deps.env ?? process.env;
  const getSpend =
    deps.getSpend ?? ((address: string) => fetchTodaysSpendMicroCcd(address));
  const getBalance =
    deps.getBalance ??
    ((address: string) => fetchBalanceMicroCcd(address, deps.walletProxyUrl));
  const ledger: SpendLedger | null =
    deps.ledger !== undefined
      ? deps.ledger
      : (() => {
          const store = spendLedgerStoreFromEnv(env);
          return store ? createSpendLedger(store) : null;
        })();
  return async (req: any, res: any) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (req.method !== 'GET') {
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED',
        explanation: 'Use GET for the spend status.',
      });
      return;
    }
    const facilitatorAddress = env['CCD_FACILITATOR_ADDRESS'];
    const payerAddress = env['CCD_PAYER_ADDRESS'];
    if (!facilitatorAddress || !payerAddress) {
      res.status(502).json({
        error: 'PAYMENT_NOT_CONFIGURED',
        explanation: 'The merchant payment accounts are not configured on this deployment.',
      });
      return;
    }
    const disabled = spendDisabled(env, MERCHANT_DISABLED_ENV);
    const facilitatorCap =
      dailyCapMicroCcdFromEnv(env, FACILITATOR_DAILY_CAP_ENV) ??
      FACILITATOR_DEFAULT_DAILY_CAP_MICROCCD;
    const payerCap =
      dailyCapMicroCcdFromEnv(env, MERCHANT_DAILY_CAP_ENV) ??
      MERCHANT_DEFAULT_DAILY_CAP_MICROCCD;
    let facilitatorSpend: { spentMicroCcd: bigint; pageFullToday: boolean };
    let payerSpend: { spentMicroCcd: bigint; pageFullToday: boolean };
    let facilitatorBalance: bigint;
    let payerBalance: bigint;
    try {
      [facilitatorSpend, payerSpend, facilitatorBalance, payerBalance] = await Promise.all([
        getSpend(facilitatorAddress),
        getSpend(payerAddress),
        getBalance(facilitatorAddress),
        getBalance(payerAddress),
      ]);
    } catch (error) {
      res.status(502).json({
        error: 'SPEND_STATUS_UNAVAILABLE',
        explanation: `The spend status could not be read: ${error instanceof Error ? error.message : String(error)}. No budget is shown rather than a stale one.`,
      });
      return;
    }
    const facilitatorRemaining = facilitatorCap - facilitatorSpend.spentMicroCcd;
    const payerRemaining = payerCap - payerSpend.spentMicroCcd;
    // Per-agent settled spend, from the ledger. A missing or unreadable
    // store marks the section unavailable; it never fails the budget
    // read, and the panel says so instead of showing a stale figure.
    let ledgerSection: {
      available: boolean;
      perAgent: Array<{
        agent: string;
        tokenId: string;
        settledCcd: string;
        reservedCcd: string;
        settledMicroCcd: string;
        reservedMicroCcd: string;
        entries: Array<{
          txHash: string;
          amountCcd: string;
          amountMicroCcd: string;
          timestamp: string;
          datasetId?: string;
          source: string;
        }>;
      }>;
    } = { available: false, perAgent: [] };
    if (ledger !== null) {
      try {
        const agents = await ledger.listAgents();
        const perAgent = [];
        for (const agent of agents) {
          const [settled, reserved, entries] = await Promise.all([
            ledger.settledMicroCcd(agent),
            ledger.reservedMicroCcd(agent),
            ledger.listSettled(agent),
          ]);
          const tokenHex = agent.split(',')[2] ?? '';
          let tokenId = tokenHex;
          try {
            tokenId = tokenIdFromHex(tokenHex).toString();
          } catch {
            // Keep the raw form: the panel still shows the agent key.
          }
          perAgent.push({
            agent,
            tokenId,
            settledCcd: microCcdToCcdString(settled),
            reservedCcd: microCcdToCcdString(reserved),
            settledMicroCcd: settled.toString(),
            reservedMicroCcd: reserved.toString(),
            entries: entries.map((entry) => ({
              txHash: entry.txHash,
              amountCcd: microCcdToCcdString(entry.amountMicroCcd),
              amountMicroCcd: entry.amountMicroCcd.toString(),
              timestamp: entry.timestamp,
              ...(entry.datasetId !== undefined ? { datasetId: entry.datasetId } : {}),
              source: entry.source,
            })),
          });
        }
        ledgerSection = { available: true, perAgent };
      } catch {
        ledgerSection = { available: false, perAgent: [] };
      }
    }
    let canRunMerchantA = true;
    let unavailableReason: string | null = null;
    if (disabled) {
      canRunMerchantA = false;
      unavailableReason = 'The merchant is switched off by the operator kill switch.';
    } else if (facilitatorSpend.pageFullToday || payerSpend.pageFullToday) {
      canRunMerchantA = false;
      unavailableReason =
        'The spend today cannot be measured, so the remaining budget is unknown.';
    } else if (facilitatorRemaining < SPEND_STATUS_RUN_GAS_MICROCCD) {
      canRunMerchantA = false;
      unavailableReason = 'The facilitator daily cap does not leave room for one more run.';
    } else if (payerRemaining < SPEND_STATUS_RUN_PRICE_MICROCCD) {
      canRunMerchantA = false;
      unavailableReason = 'The payer daily cap does not leave room for one more run.';
    } else if (facilitatorBalance < SPEND_STATUS_RUN_GAS_MICROCCD) {
      canRunMerchantA = false;
      unavailableReason = 'The facilitator balance does not cover the gas for one more run.';
    } else if (payerBalance < SPEND_STATUS_RUN_PRICE_MICROCCD) {
      canRunMerchantA = false;
      unavailableReason = 'The payer balance does not cover one more 1 test CCD payment.';
    }
    res.status(200).json({
      service: 'rootline-spend-status',
      status: 'ok',
      network: 'concordium-testnet',
      merchantDisabled: disabled,
      facilitator: {
        address: facilitatorAddress,
        spentTodayCcd: microCcdToCcdString(facilitatorSpend.spentMicroCcd),
        capCcd: microCcdToCcdString(facilitatorCap),
        remainingCcd: microCcdToCcdString(facilitatorRemaining),
        balanceCcd: microCcdToCcdString(facilitatorBalance),
      },
      payer: {
        address: payerAddress,
        spentTodayCcd: microCcdToCcdString(payerSpend.spentMicroCcd),
        capCcd: microCcdToCcdString(payerCap),
        remainingCcd: microCcdToCcdString(payerRemaining),
        balanceCcd: microCcdToCcdString(payerBalance),
      },
      runCostCcd: {
        payer: microCcdToCcdString(SPEND_STATUS_RUN_PRICE_MICROCCD),
        facilitatorGasEstimate: microCcdToCcdString(SPEND_STATUS_RUN_GAS_MICROCCD),
      },
      ledger: ledgerSection,
      canRunMerchantA,
      unavailableReason,
    });
  };
}

/** Default export: the live handler, reading the wallet proxy. */
export default createSpendStatusHandler();
