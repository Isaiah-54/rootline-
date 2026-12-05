/**
 * Shared spend protection for the spend endpoints (api/anchor.ts,
 * api/merchant-pay.ts). All of it is chain-derived and durable: the
 * daily spend is read off the account's own transactions through the
 * wallet proxy, so it survives serverless instance recycling. There
 * is no in-memory spend ledger anywhere in this file.
 *
 * Two guards live here:
 *   1. Kill switch: an env var set to '1' disables the endpoint
 *      outright (ROOTLINE_ANCHOR_DISABLED, ROOTLINE_MERCHANT_DISABLED).
 *      The operator sets it in Vercel; no code change, no redeploy of
 *      the check itself is needed beyond the env var.
 *   2. Daily spend cap: the sum of the account's outgoing spend
 *      (microCCD, from the `total` field of the wallet-proxy listing)
 *      whose blockTime falls in the current UTC day. A page of 100
 *      transactions is read newest first; a day with more sends than
 *      that is already far past any sane cap, so a full page whose
 *      oldest entry is still today counts as cap-reached.
 *
 * When the proxy cannot be read the caller must fail closed (502):
 * a cap that cannot be measured is not a cap.
 */
export const DEFAULT_WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';

/** One entry of the wallet-proxy /v0/accTransactions listing. */
export interface ProxyTransaction {
  blockTime?: number;
  cost?: string;
  total?: string;
  transactionHash?: string;
  details?: { type?: string };
}

/** Start of the UTC day containing nowMs, in milliseconds. */
export function utcDayStartMs(nowMs: number): number {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
}

/**
 * Sum the outgoing spend (microCCD) of the transactions in a proxy
 * listing whose blockTime falls in the current UTC day. Pure function,
 * unit tested. `total` is negative for sends (for example "-5218732"
 * for one 5.218732 CCD anchor fee); receives and zero-value entries
 * add nothing.
 */
export function sumTodaysSpendMicroCcd(
  transactions: ProxyTransaction[],
  nowMs: number,
): bigint {
  const dayStartSec = utcDayStartMs(nowMs) / 1000;
  let sum = 0n;
  for (const tx of transactions) {
    if (typeof tx.blockTime !== 'number') continue;
    if (tx.blockTime < dayStartSec) continue;
    let total = 0n;
    try {
      total = typeof tx.total === 'string' ? BigInt(tx.total) : 0n;
    } catch {
      total = 0n;
    }
    if (total < 0n) sum += -total;
  }
  return sum;
}

/** True when the listing page is full and its oldest entry is still today. */
export function listingSuggestsMoreToday(
  transactions: ProxyTransaction[],
  nowMs: number,
): boolean {
  if (transactions.length < 100) return false;
  const dayStartSec = utcDayStartMs(nowMs) / 1000;
  const oldest = transactions[transactions.length - 1];
  return typeof oldest?.blockTime === 'number' && oldest.blockTime >= dayStartSec;
}

export interface FetchTodaysSpendOptions {
  walletProxyUrl?: string;
  nowMs?: number;
  /** Injectable JSON fetch for tests. Defaults to global fetch with a 20s timeout. */
  fetchJson?: (url: string) => Promise<unknown>;
}

async function defaultFetchJson(url: string): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) throw new Error(`GET ${url} returned HTTP ${res.status}`);
    return (await res.json()) as unknown;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Read an account's spend in the current UTC day (microCCD) from the
 * wallet proxy. Throws when the proxy cannot be read: the caller must
 * fail closed. Returns the summed spend plus whether the listing
 * suggests more sends today than the page holds.
 */
export async function fetchTodaysSpendMicroCcd(
  accountAddress: string,
  options: FetchTodaysSpendOptions = {},
): Promise<{ spentMicroCcd: bigint; pageFullToday: boolean }> {
  const proxy = options.walletProxyUrl ?? DEFAULT_WALLET_PROXY_URL;
  const nowMs = options.nowMs ?? Date.now();
  const fetchJson = options.fetchJson ?? defaultFetchJson;
  const data = (await fetchJson(
    `${proxy}/v0/accTransactions/${accountAddress}?limit=100&order=descending`,
  )) as { transactions?: ProxyTransaction[] };
  const transactions = Array.isArray(data.transactions) ? data.transactions : [];
  return {
    spentMicroCcd: sumTodaysSpendMicroCcd(transactions, nowMs),
    pageFullToday: listingSuggestsMoreToday(transactions, nowMs),
  };
}

/** Kill switch: true only when the named env var is exactly '1'. */
export function spendDisabled(env: NodeJS.ProcessEnv, name: string): boolean {
  return env[name] === '1';
}

/**
 * Read a daily cap in CCD from the environment. Returns null when the
 * variable is unset (no cap configured — the caller decides the
 * default); returns null and logs when it is set but not a positive
 * number, so a typo never silently disables the cap.
 */
export function dailyCapMicroCcdFromEnv(
  env: NodeJS.ProcessEnv,
  name: string,
  quiet = false,
): bigint | null {
  const raw = env[name];
  if (raw === undefined || raw === '') return null;
  const ccd = Number(raw);
  if (!Number.isFinite(ccd) || ccd <= 0) {
    if (!quiet) {
      console.error(`[rootline-spend-cap] ${name} is not a positive number; ignoring it.`);
    }
    return null;
  }
  return BigInt(Math.round(ccd * 1e6));
}
