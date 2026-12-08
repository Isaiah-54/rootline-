/**
 * Per-agent spent ledger + atomic reservations, backed by a persistent
 * KV store.
 *
 * Two backends, one shape. On Vercel, Upstash Redis REST when the REST
 * url and token are set (the same pair Dissent uses:
 * UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN, or the Vercel KV
 * names KV_REST_API_URL / KV_REST_API_TOKEN). In tests and local dev,
 * an in-memory store with the same semantics.
 *
 * HONESTY RULE: a ledger entry comes ONLY from a settled on-chain
 * payment. Every entry carries its transaction hash, and the entry is
 * recorded idempotently by that hash: a retried payment records once.
 * Nothing here is a self-reported counter.
 *
 * Reservations (the atomic part): a reservation is a key
 * `resv:<agent>:<id>` holding the amount, with a short TTL. The reserve
 * flow is check-after-write: create the reservation key first, then
 * read settled spend plus ALL live reservation keys and compare against
 * the limit. Redis writes are atomic and immediately visible, so the
 * last reserver to read sees every reservation created before its read,
 * and any reservation created after its read sees this one in its own
 * check. Two simultaneous requests can never both pass when their sum
 * exceeds the remaining budget: at most one passes, the other finds the
 * sum over the limit and releases its reservation. The failure mode is
 * over-denial under contention, never over-spend. A reservation that
 * expires (TTL) stops counting, so a stuck reservation frees its amount
 * on its own.
 *
 * Fail closed: every store call throws on failure (a 401, a 400, a
 * timeout, a non-200). Callers that spend money must deny when the
 * store throws; callers that only read must say the figure is
 * unavailable, never show a stale one.
 *
 * Keys:
 *   ledger:entry:<agent>:<txHash>  settled payment entry (JSON), SET NX
 *   resv:<agent>:<reservationId>   live reservation amount (microCCD), TTL
 *
 * Upstash REST paths (docs.upstash.com/redis/features/restapi, confirmed
 * 2026-12-05): commands are path segments in Redis order,
 * `SET foo bar EX 100` -> `/set/foo/bar/EX/100`. Values are URL-encoded
 * path segments; the bearer token goes in the Authorization header.
 */
import { randomUUID } from 'node:crypto';
import {
  evaluateBranchCaps,
  type BranchCap,
  type BranchCapViolation,
  type BranchSpendEntry,
} from './branch-cap.js';

/** One settled payment, recorded by transaction hash. Amounts are microCCD (CCD has 6 decimals). */
export interface SettledPayment {
  /** Registry token address of the agent that spent, e.g. `12802,0,1703`. */
  agent: string;
  amountMicroCcd: bigint;
  /** Finalised on-chain transaction hash. The idempotency key. */
  txHash: string;
  /** ISO timestamp of the settlement. */
  timestamp: string;
  datasetId?: string;
  source: 'merchant-pay' | 'contract-wallet' | 'dataset';
  /**
   * Ledger agent keys of every ancestor above this agent, nearest
   * first, recorded so branch cumulative caps can sum sibling spend
   * against the ancestor limit. Entries recorded before branch caps
   * shipped have none: only the ancestor's own spend counts from
   * those, descendant spend counts from the first entry that carries
   * ancestors.
   */
  ancestors?: string[];
}

/** Low-level KV operations both backends implement. Every call throws on store failure. */
export interface KvStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, opts?: { exSeconds?: number; nx?: boolean }): Promise<boolean>;
  del(key: string): Promise<number>;
  incrBy(key: string, amount: bigint): Promise<bigint>;
  keys(pattern: string): Promise<string[]>;
  expire(key: string, seconds: number): Promise<boolean>;
}

const LEDGER_ENTRY_PREFIX = 'ledger:entry:';
const RESERVATION_PREFIX = 'resv:';
/** Default reservation lifetime: 5 minutes. A stuck reservation frees its amount on its own. */
export const RESERVATION_TTL_SECONDS = 300;

/**
 * Reservation value: JSON amount plus ancestor keys, so a live
 * reservation counts against branch caps before it settles. Values
 * written before branch caps shipped are a plain microCCD integer
 * with no ancestors; both shapes parse.
 */
function reservationToValue(amountMicroCcd: bigint, ancestors: readonly string[]): string {
  return JSON.stringify({ amountMicroCcd: amountMicroCcd.toString(), ancestors: [...ancestors] });
}

function reservationFromValue(
  raw: string,
): { amountMicroCcd: bigint; ancestors: string[] } | null {
  try {
    return { amountMicroCcd: BigInt(raw), ancestors: [] };
  } catch {
    // Not a plain integer: try the JSON shape below.
  }
  try {
    const data = JSON.parse(raw) as Record<string, unknown>;
    if (typeof data.amountMicroCcd !== 'string') return null;
    return {
      amountMicroCcd: BigInt(data.amountMicroCcd),
      ancestors: Array.isArray(data.ancestors)
        ? data.ancestors.filter((a): a is string => typeof a === 'string')
        : [],
    };
  } catch {
    return null;
  }
}

/** Outcome of a branch aware reservation attempt. */
export type ReserveOutcome =
  | { ok: true; reservationId: string }
  | { ok: false; reason: 'SPEND_LIMIT_EXCEEDED' }
  | { ok: false; reason: 'BRANCH_SPEND_LIMIT_EXCEEDED'; violation: BranchCapViolation };

export interface ReserveBranchOptions {
  ttlSeconds?: number;
  /** Every ancestor key above the agent, recorded on the reservation. */
  ancestorKeys?: readonly string[];
  /** Ancestor caps the branch total must stay within. */
  branchCaps?: readonly BranchCap[];
}

function ledgerEntryKey(agent: string, txHash: string): string {
  return `${LEDGER_ENTRY_PREFIX}${agent}:${txHash}`;
}
function reservationKey(agent: string, reservationId: string): string {
  return `${RESERVATION_PREFIX}${agent}:${reservationId}`;
}
function reservationPrefix(agent: string): string {
  return `${RESERVATION_PREFIX}${agent}:`;
}

function entryToJson(entry: SettledPayment): string {
  return JSON.stringify({
    agent: entry.agent,
    amountMicroCcd: entry.amountMicroCcd.toString(),
    txHash: entry.txHash,
    timestamp: entry.timestamp,
    datasetId: entry.datasetId,
    source: entry.source,
    ancestors: entry.ancestors,
  });
}

function entryFromJson(text: string): SettledPayment | null {
  try {
    const data = JSON.parse(text) as Record<string, unknown>;
    if (
      typeof data.agent !== 'string' ||
      typeof data.amountMicroCcd !== 'string' ||
      typeof data.txHash !== 'string' ||
      typeof data.timestamp !== 'string' ||
      (data.source !== 'merchant-pay' && data.source !== 'contract-wallet' && data.source !== 'dataset')
    ) {
      return null;
    }
    return {
      agent: data.agent,
      amountMicroCcd: BigInt(data.amountMicroCcd),
      txHash: data.txHash,
      timestamp: data.timestamp,
      datasetId: typeof data.datasetId === 'string' ? data.datasetId : undefined,
      source: data.source,
      ancestors: Array.isArray(data.ancestors)
        ? data.ancestors.filter((a): a is string => typeof a === 'string')
        : undefined,
    };
  } catch {
    return null;
  }
}

/**
 * Create an in-memory KV store with the same semantics as the Upstash
 * backend (expiry, NX, INCRBY, prefix KEYS). Single process only: for
 * tests and local dev. Production must use the Upstash backend, because
 * serverless instances do not share memory.
 */
export function createMemoryKvStore(): KvStore {
  const entries = new Map<string, { value: string; expiresAtMs: number | null }>();
  const sweep = (nowMs: number): void => {
    for (const [key, entry] of entries) {
      if (entry.expiresAtMs !== null && entry.expiresAtMs <= nowMs) entries.delete(key);
    }
  };
  const live = (key: string, nowMs: number): { value: string } | undefined => {
    const entry = entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAtMs !== null && entry.expiresAtMs <= nowMs) {
      entries.delete(key);
      return undefined;
    }
    return entry;
  };
  return {
    async get(key: string): Promise<string | null> {
      const now = Date.now();
      sweep(now);
      return live(key, now)?.value ?? null;
    },
    async set(key: string, value: string, opts?: { exSeconds?: number; nx?: boolean }): Promise<boolean> {
      const now = Date.now();
      sweep(now);
      if (opts?.nx && live(key, now) !== undefined) return false;
      entries.set(key, {
        value,
        expiresAtMs:
          opts?.exSeconds !== undefined ? now + opts.exSeconds * 1000 : null,
      });
      return true;
    },
    async del(key: string): Promise<number> {
      const now = Date.now();
      sweep(now);
      return entries.delete(key) ? 1 : 0;
    },
    async incrBy(key: string, amount: bigint): Promise<bigint> {
      const now = Date.now();
      sweep(now);
      const current = live(key, now);
      let value = 0n;
      if (current !== undefined) {
        try {
          value = BigInt(current.value);
        } catch {
          throw new Error(`INCRBY on non-integer value at ${key}`);
        }
      }
      const next = value + amount;
      entries.set(key, { value: next.toString(), expiresAtMs: null });
      return next;
    },
    async keys(pattern: string): Promise<string[]> {
      const now = Date.now();
      sweep(now);
      if (!pattern.endsWith(':*')) {
        throw new Error(`only prefix:* patterns are supported, got ${pattern}`);
      }
      const prefix = pattern.slice(0, -1);
      const out: string[] = [];
      for (const key of entries.keys()) {
        if (key.startsWith(prefix)) out.push(key);
      }
      return out;
    },
    async expire(key: string, seconds: number): Promise<boolean> {
      const now = Date.now();
      sweep(now);
      const entry = live(key, now);
      if (!entry) return false;
      entries.set(key, { value: entry.value, expiresAtMs: now + seconds * 1000 });
      return true;
    },
  };
}

/** Upstash Redis REST client: one POST per command, bearer token, 10s timeout. Throws on any failure. */
export function createUpstashKvStore(
  url: string,
  token: string,
  fetchFn: typeof fetch = fetch,
): KvStore {
  const base = url.replace(/\/+$/, '');
  const command = async (segments: string[]): Promise<unknown> => {
    const path = segments.map((s) => encodeURIComponent(s)).join('/');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const res = await fetchFn(`${base}/${path}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
        signal: controller.signal,
      });
      const data = (await res.json()) as { result?: unknown; error?: string };
      if (!res.ok || typeof data.error === 'string') {
        throw new Error(
          `Upstash ${segments[0]} failed: HTTP ${res.status}${data.error ? ` ${data.error}` : ''}`,
        );
      }
      return data.result ?? null;
    } finally {
      clearTimeout(timer);
    }
  };
  const asString = (value: unknown): string | null => {
    if (value === null || value === undefined) return null;
    if (typeof value === 'string') return value;
    return String(value);
  };
  return {
    async get(key: string): Promise<string | null> {
      return asString(await command(['get', key]));
    },
    async set(key: string, value: string, opts?: { exSeconds?: number; nx?: boolean }): Promise<boolean> {
      const segments = ['set', key, value];
      if (opts?.exSeconds !== undefined) segments.push('EX', String(opts.exSeconds));
      if (opts?.nx) segments.push('NX');
      const result = await command(segments);
      // SET with NX returns null when the key already exists; plain SET returns "OK".
      return result === 'OK';
    },
    async del(key: string): Promise<number> {
      const result = await command(['del', key]);
      return typeof result === 'number' ? result : 0;
    },
    async incrBy(key: string, amount: bigint): Promise<bigint> {
      const result = await command(['incrby', key, amount.toString()]);
      if (typeof result === 'number') return BigInt(result);
      if (typeof result === 'string') return BigInt(result);
      throw new Error(`INCRBY ${key} returned an unexpected result`);
    },
    async keys(pattern: string): Promise<string[]> {
      const result = await command(['keys', pattern]);
      if (!Array.isArray(result)) return [];
      return result.filter((v): v is string => typeof v === 'string');
    },
    async expire(key: string, seconds: number): Promise<boolean> {
      const result = await command(['expire', key, String(seconds)]);
      return result === 1;
    },
  };
}

/**
 * Read the Upstash (or Vercel KV) credentials from the environment.
 * Returns null when either is missing: the caller then treats the
 * ledger as unavailable and fails closed. Logs only the missing NAME,
 * never a value.
 */
export function spendLedgerStoreFromEnv(env: NodeJS.ProcessEnv): KvStore | null {
  const url = env['UPSTASH_REDIS_REST_URL'] ?? env['KV_REST_API_URL'];
  const token = env['UPSTASH_REDIS_REST_TOKEN'] ?? env['KV_REST_API_TOKEN'];
  if (!url || !token) return null;
  return createUpstashKvStore(url, token);
}

/** The per-agent spent ledger and reservation book, on top of a KvStore. */
export interface SpendLedger {
  /** Record a settled payment. Idempotent by txHash: returns true only when newly recorded. */
  recordSettled(entry: SettledPayment): Promise<boolean>;
  /** Total settled microCCD for an agent, summed from the recorded entries (never a separate counter, so it cannot drift). */
  settledMicroCcd(agent: string): Promise<bigint>;
  /** All settled entries for an agent, oldest first. */
  listSettled(agent: string): Promise<SettledPayment[]>;
  /**
   * Atomically reserve `amountMicroCcd` against the agent's remaining
   * budget (`limitMicroCcd` minus settled minus live reservations).
   * A null limit means no limit: the reservation always succeeds.
   * Returns the reservation id, or null when the budget does not allow
   * it. Throws when the store fails: the caller must deny, not pay.
   */
  reserve(
    agent: string,
    amountMicroCcd: bigint,
    limitMicroCcd: bigint | null,
    ttlSeconds?: number,
  ): Promise<string | null>;
  /** Release a reservation, freeing its amount. */
  release(agent: string, reservationId: string): Promise<void>;
  /** Refresh a reservation's TTL (call before a slow settle). Returns false when the reservation is gone. */
  refreshReservation(agent: string, reservationId: string, ttlSeconds?: number): Promise<boolean>;
  /** Convert a reservation into a settled entry after finalisation. Idempotent by txHash. */
  commitReservation(agent: string, reservationId: string, entry: SettledPayment): Promise<boolean>;
  /** Live (unexpired) reserved microCCD for an agent. */
  reservedMicroCcd(agent: string): Promise<bigint>;
  /** Agent keys that have at least one settled entry, sorted. */
  listAgents(): Promise<string[]>;
  /**
   * Settled plus live reserved microCCD counting against an ancestor
   * branch cap: the ancestor's own spend plus every recorded
   * descendant spend carrying the ancestor key. Throws on store
   * failure: the caller must deny, not pay.
   */
  branchMicroCcd(ancestor: string): Promise<bigint>;
  /**
   * Reserve against the per-agent budget and every ancestor branch
   * cap in one check-after-write step: the reservation (with its
   * ancestor keys) is written first, then settled plus all live
   * reservations are summed per agent and per branch. Two siblings
   * reserving at once can never both pass when their sum breaks the
   * parent cap: the last to read sees both reservations. A refusal
   * releases the reservation and names the reason. Throws on store
   * failure: the caller must deny, not pay.
   */
  reserveWithBranchCaps(
    agent: string,
    amountMicroCcd: bigint,
    limitMicroCcd: bigint | null,
    options?: ReserveBranchOptions,
  ): Promise<ReserveOutcome>;
}

export function createSpendLedger(store: KvStore): SpendLedger {
  const listReservationKeys = async (agent: string): Promise<string[]> =>
    store.keys(`${reservationPrefix(agent)}*`);

  const readReservations = async (agent: string): Promise<bigint> => {
    const keys = await listReservationKeys(agent);
    let total = 0n;
    for (const key of keys) {
      const raw = await store.get(key);
      if (raw === null) continue;
      const parsed = reservationFromValue(raw);
      // A malformed reservation value is ignored, never trusted.
      if (parsed !== null) total += parsed.amountMicroCcd;
    }
    return total;
  };

  /**
   * Every recorded spend entry, settled and reserved, across all
   * agents, with ancestry. Branch caps sum from this. The ledger is
   * small (one entry per settled payment), so a full scan is the
   * honest simple read; a store failure throws and the caller fails
   * closed.
   */
  const readBranchEntries = async (): Promise<BranchSpendEntry[]> => {
    const entries: BranchSpendEntry[] = [];
    const settledKeys = await store.keys(`${LEDGER_ENTRY_PREFIX}*`);
    for (const key of settledKeys) {
      const raw = await store.get(key);
      if (raw === null) continue;
      const entry = entryFromJson(raw);
      if (entry !== null) {
        entries.push({
          agent: entry.agent,
          ancestors: entry.ancestors ?? [],
          amountMicroCcd: entry.amountMicroCcd,
        });
      }
    }
    const reservationKeys = await store.keys(`${RESERVATION_PREFIX}*`);
    for (const key of reservationKeys) {
      const raw = await store.get(key);
      if (raw === null) continue;
      const parsed = reservationFromValue(raw);
      if (parsed === null) continue;
      // resv:<agent>:<reservationId>; the agent key itself has commas, no colons.
      const agent = key.slice(RESERVATION_PREFIX.length).split(':')[0] ?? '';
      entries.push({
        agent,
        ancestors: parsed.ancestors,
        amountMicroCcd: parsed.amountMicroCcd,
      });
    }
    return entries;
  };

  return {
    async recordSettled(entry: SettledPayment): Promise<boolean> {
      return store.set(ledgerEntryKey(entry.agent, entry.txHash), entryToJson(entry), {
        nx: true,
      });
    },
    async settledMicroCcd(agent: string): Promise<bigint> {
      const entries = await this.listSettled(agent);
      let total = 0n;
      for (const entry of entries) total += entry.amountMicroCcd;
      return total;
    },
    async listSettled(agent: string): Promise<SettledPayment[]> {
      const keys = await store.keys(`${LEDGER_ENTRY_PREFIX}${agent}:*`);
      const out: SettledPayment[] = [];
      for (const key of keys) {
        const raw = await store.get(key);
        if (raw === null) continue;
        const entry = entryFromJson(raw);
        if (entry !== null) out.push(entry);
      }
      out.sort((a, b) => (a.timestamp < b.timestamp ? -1 : a.timestamp > b.timestamp ? 1 : 0));
      return out;
    },
    async reserve(
      agent: string,
      amountMicroCcd: bigint,
      limitMicroCcd: bigint | null,
      ttlSeconds: number = RESERVATION_TTL_SECONDS,
    ): Promise<string | null> {
      const outcome = await this.reserveWithBranchCaps(agent, amountMicroCcd, limitMicroCcd, {
        ttlSeconds,
      });
      return outcome.ok ? outcome.reservationId : null;
    },
    async reserveWithBranchCaps(
      agent: string,
      amountMicroCcd: bigint,
      limitMicroCcd: bigint | null,
      options: ReserveBranchOptions = {},
    ): Promise<ReserveOutcome> {
      const ttlSeconds = options.ttlSeconds ?? RESERVATION_TTL_SECONDS;
      const ancestorKeys = options.ancestorKeys ?? [];
      const branchCaps = options.branchCaps ?? [];
      const reservationId = randomUUID().replace(/-/g, '');
      const key = reservationKey(agent, reservationId);
      const created = await store.set(
        key,
        reservationToValue(amountMicroCcd, ancestorKeys),
        { exSeconds: ttlSeconds, nx: true },
      );
      if (!created) throw new Error(`reservation key collision for ${agent}`);
      try {
        if (limitMicroCcd !== null) {
          const settled = await this.settledMicroCcd(agent);
          const reserved = await readReservations(agent);
          if (settled + reserved > limitMicroCcd) {
            await store.del(key);
            return { ok: false, reason: 'SPEND_LIMIT_EXCEEDED' };
          }
        }
        if (branchCaps.length > 0) {
          // Check after write: this reservation is already visible, so
          // the branch total includes it, and a sibling reserving at
          // the same moment is seen by whichever of us reads last.
          const entries = await readBranchEntries();
          const violation = evaluateBranchCaps(entries, branchCaps);
          if (violation !== null) {
            await store.del(key);
            return { ok: false, reason: 'BRANCH_SPEND_LIMIT_EXCEEDED', violation };
          }
        }
      } catch (error) {
        // Fail closed without leaking the reservation: a store failure
        // mid check must not leave budget held by a denied payment.
        try {
          await store.del(key);
        } catch {
          // The reservation expires on its own.
        }
        throw error;
      }
      return { ok: true, reservationId };
    },
    async branchMicroCcd(ancestor: string): Promise<bigint> {
      const entries = await readBranchEntries();
      let total = 0n;
      for (const entry of entries) {
        if (entry.agent === ancestor || entry.ancestors.includes(ancestor)) {
          total += entry.amountMicroCcd;
        }
      }
      return total;
    },
    async release(agent: string, reservationId: string): Promise<void> {
      await store.del(reservationKey(agent, reservationId));
    },
    async refreshReservation(
      agent: string,
      reservationId: string,
      ttlSeconds: number = RESERVATION_TTL_SECONDS,
    ): Promise<boolean> {
      return store.expire(reservationKey(agent, reservationId), ttlSeconds);
    },
    async commitReservation(
      agent: string,
      reservationId: string,
      entry: SettledPayment,
    ): Promise<boolean> {
      const recorded = await this.recordSettled(entry);
      await store.del(reservationKey(agent, reservationId));
      return recorded;
    },
    async reservedMicroCcd(agent: string): Promise<bigint> {
      return readReservations(agent);
    },
    async listAgents(): Promise<string[]> {
      const keys = await store.keys(`${LEDGER_ENTRY_PREFIX}*`);
      const agents = new Set<string>();
      for (const key of keys) {
        const parts = key.split(':');
        if (parts.length === 4 && parts[2] !== undefined) agents.add(parts[2]!);
      }
      return [...agents].sort();
    },
  };
}
