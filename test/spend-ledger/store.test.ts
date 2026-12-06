import { describe, expect, it } from 'vitest';
import {
  createMemoryKvStore,
  createSpendLedger,
  RESERVATION_TTL_SECONDS,
  type SettledPayment,
  type KvStore,
} from '../../src/spend-ledger/store.js';

const AGENT = '12802,0,1703';
const TX_A = 'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910';
const TX_B = '66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558';
const TX_C = '09b5d93658573f9667a9b8b6a31fe2698a17e126a36b7b907ba6fd082dd352e6';

function entry(txHash: string, amountMicroCcd: bigint, source: SettledPayment['source'] = 'merchant-pay'): SettledPayment {
  return { agent: AGENT, amountMicroCcd, txHash, timestamp: '2026-12-04T10:00:00.000Z', source };
}

describe('spend ledger (in-memory store)', () => {
  it('records a settled payment once: a retried payment records once', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    expect(await ledger.recordSettled(entry(TX_A, 1_000_000n))).toBe(true);
    expect(await ledger.recordSettled(entry(TX_A, 1_000_000n))).toBe(false);
    expect(await ledger.settledMicroCcd(AGENT)).toBe(1_000_000n);
    expect(await ledger.listSettled(AGENT)).toHaveLength(1);
  });

  it('sums settled spend per agent from the entries, never a separate counter', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    await ledger.recordSettled(entry(TX_A, 1_000_000n));
    await ledger.recordSettled(entry(TX_B, 1_000_000n));
    await ledger.recordSettled(entry(TX_C, 2_000_000n));
    expect(await ledger.settledMicroCcd(AGENT)).toBe(4_000_000n);
    expect(await ledger.settledMicroCcd('12802,0,1704')).toBe(0n);
  });

  it('reserves within the limit and frees the amount on release', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    const id = await ledger.reserve(AGENT, 2_000_000n, 10_000_000n);
    expect(id).not.toBeNull();
    expect(await ledger.reservedMicroCcd(AGENT)).toBe(2_000_000n);
    await ledger.release(AGENT, id!);
    expect(await ledger.reservedMicroCcd(AGENT)).toBe(0n);
  });

  it('denies a reservation over the remaining budget and leaves no reservation behind', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    await ledger.recordSettled(entry(TX_A, 9_000_000n));
    const id = await ledger.reserve(AGENT, 2_000_000n, 10_000_000n);
    expect(id).toBeNull();
    expect(await ledger.reservedMicroCcd(AGENT)).toBe(0n);
  });

  it('a null limit means no limit: the reservation always succeeds', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    const id = await ledger.reserve(AGENT, 500_000_000n, null);
    expect(id).not.toBeNull();
  });

  it('race: two simultaneous reservations that together exceed the budget never over-spend, and a retry succeeds', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    const limit = 10_000_000n;
    // Two 7 CCD reservations against a 10 CCD budget. The check-after-write
    // pattern guarantees the sum never exceeds the limit; under true
    // simultaneity it may over-deny (both fail) rather than over-spend,
    // and a retry then succeeds. The exact "only one wins" property is
    // proven on-chain in the contract wallet, where state updates are
    // atomic per transaction.
    const [first, second] = await Promise.all([
      ledger.reserve(AGENT, 7_000_000n, limit),
      ledger.reserve(AGENT, 7_000_000n, limit),
    ]);
    const succeeded = [first, second].filter((id) => id !== null);
    expect(succeeded.length).toBeLessThanOrEqual(1);
    expect(await ledger.reservedMicroCcd(AGENT)).toBeLessThanOrEqual(limit);
    // A retry for the remaining budget succeeds.
    const retry = await ledger.reserve(AGENT, 3_000_000n, limit);
    expect(retry).not.toBeNull();
    expect(await ledger.reservedMicroCcd(AGENT)).toBeLessThanOrEqual(limit);
  });

  it('an expired reservation frees its amount', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    const id = await ledger.reserve(AGENT, 7_000_000n, 10_000_000n, 1);
    expect(id).not.toBeNull();
    expect(await ledger.reservedMicroCcd(AGENT)).toBe(7_000_000n);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    expect(await ledger.reservedMicroCcd(AGENT)).toBe(0n);
    const again = await ledger.reserve(AGENT, 7_000_000n, 10_000_000n);
    expect(again).not.toBeNull();
  });

  it('commitReservation converts a reservation into a settled entry exactly once', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    const id = await ledger.reserve(AGENT, 1_000_000n, 10_000_000n);
    expect(id).not.toBeNull();
    const first = await ledger.commitReservation(AGENT, id!, entry(TX_A, 1_000_000n));
    expect(first).toBe(true);
    expect(await ledger.settledMicroCcd(AGENT)).toBe(1_000_000n);
    expect(await ledger.reservedMicroCcd(AGENT)).toBe(0n);
    // The same txHash again (a retried settlement) records nothing new.
    const second = await ledger.commitReservation(AGENT, id!, entry(TX_A, 1_000_000n));
    expect(second).toBe(false);
    expect(await ledger.settledMicroCcd(AGENT)).toBe(1_000_000n);
  });

  it('lists the agents that have settled entries', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    await ledger.recordSettled(entry(TX_A, 1_000_000n));
    await ledger.recordSettled({ ...entry(TX_B, 1_000_000n), agent: '12802,0,1704' });
    expect(await ledger.listAgents()).toEqual(['12802,0,1703', '12802,0,1704']);
  });

  it('the default reservation TTL is 5 minutes', () => {
    expect(RESERVATION_TTL_SECONDS).toBe(300);
  });

  it('store-down: every ledger call throws, so the caller denies instead of paying', async () => {
    const failing: KvStore = {
      get: async () => {
        throw new Error('store unavailable');
      },
      set: async () => {
        throw new Error('store unavailable');
      },
      del: async () => {
        throw new Error('store unavailable');
      },
      incrBy: async () => {
        throw new Error('store unavailable');
      },
      keys: async () => {
        throw new Error('store unavailable');
      },
      expire: async () => {
        throw new Error('store unavailable');
      },
    };
    const ledger = createSpendLedger(failing);
    await expect(ledger.recordSettled(entry(TX_A, 1_000_000n))).rejects.toThrow('store unavailable');
    await expect(ledger.reserve(AGENT, 1_000_000n, 10_000_000n)).rejects.toThrow('store unavailable');
    await expect(ledger.settledMicroCcd(AGENT)).rejects.toThrow('store unavailable');
  });
});
