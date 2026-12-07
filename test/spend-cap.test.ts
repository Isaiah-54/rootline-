/**
 * Spend-cap helper tests. Pure arithmetic plus the proxy-shape
 * contract: no live chain, no network.
 */
import { describe, test, expect } from 'vitest';
import {
  utcDayStartMs,
  sumTodaysSpendMicroCcd,
  listingSuggestsMoreToday,
  dailyCapMicroCcdFromEnv,
  spendDisabled,
  type ProxyTransaction,
} from '../src/spend-ledger/spend-cap.js';

// 2026-12-05 10:00:00 UTC.
const NOW_MS = Date.UTC(2026, 11, 5, 10, 0, 0);
const DAY_START_SEC = Date.UTC(2026, 11, 5, 0, 0, 0) / 1000;

function tx(blockTime: number, total: string): ProxyTransaction {
  return { blockTime, total, transactionHash: 'a'.repeat(64) };
}

describe('utcDayStartMs', () => {
  test('midnight UTC of the same day', () => {
    expect(utcDayStartMs(NOW_MS)).toBe(Date.UTC(2026, 11, 5, 0, 0, 0));
  });
});

describe('sumTodaysSpendMicroCcd', () => {
  test('sums only negative totals dated today', () => {
    const list = [
      tx(DAY_START_SEC + 3600, '-5218732'),
      tx(DAY_START_SEC + 7200, '-5163900'),
      tx(DAY_START_SEC - 3600, '-99999999'),
      tx(DAY_START_SEC + 3600, '1000000'),
      { blockTime: DAY_START_SEC + 3600 },
    ];
    expect(sumTodaysSpendMicroCcd(list, NOW_MS)).toBe(5218732n + 5163900n);
  });

  test('empty listing spends nothing', () => {
    expect(sumTodaysSpendMicroCcd([], NOW_MS)).toBe(0n);
  });

  test('a malformed total adds nothing instead of throwing', () => {
    expect(sumTodaysSpendMicroCcd([tx(DAY_START_SEC + 60, 'not-a-number')], NOW_MS)).toBe(0n);
  });
});

describe('listingSuggestsMoreToday', () => {
  test('a short page never suggests more', () => {
    expect(listingSuggestsMoreToday([tx(DAY_START_SEC + 60, '-1')], NOW_MS)).toBe(false);
  });

  test('a full page whose oldest entry is today suggests more', () => {
    const page = Array.from({ length: 100 }, () => tx(DAY_START_SEC + 60, '-1'));
    expect(listingSuggestsMoreToday(page, NOW_MS)).toBe(true);
  });

  test('a full page whose oldest entry is yesterday does not suggest more', () => {
    const page = [
      ...Array.from({ length: 99 }, () => tx(DAY_START_SEC + 60, '-1')),
      tx(DAY_START_SEC - 60, '-1'),
    ];
    expect(listingSuggestsMoreToday(page, NOW_MS)).toBe(false);
  });
});

describe('dailyCapMicroCcdFromEnv', () => {
  test('unset means no cap', () => {
    expect(dailyCapMicroCcdFromEnv({}, 'ROOTLINE_ANCHOR_DAILY_CAP_CCD', true)).toBeNull();
  });

  test('a CCD number becomes microCCD', () => {
    expect(dailyCapMicroCcdFromEnv({ ROOTLINE_ANCHOR_DAILY_CAP_CCD: '25' }, 'ROOTLINE_ANCHOR_DAILY_CAP_CCD', true)).toBe(
      25_000_000n,
    );
  });

  test('a non-number is ignored, not treated as zero', () => {
    expect(dailyCapMicroCcdFromEnv({ ROOTLINE_ANCHOR_DAILY_CAP_CCD: 'soon' }, 'ROOTLINE_ANCHOR_DAILY_CAP_CCD', true)).toBeNull();
  });
});

describe('spendDisabled', () => {
  test('only exactly 1 disables', () => {
    expect(spendDisabled({ ROOTLINE_ANCHOR_DISABLED: '1' }, 'ROOTLINE_ANCHOR_DISABLED')).toBe(true);
    expect(spendDisabled({ ROOTLINE_ANCHOR_DISABLED: 'true' }, 'ROOTLINE_ANCHOR_DISABLED')).toBe(false);
    expect(spendDisabled({}, 'ROOTLINE_ANCHOR_DISABLED')).toBe(false);
  });
});
