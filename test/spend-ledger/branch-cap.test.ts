/**
 * Branch cumulative spend caps: sibling composition.
 *
 * Parent capped at 5 CCD, two children capped at 5 CCD each. Each
 * child passes its own cap alone; together they must not spend more
 * than the parent cap. The second sibling is denied with
 * BRANCH_SPEND_LIMIT_EXCEEDED, settled and reserved spend both
 * count, deeper branches sum against every capped ancestor, an
 * absent ancestor cap means no branch limit, and a store failure
 * fails closed with no reservation left behind.
 */
import { describe, expect, it } from 'vitest';
import {
  createMemoryKvStore,
  createSpendLedger,
  type KvStore,
  type SettledPayment,
} from '../../src/spend-ledger/store.js';
import {
  ancestorKeysFromChain,
  branchCapsFromChain,
  evaluateBranchCaps,
} from '../../src/spend-ledger/branch-cap.js';
import type { Passport } from '../../src/passport/types.js';

const PARENT = '12802,0,1703';
const CHILD_A = '12802,0,1704';
const CHILD_B = '12802,0,1705';
const GRANDCHILD = '12802,0,1754';
const CCD = 1_000_000n;
const PARENT_CAP = 5n * CCD;

function settled(
  agent: string,
  ancestors: string[],
  amountMicroCcd: bigint,
  txHash: string,
): SettledPayment {
  return {
    agent,
    ancestors,
    amountMicroCcd,
    txHash,
    timestamp: '2026-12-08T22:00:00.000Z',
    source: 'dataset',
  };
}

function passport(tokenId: string, maxSpendCcd?: number): Passport {
  return {
    agent: { registryContract: { index: 12802, subindex: 0 }, tokenId },
    constraints: maxSpendCcd === undefined ? undefined : { maxSpendCcd },
  } as Passport;
}

describe('branch cumulative spend caps', () => {
  it('sibling case: second sibling denied when together they break the parent cap', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    // Child A settles 4 CCD, inside its own 5 CCD cap.
    await ledger.recordSettled(settled(CHILD_A, [PARENT], 4n * CCD, 'a'.repeat(64)));
    // Child B asks 4 CCD: inside its own cap, but branch would be 8 over parent 5.
    const outcome = await ledger.reserveWithBranchCaps(CHILD_B, 4n * CCD, PARENT_CAP, {
      ancestorKeys: [PARENT],
      branchCaps: [{ ancestor: PARENT, limitMicroCcd: PARENT_CAP }],
    });
    expect(outcome.ok).toBe(false);
    if (!outcome.ok && outcome.reason === 'BRANCH_SPEND_LIMIT_EXCEEDED') {
      expect(outcome.violation.ancestor).toBe(PARENT);
      expect(outcome.violation.branchTotalMicroCcd).toBe(8n * CCD);
      expect(outcome.violation.limitMicroCcd).toBe(PARENT_CAP);
    } else {
      throw new Error('expected BRANCH_SPEND_LIMIT_EXCEEDED');
    }
    // No reservation left behind by the denial.
    expect(await ledger.reservedMicroCcd(CHILD_B)).toBe(0n);
    expect(await ledger.branchMicroCcd(PARENT)).toBe(4n * CCD);
  });

  it('single child still allowed up to the parent cap, and exactly at it', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    const first = await ledger.reserveWithBranchCaps(CHILD_A, 3n * CCD, PARENT_CAP, {
      ancestorKeys: [PARENT],
      branchCaps: [{ ancestor: PARENT, limitMicroCcd: PARENT_CAP }],
    });
    expect(first.ok).toBe(true);
    const second = await ledger.reserveWithBranchCaps(CHILD_B, 2n * CCD, PARENT_CAP, {
      ancestorKeys: [PARENT],
      branchCaps: [{ ancestor: PARENT, limitMicroCcd: PARENT_CAP }],
    });
    expect(second.ok).toBe(true);
    expect(await ledger.branchMicroCcd(PARENT)).toBe(5n * CCD);
    // One microCCD more breaks the branch.
    const third = await ledger.reserveWithBranchCaps(CHILD_B, 1n, PARENT_CAP, {
      ancestorKeys: [PARENT],
      branchCaps: [{ ancestor: PARENT, limitMicroCcd: PARENT_CAP }],
    });
    expect(third.ok).toBe(false);
  });

  it('reserved sibling spend counts before settlement, race safe', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    const caps = [{ ancestor: PARENT, limitMicroCcd: PARENT_CAP }];
    const [a, b] = await Promise.all([
      ledger.reserveWithBranchCaps(CHILD_A, 4n * CCD, PARENT_CAP, {
        ancestorKeys: [PARENT],
        branchCaps: caps,
      }),
      ledger.reserveWithBranchCaps(CHILD_B, 4n * CCD, PARENT_CAP, {
        ancestorKeys: [PARENT],
        branchCaps: caps,
      }),
    ]);
    // At most one sibling passes; check-after-write may over-deny both
    // under true simultaneity, never over-spend. A retry then succeeds.
    expect([a.ok, b.ok].filter(Boolean).length).toBeLessThanOrEqual(1);
    expect(await ledger.branchMicroCcd(PARENT)).toBeLessThanOrEqual(PARENT_CAP);
    const retry = await ledger.reserveWithBranchCaps(CHILD_A, 4n * CCD, PARENT_CAP, {
      ancestorKeys: [PARENT],
      branchCaps: caps,
    });
    // Retry succeeds only if the race left room; either way branch stays capped.
    if (retry.ok) {
      expect(await ledger.branchMicroCcd(PARENT)).toBeLessThanOrEqual(PARENT_CAP);
    }
  });

  it('deeper branch sums against every capped ancestor', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    // Grandchild under child A under parent. Child A cap 5, parent cap 5.
    await ledger.recordSettled(
      settled(GRANDCHILD, [CHILD_A, PARENT], 3n * CCD, 'b'.repeat(64)),
    );
    await ledger.recordSettled(settled(CHILD_B, [PARENT], 2n * CCD, 'c'.repeat(64)));
    // Branch at parent is already 5. Grandchild asking 1 more breaks parent cap
    // even though child A branch alone is only 3.
    const outcome = await ledger.reserveWithBranchCaps(GRANDCHILD, 1n * CCD, PARENT_CAP, {
      ancestorKeys: [CHILD_A, PARENT],
      branchCaps: [
        { ancestor: CHILD_A, limitMicroCcd: PARENT_CAP },
        { ancestor: PARENT, limitMicroCcd: PARENT_CAP },
      ],
    });
    expect(outcome.ok).toBe(false);
    if (!outcome.ok && outcome.reason === 'BRANCH_SPEND_LIMIT_EXCEEDED') {
      expect(outcome.violation.ancestor).toBe(PARENT);
    } else {
      throw new Error('expected BRANCH_SPEND_LIMIT_EXCEEDED at parent');
    }
    expect(await ledger.branchMicroCcd(CHILD_A)).toBe(3n * CCD);
    expect(await ledger.branchMicroCcd(PARENT)).toBe(5n * CCD);
  });

  it('ancestor own spend counts against its branch cap', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    await ledger.recordSettled(settled(PARENT, [], 4n * CCD, 'd'.repeat(64)));
    const outcome = await ledger.reserveWithBranchCaps(CHILD_A, 2n * CCD, PARENT_CAP, {
      ancestorKeys: [PARENT],
      branchCaps: [{ ancestor: PARENT, limitMicroCcd: PARENT_CAP }],
    });
    expect(outcome.ok).toBe(false);
  });

  it('absent ancestor cap means no branch limit, ancestry still recorded', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    await ledger.recordSettled(settled(CHILD_A, [PARENT], 100n * CCD, 'e'.repeat(64)));
    const outcome = await ledger.reserveWithBranchCaps(CHILD_B, 100n * CCD, null, {
      ancestorKeys: [PARENT],
      branchCaps: [],
    });
    expect(outcome.ok).toBe(true);
    // Ancestry recorded, so a cap added later would see the branch total.
    expect(await ledger.branchMicroCcd(PARENT)).toBe(200n * CCD);
  });

  it('per agent cap still denies first with SPEND_LIMIT_EXCEEDED', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    await ledger.recordSettled(settled(CHILD_A, [PARENT], 5n * CCD, 'f'.repeat(64)));
    const outcome = await ledger.reserveWithBranchCaps(CHILD_A, 1n * CCD, PARENT_CAP, {
      ancestorKeys: [PARENT],
      branchCaps: [{ ancestor: PARENT, limitMicroCcd: 100n * CCD }],
    });
    expect(outcome).toEqual({ ok: false, reason: 'SPEND_LIMIT_EXCEEDED' });
  });

  it('ledger failure fails closed and leaves no reservation', async () => {
    const inner = createMemoryKvStore();
    let failKeys = false;
    const store: KvStore = {
      ...inner,
      keys: async (pattern: string) => {
        if (failKeys) throw new Error('store unavailable');
        return inner.keys(pattern);
      },
    };
    const ledger = createSpendLedger(store);
    failKeys = true;
    await expect(
      ledger.reserveWithBranchCaps(CHILD_A, 1n * CCD, PARENT_CAP, {
        ancestorKeys: [PARENT],
        branchCaps: [{ ancestor: PARENT, limitMicroCcd: PARENT_CAP }],
      }),
    ).rejects.toThrow('store unavailable');
    failKeys = false;
    expect(await ledger.reservedMicroCcd(CHILD_A)).toBe(0n);
    await expect(ledger.branchMicroCcd(PARENT)).resolves.toBe(0n);
  });

  it('legacy entries without ancestors count only for the agent itself', async () => {
    const ledger = createSpendLedger(createMemoryKvStore());
    // Pre branch cap entry: child spend with no ancestry recorded.
    await ledger.recordSettled({
      agent: CHILD_A,
      amountMicroCcd: 4n * CCD,
      txHash: '1'.repeat(64),
      timestamp: '2026-12-07T10:00:00.000Z',
      source: 'merchant-pay',
    });
    expect(await ledger.branchMicroCcd(PARENT)).toBe(0n);
    expect(await ledger.branchMicroCcd(CHILD_A)).toBe(4n * CCD);
  });

  it('chain helpers: caps from ancestors only, unreadable limit fails closed', () => {
    const chain = [passport('a906000000000000', 5), passport('a806000000000000'), passport('a706000000000000', 5)];
    expect(ancestorKeysFromChain(chain)).toEqual([
      '12802,0,a806000000000000',
      '12802,0,a706000000000000',
    ]);
    expect(branchCapsFromChain(chain)).toEqual([
      { ancestor: '12802,0,a706000000000000', limitMicroCcd: 5_000_000n },
    ]);
    const bad = [passport('a906000000000000', 5), passport('a706000000000000', -1)];
    expect(branchCapsFromChain(bad)).toBeNull();
  });

  it('pure evaluation matches the tester example', () => {
    const entries = [
      { agent: CHILD_A, ancestors: [PARENT], amountMicroCcd: 5n * CCD },
      { agent: CHILD_B, ancestors: [PARENT], amountMicroCcd: 5n * CCD },
    ];
    const violation = evaluateBranchCaps(entries, [
      { ancestor: PARENT, limitMicroCcd: PARENT_CAP },
    ]);
    expect(violation?.branchTotalMicroCcd).toBe(10n * CCD);
  });
});
