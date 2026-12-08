/**
 * Branch cumulative spend caps: sibling composition for the spend
 * ledger.
 *
 * The gap this closes (found by an outside tester, 8 Dec 2026):
 * attenuation checks each delegation on its own, so a parent capped
 * at 5 CCD can delegate to two children capped at 5 CCD each, and
 * per-agent caps alone let the branch spend 10 CCD together. The
 * parent cap must bind the whole branch: settled plus reserved spend
 * by the ancestor itself and by every descendant recorded under it,
 * summed against the ancestor passport spend limit.
 *
 * This module is pure (no store, no network) so the browser Rogue
 * Test runs the same evaluation the server ledger enforces. The
 * store layer records ancestor keys on reservations and settled
 * entries and feeds the recorded branch entries in here.
 *
 * Honest boundary: this is verifier side enforcement for flows
 * routed through ROOTLINE endpoints. Entries recorded before this
 * shipped carry no ancestor keys, so only the ancestor's own spend
 * counts from those; descendant spend counts from the first entry
 * recorded with ancestors. The contract wallet still holds per
 * agent budgets; a shared branch pool in the contract is roadmap.
 */
import { ccdToMicroCcd, isValidSpendLimit } from '../engine/money.js';
import type { Passport } from '../passport/types.js';

/** One ancestor spend cap, in microCCD. */
export interface BranchCap {
  /** Ledger agent key of the ancestor, e.g. `12802,0,1703`. */
  ancestor: string;
  limitMicroCcd: bigint;
}

/** One recorded spend (settled or reserved) with its ancestry. */
export interface BranchSpendEntry {
  agent: string;
  /** Ledger agent keys of every ancestor above this agent, nearest first. */
  ancestors: readonly string[];
  amountMicroCcd: bigint;
}

export interface BranchCapViolation {
  ancestor: string;
  limitMicroCcd: bigint;
  /** Branch settled plus reserved total, including the requested amount. */
  branchTotalMicroCcd: bigint;
}

/** Ledger agent key for a passport: registry index, subindex, token id. */
export function passportAgentKey(passport: Passport): string {
  const { index, subindex } = passport.agent.registryContract;
  return `${index},${subindex},${passport.agent.tokenId}`;
}

/**
 * Ancestor keys for a leaf first passport chain: every passport
 * above the leaf, nearest first. Recorded on reservations and
 * settled entries whether or not the ancestor carries a cap, so a
 * capped ancestor higher up still sees the spend.
 */
export function ancestorKeysFromChain(passports: readonly Passport[]): string[] {
  return passports.slice(1).map(passportAgentKey);
}

/**
 * Branch caps for a leaf first passport chain: one cap per ancestor
 * whose passport sets a spend limit. Returns null when an ancestor
 * limit is present but not a readable CCD amount: the caller must
 * fail closed, never treat an unreadable cap as no cap.
 */
export function branchCapsFromChain(
  passports: readonly Passport[],
): BranchCap[] | null {
  const caps: BranchCap[] = [];
  for (const ancestor of passports.slice(1)) {
    const limitCcd = ancestor.constraints?.maxSpendCcd;
    if (limitCcd === undefined) continue;
    if (!isValidSpendLimit(limitCcd)) return null;
    const limitMicroCcd = ccdToMicroCcd(limitCcd);
    if (limitMicroCcd === null) return null;
    caps.push({ ancestor: passportAgentKey(ancestor), limitMicroCcd });
  }
  return caps;
}

/** True when an entry's spend counts against an ancestor branch cap. */
export function countsAgainstBranch(
  entry: BranchSpendEntry,
  ancestor: string,
): boolean {
  return entry.agent === ancestor || entry.ancestors.includes(ancestor);
}

/** Settled plus reserved branch total for one ancestor, in microCCD. */
export function branchTotalMicroCcd(
  entries: readonly BranchSpendEntry[],
  ancestor: string,
): bigint {
  let total = 0n;
  for (const entry of entries) {
    if (countsAgainstBranch(entry, ancestor)) total += entry.amountMicroCcd;
  }
  return total;
}

/**
 * Evaluate branch caps against recorded branch entries. The caller
 * includes the requested amount as an entry (the reservation it just
 * wrote), so the total is branch spend after this request. Returns
 * the first violated cap, nearest ancestor first, or null when every
 * branch stays within its cap. No cap means no branch limit.
 */
export function evaluateBranchCaps(
  entries: readonly BranchSpendEntry[],
  caps: readonly BranchCap[],
): BranchCapViolation | null {
  for (const cap of caps) {
    const branchTotal = branchTotalMicroCcd(entries, cap.ancestor);
    if (branchTotal > cap.limitMicroCcd) {
      return {
        ancestor: cap.ancestor,
        limitMicroCcd: cap.limitMicroCcd,
        branchTotalMicroCcd: branchTotal,
      };
    }
  }
  return null;
}
