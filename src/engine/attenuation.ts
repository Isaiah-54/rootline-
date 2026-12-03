/**
 * Attenuation rules. ARCHITECTURE.md section 5.2.
 * Implemented Day 3 (4 December). Pure functions, no chain calls.
 *
 * The rules are checked in section 5.2 order and the first failure is
 * reported with its reason code (section 6.3).
 */
import { fingerprint, passportBody } from '../passport/canonical.js';
import { parseStrictIso8601Utc } from '../passport/dates.js';
import { isValidSpendLimit } from './money.js';
import type { Passport, ReasonCode } from '../passport/types.js';

export interface AttenuationFailure {
  rule: string;
  reason: ReasonCode;
  detail: string;
}

/**
 * Fingerprint of a passport as issued. The passportId is derived from the
 * fingerprint (ARCHITECTURE.md section 3.1: "rl_" plus the first 16 hex
 * characters), so it cannot be an input to the hash: the fingerprint is
 * computed over the body with passportId omitted. This is the same
 * convention issuePassport uses to create the fingerprint, so a recomputed
 * fingerprint agrees with the stored one for every legitimately issued
 * passport. See src/passport/issue.ts for the full note.
 */
function issuedFingerprint(passport: Passport): string {
  return fingerprint(passportBody(passport));
}

/**
 * Check a proposed child passport against its parent passport.
 * Returns null when every rule in section 5.2 holds, otherwise the first
 * failing rule. The engine reports the first failure only, in rule order.
 */
export function checkAttenuation(
  parent: Passport,
  child: Passport,
): AttenuationFailure | null {
  // Rule 1: permitted subset. A child cannot gain a permission its parent lacks.
  const excess = child.permitted.filter((p) => !parent.permitted.includes(p));
  if (excess.length > 0) {
    return {
      rule: 'permitted subset',
      reason: 'PERMISSION_EXCEEDS_PARENT',
      detail: `${excess.join(', ')} exceeds parent authority`,
    };
  }

  // Rule 2: prohibited superset. A child cannot un-prohibit an action its parent forbade.
  const removed = parent.prohibited.filter((p) => !child.prohibited.includes(p));
  if (removed.length > 0) {
    return {
      rule: 'prohibited superset',
      reason: 'PROHIBITION_REMOVED',
      detail: `${removed.join(', ')} prohibition removed`,
    };
  }

  // Rule 3: expiry. Authority cannot outlive its parent. P0 fix: an
  // unparseable expiry used to compare false either way and slip
  // through; a date that is not a strict ISO-8601 UTC timestamp fails
  // the delegation outright instead of being treated as unbounded.
  const childExpiryMs = parseStrictIso8601Utc(child.expiry);
  const parentExpiryMs = parseStrictIso8601Utc(parent.expiry);
  if (childExpiryMs === null || parentExpiryMs === null) {
    return {
      rule: 'expiry',
      reason: 'INVALID_DATE',
      detail: `expiry is not a valid ISO-8601 UTC timestamp (child ${child.expiry}, parent ${parent.expiry})`,
    };
  }
  if (childExpiryMs > parentExpiryMs) {
    return {
      rule: 'expiry',
      reason: 'EXPIRY_EXCEEDS_PARENT',
      detail: `child expiry ${child.expiry} is later than parent expiry ${parent.expiry}`,
    };
  }

  // Rule 4: depth. The child is exactly one hop below the parent.
  if (child.depth !== parent.depth + 1) {
    return {
      rule: 'depth',
      reason: 'DEPTH_EXCEEDED',
      detail: `child depth ${child.depth} is not parent depth ${parent.depth} plus one`,
    };
  }

  // Rule 5: remaining depth. Each hop spends at least one unit, and the
  // remainder can never go below zero.
  if (child.maxDepth > parent.maxDepth - 1 || child.maxDepth < 0) {
    return {
      rule: 'remaining depth',
      reason: 'DEPTH_EXCEEDED',
      detail: `child remaining depth ${child.maxDepth} exceeds parent allowance ${parent.maxDepth - 1}`,
    };
  }

  // Rule 6: root principal. The human at the root never changes down a chain.
  if (child.rootPrincipal !== parent.rootPrincipal) {
    return {
      rule: 'root principal',
      reason: 'ROOT_PRINCIPAL_CHANGED',
      detail: `root principal changed from ${parent.rootPrincipal} to ${child.rootPrincipal}`,
    };
  }

  // Rule 7: parent link. The chain is linked by hash. A parent body
  // that cannot be canonicalised (e.g. a non-finite spend limit) fails
  // the link instead of throwing.
  let parentFingerprint: string;
  try {
    parentFingerprint = issuedFingerprint(parent);
  } catch {
    return {
      rule: 'parent link',
      reason: 'FINGERPRINT_MISMATCH',
      detail: 'parent passport body cannot be canonicalised',
    };
  }
  if (child.parentPassportHash !== parentFingerprint) {
    return {
      rule: 'parent link',
      reason: 'PARENT_LINK_BROKEN',
      detail: 'parent passport hash does not match parent fingerprint',
    };
  }

  // Rule 8: spend limit. If the parent caps spend, the child must cap it
  // at or below the parent value. If the parent is unbounded, the child
  // may set a cap or stay unbounded. P0 fix: a non-finite, negative or
  // sub-microCCD limit compares false against every amount (NaN) or
  // admits nonsense, so an invalid limit fails the delegation instead
  // of being treated as no limit at all.
  const parentSpend = parent.constraints?.maxSpendCcd;
  const childSpend = child.constraints?.maxSpendCcd;
  if (
    (parentSpend !== undefined && !isValidSpendLimit(parentSpend)) ||
    (childSpend !== undefined && !isValidSpendLimit(childSpend))
  ) {
    return {
      rule: 'spend limit',
      reason: 'INVALID_SPEND_LIMIT',
      detail: `spend limit is not a finite, non-negative CCD amount (parent ${String(parentSpend)}, child ${String(childSpend)})`,
    };
  }
  if (parentSpend !== undefined && (childSpend === undefined || childSpend > parentSpend)) {
    return {
      rule: 'spend limit',
      reason: 'SPEND_LIMIT_EXCEEDED',
      detail:
        childSpend === undefined
          ? `child spend limit is unbounded but parent caps spend at ${parentSpend} CCD`
          : `child spend limit ${childSpend} CCD exceeds parent spend limit ${parentSpend} CCD`,
    };
  }

  // Rule 9: granter match. The child must name the parent agent as granter.
  if (child.grantedBy.kind !== 'agent' || child.grantedBy.tokenId !== parent.agent.tokenId) {
    return {
      rule: 'granter match',
      reason: 'GRANTER_MISMATCH',
      detail: 'grantedBy does not name the parent agent',
    };
  }

  // Rule 10: signature chain. The child passport must carry the parent
  // agent's public key: it was signed with the parent agent's key.
  if (child.signature.publicKey !== parent.agentPublicKey) {
    return {
      rule: 'signature chain',
      reason: 'BAD_SIGNATURE',
      detail: 'child signature key is not the parent agent key',
    };
  }

  return null;
}

/** Rule 1: child permitted must be a subset of parent permitted. */
export function permittedIsSubset(
  parentPermitted: readonly string[],
  childPermitted: readonly string[],
): boolean {
  const parent = new Set(parentPermitted);
  return childPermitted.every((p) => parent.has(p));
}

/** Rule 2: child prohibited must be a superset of parent prohibited. */
export function prohibitedIsSuperset(
  parentProhibited: readonly string[],
  childProhibited: readonly string[],
): boolean {
  const parent = new Set(parentProhibited);
  const child = new Set(childProhibited);
  return [...parent].every((p) => child.has(p));
}
