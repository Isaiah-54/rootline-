/**
 * Authority Graph and blast radius simulator.
 * ARCHITECTURE.md section 7. Implemented Day 6 (7 December).
 *
 * The graph is derived from the passport store, not stored separately.
 * Nodes are passports, edges run parent -> child by parentPassportHash.
 */
import type { Passport } from '../passport/types.js';
import { parseStrictIso8601Utc } from '../passport/dates.js';

export interface GraphNode {
  passport: Passport;
  status: 'valid' | 'expired' | 'revoked' | 'invalidated-by-ancestor';
  children: GraphNode[];
}

export interface BuildGraphOptions {
  /** Fingerprints with a revocation record. */
  revocations?: Set<string>;
  /** Verifier clock, ISO 8601 UTC. Defaults to now. */
  now?: string;
}

export interface SimulateRevocationOptions {
  /** Included for symmetry with buildGraph; unused by the pure walk. */
  revocations?: Set<string>;
  now?: string;
}

function isExpired(passport: Passport, nowIso: string): boolean {
  // Fail closed on display too: an unparseable expiry (or clock) reads
  // as expired, never as valid.
  const expiryMs = parseStrictIso8601Utc(passport.expiry);
  const nowMs = parseStrictIso8601Utc(nowIso);
  if (expiryMs === null || nowMs === null) return true;
  return nowMs > expiryMs;
}

/** Build the graph rooted at one passport fingerprint. */
export function buildGraph(
  passports: Passport[],
  rootFingerprint: string,
  options?: BuildGraphOptions,
): GraphNode {
  const root = passports.find((p) => p.fingerprint === rootFingerprint);
  if (!root) {
    throw new Error(`root passport not found: ${rootFingerprint}`);
  }
  const revocations = options?.revocations ?? new Set<string>();
  const nowIso = options?.now ?? new Date().toISOString();

  const childrenByParent = new Map<string, Passport[]>();
  for (const passport of passports) {
    if (passport.parentPassportHash === null) continue;
    const list = childrenByParent.get(passport.parentPassportHash) ?? [];
    list.push(passport);
    childrenByParent.set(passport.parentPassportHash, list);
  }

  const buildNode = (
    passport: Passport,
    ancestorInvalid: boolean,
    seen: Set<string>,
  ): GraphNode => {
    let status: GraphNode['status'];
    if (revocations.has(passport.fingerprint)) {
      status = 'revoked';
    } else if (isExpired(passport, nowIso)) {
      status = 'expired';
    } else if (ancestorInvalid) {
      status = 'invalidated-by-ancestor';
    } else {
      status = 'valid';
    }
    const childInvalid = ancestorInvalid || status === 'revoked' || status === 'expired';
    const nextSeen = new Set(seen);
    nextSeen.add(passport.fingerprint);
    const children = (childrenByParent.get(passport.fingerprint) ?? [])
      .filter((child) => !nextSeen.has(child.fingerprint))
      .map((child) => buildNode(child, childInvalid, nextSeen));
    return { passport, status, children };
  };

  return buildNode(root, false, new Set<string>());
}

/**
 * Blast radius simulator: every descendant passport that would become
 * invalid if the given fingerprint were revoked. Pure graph walk,
 * no revocation is performed.
 */
export function simulateRevocation(
  passports: Passport[],
  fingerprint: string,
  _options?: SimulateRevocationOptions,
): { agentTokenId: string; depth: number; reason: 'REVOKED_ANCESTOR' }[] {
  const childrenByParent = new Map<string, Passport[]>();
  for (const passport of passports) {
    if (passport.parentPassportHash === null) continue;
    const list = childrenByParent.get(passport.parentPassportHash) ?? [];
    list.push(passport);
    childrenByParent.set(passport.parentPassportHash, list);
  }
  const target = passports.find((p) => p.fingerprint === fingerprint);
  if (!target) {
    throw new Error(`passport not found: ${fingerprint}`);
  }
  const result: { agentTokenId: string; depth: number; reason: 'REVOKED_ANCESTOR' }[] = [];
  const seen = new Set<string>([fingerprint]);
  // Breadth first so nearer descendants come first.
  const queue: { passport: Passport; depth: number }[] = (childrenByParent.get(fingerprint) ?? []).map(
    (child) => ({ passport: child, depth: 1 }),
  );
  while (queue.length > 0) {
    const current = queue.shift()!;
    if (seen.has(current.passport.fingerprint)) continue;
    seen.add(current.passport.fingerprint);
    result.push({
      agentTokenId: current.passport.agent.tokenId,
      depth: current.depth,
      reason: 'REVOKED_ANCESTOR',
    });
    for (const child of childrenByParent.get(current.passport.fingerprint) ?? []) {
      if (!seen.has(child.fingerprint)) {
        queue.push({ passport: child, depth: current.depth + 1 });
      }
    }
  }
  return result;
}
