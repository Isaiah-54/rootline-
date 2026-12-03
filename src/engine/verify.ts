/**
 * Chain verification. ARCHITECTURE.md section 6.
 * Implemented Day 3 (4 December). Pure function over fetched facts:
 * the engine makes no network calls, which is what makes it unit testable
 * without a chain.
 *
 * Steps run in section 6.2 order, literally: leaf resolution, chain walk,
 * leaf agent match, per-passport checks (fingerprint, anchor, signature,
 * revocation, expiry), attenuation at every hop, root check, action check,
 * freshness check, then ALLOW.
 */
import nacl from 'tweetnacl';
import { canonicalBytes, fingerprint, passportBody } from '../passport/canonical.js';
import { checkAttenuation } from './attenuation.js';
import type {
  ChainHop,
  Passport,
  Permission,
  ReasonCode,
  TokenAddress,
  VerifyDecision,
} from '../passport/types.js';
import { PERMISSIONS } from '../passport/types.js';

/** Default freshness window (ARCHITECTURE.md section 8.3): 600 seconds. */
export const ROOTLINE_MAX_REVOCATION_AGE_SEC = 600;

/** Chain facts fetched by the caller and handed to the engine. */
export interface ChainFacts {
  /** Passports in chain order, leaf first, root last. */
  chain: Passport[];
  /** Fingerprint -> true when a finalised RegisterData anchor exists. */
  anchors: Map<string, boolean>;
  /** Fingerprint -> revocation record, when one exists. */
  revocations: Map<string, { revokedBy: string; revokedAt: string }>;
  /** Token id -> registry status for every agent in the chain. */
  registryStatus: Map<string, 'active' | 'revoked'>;
  /** Public keys listed on the root principal Concordium account. */
  rootAccountKeys: string[];
  /** ISO 8601 UTC timestamp of the revocation data used. */
  revocationDataAsOf: string;
  /**
   * Set when the caller could not reach the registry at all. The engine
   * cannot tell "registry unreachable" from "agent unknown" from the
   * status map alone, so the caller reports it here and the engine fails
   * closed with REGISTRY_UNAVAILABLE (section 6.3).
   */
  registryUnavailable?: boolean;
}

export interface VerifyOptions {
  /** Verifier clock, ISO 8601 UTC. Defaults to now. */
  now?: string;
  /** Freshness window in seconds. Defaults to ROOTLINE_MAX_REVOCATION_AGE_SEC. */
  maxRevocationAgeSec?: number;
  /** Amount in CCD for the requested action, when the action spends money. */
  amountCcd?: number;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

/**
 * Fingerprint of a passport as issued. The passportId is derived from the
 * fingerprint (ARCHITECTURE.md section 3.1), so it cannot be an input to
 * the hash: the fingerprint is computed over the body with passportId
 * omitted, exactly as issuePassport does. See src/passport/issue.ts.
 */
function issuedFingerprint(passport: Passport): string {
  return fingerprint(passportBody(passport));
}

/** Verify an Ed25519 signature over the canonical bytes of the passport body. */
function verifySignature(passport: Passport, expectedPublicKeyHex: string): boolean {
  if (passport.signature.algorithm !== 'ed25519') return false;
  if (passport.signature.publicKey.toLowerCase() !== expectedPublicKeyHex.toLowerCase()) {
    return false;
  }
  const keyBytes = hexToBytes(expectedPublicKeyHex);
  const sigBytes = hexToBytes(passport.signature.signature);
  if (keyBytes === null || sigBytes === null || keyBytes.length !== 32 || sigBytes.length !== 64) {
    return false;
  }
  try {
    return nacl.sign.detached.verify(canonicalBytes(passportBody(passport)), sigBytes, keyBytes);
  } catch {
    return false;
  }
}

/** What narrowed at this hop relative to the parent, for display. */
function narrowedVsParent(child: Passport, parent: Passport): string[] {
  const narrowed: string[] = [];
  for (const permission of parent.permitted) {
    if (!child.permitted.includes(permission)) {
      narrowed.push(`removed permission ${permission}`);
    }
  }
  for (const permission of child.prohibited) {
    if (!parent.prohibited.includes(permission)) {
      narrowed.push(`added prohibition ${permission}`);
    }
  }
  if (Date.parse(child.expiry) < Date.parse(parent.expiry)) {
    narrowed.push(`expiry shortened to ${child.expiry}`);
  }
  const parentSpend = parent.constraints?.maxSpendCcd;
  const childSpend = child.constraints?.maxSpendCcd;
  if (parentSpend !== undefined && childSpend !== undefined && childSpend < parentSpend) {
    narrowed.push(`maxSpend lowered to ${childSpend} CCD`);
  } else if (parentSpend === undefined && childSpend !== undefined) {
    narrowed.push(`maxSpend set to ${childSpend} CCD`);
  }
  if (child.maxDepth < parent.maxDepth) {
    narrowed.push(`maxDepth ${parent.maxDepth} -> ${child.maxDepth}`);
  }
  return narrowed;
}

function buildTrace(chain: Passport[], nowIso: string, facts: ChainFacts): ChainHop[] {
  const nowMs = Date.parse(nowIso);
  const firstRevokedIndex = chain.findIndex(
    (p) =>
      facts.revocations.has(p.fingerprint) ||
      facts.registryStatus.get(p.agent.tokenId) === 'revoked',
  );
  return chain.map((passport, index) => {
    const parent = chain[index + 1];
    let status: ChainHop['status'] = 'valid';
    if (firstRevokedIndex !== -1 && index < firstRevokedIndex) {
      status = 'invalidated-by-ancestor';
    } else if (firstRevokedIndex !== -1 && index === firstRevokedIndex) {
      status = 'revoked';
    } else if (!Number.isNaN(nowMs) && nowMs >= Date.parse(passport.expiry)) {
      status = 'expired';
    }
    return {
      passport,
      narrowed: parent ? narrowedVsParent(passport, parent) : [],
      status,
    };
  });
}

function sameAgent(a: TokenAddress, b: TokenAddress): boolean {
  return (
    a.tokenId === b.tokenId &&
    a.registryContract.index === b.registryContract.index &&
    a.registryContract.subindex === b.registryContract.subindex
  );
}

/**
 * Run the full verification algorithm (ARCHITECTURE.md section 6.2):
 * resolve the leaf agent, walk the chain, check fingerprints, anchors,
 * signatures, revocations, expiry, attenuation at every hop, the root,
 * the action, and freshness. Returns ALLOW or a deny decision carrying
 * the reason code, the failing passport, and the chain trace.
 */
export function verifyChain(
  leafAgent: TokenAddress,
  action: string,
  facts: ChainFacts,
  options?: VerifyOptions,
): VerifyDecision {
  const nowIso = options?.now ?? new Date().toISOString();
  const nowMs = Date.parse(nowIso);
  const maxAgeSec = options?.maxRevocationAgeSec ?? ROOTLINE_MAX_REVOCATION_AGE_SEC;

  // The trace follows the chain as walked (step 2); before the walk
  // succeeds it follows the chain as presented.
  let displayChain: Passport[] = facts.chain;

  const rootPrincipalOf = (chain: Passport[]): string =>
    chain.length > 0 ? chain[chain.length - 1]!.rootPrincipal : '';

  const deny = (
    reason: ReasonCode,
    explanation: string,
    failedOn?: string,
  ): VerifyDecision => ({
    decision: 'DENY',
    reason,
    explanation,
    ...(failedOn !== undefined ? { failedOn } : {}),
    chain: buildTrace(displayChain, nowIso, facts),
    rootPrincipal: rootPrincipalOf(displayChain),
    revocationDataAsOf: facts.revocationDataAsOf,
  });

  // Step 1: resolve the leaf agent.
  if (facts.registryUnavailable) {
    return deny(
      'REGISTRY_UNAVAILABLE',
      'The agent registry could not be reached; failing closed.',
    );
  }
  const leafStatus = facts.registryStatus.get(leafAgent.tokenId);
  if (leafStatus === undefined) {
    return deny('UNKNOWN_AGENT', `No registry token for agent ${leafAgent.tokenId}.`);
  }
  if (leafStatus === 'revoked') {
    return deny('AGENT_REVOKED', `Agent ${leafAgent.tokenId} is revoked in the registry.`);
  }

  // Step 2: walk the chain, leaf to root, following parentPassportHash.
  // The walk must end at a passport with parentPassportHash == null
  // within 3 hops (a depth 0..3 chain has at most 3 hops).
  if (facts.chain.length === 0) {
    return deny('CHAIN_BROKEN', `No passport chain was presented for agent ${leafAgent.tokenId}.`);
  }
  const walked: Passport[] = [facts.chain[0]!];
  const seen = new Set<string>([facts.chain[0]!.fingerprint]);
  let current = facts.chain[0]!;
  let hops = 0;
  while (current.parentPassportHash !== null) {
    hops += 1;
    if (hops > 3) {
      return deny(
        'CHAIN_TOO_DEEP',
        `Delegation chain is more than 3 hops deep (${hops} hops from the leaf agent ${leafAgent.tokenId}).`,
        current.fingerprint,
      );
    }
    const parent = facts.chain.find((p) => p.fingerprint === current.parentPassportHash);
    if (!parent) {
      return deny(
        'CHAIN_BROKEN',
        `Parent passport ${current.parentPassportHash} for passport ${current.fingerprint} was not found.`,
        current.fingerprint,
      );
    }
    if (seen.has(parent.fingerprint)) {
      return deny(
        'CHAIN_BROKEN',
        `Delegation chain loops at passport ${parent.fingerprint}.`,
        parent.fingerprint,
      );
    }
    seen.add(parent.fingerprint);
    walked.push(parent);
    current = parent;
  }
  displayChain = walked;

  // Step 3: the leaf passport must belong to the leaf agent.
  const leaf = walked[0]!;
  if (!sameAgent(leaf.agent, leafAgent)) {
    return deny(
      'PASSPORT_AGENT_MISMATCH',
      `Leaf passport ${leaf.passportId} names agent ${leaf.agent.tokenId}, not the requested agent ${leafAgent.tokenId}.`,
      leaf.fingerprint,
    );
  }

  // Step 4: for each passport in the chain, leaf to root.
  for (let i = 0; i < walked.length; i += 1) {
    const passport = walked[i]!;
    const isLeaf = i === 0;

    // 4a. Recompute the fingerprint. A mismatch means tampering.
    const recomputed = issuedFingerprint(passport);
    if (recomputed !== passport.fingerprint) {
      return deny(
        'FINGERPRINT_MISMATCH',
        `Passport ${passport.passportId} fingerprint does not match its contents; the passport was tampered with.`,
        passport.fingerprint,
      );
    }
    if (passport.passportId !== `rl_${passport.fingerprint.slice(0, 16)}`) {
      return deny(
        'FINGERPRINT_MISMATCH',
        `Passport ${passport.passportId} id does not match its fingerprint; the passport was tampered with.`,
        passport.fingerprint,
      );
    }

    // 4b. Check the anchor: a finalised RegisterData transaction must exist.
    if (!facts.anchors.get(passport.fingerprint)) {
      return deny(
        'ANCHOR_NOT_FOUND',
        `No finalised anchor for passport ${passport.passportId} (${passport.fingerprint}).`,
        passport.fingerprint,
      );
    }

    // 4c. Verify the signature against the expected signer key (section 4.2).
    // Root: one of the keys on the root principal account, else BAD_ROOT.
    // Delegated: the parent passport's agentPublicKey.
    if (passport.parentPassportHash === null) {
      const rootOk = facts.rootAccountKeys.some((key) => verifySignature(passport, key));
      if (!rootOk) {
        return deny(
          'BAD_ROOT',
          `Root passport ${passport.passportId} signature does not verify against any key on account ${passport.rootPrincipal}.`,
          passport.fingerprint,
        );
      }
    } else {
      const parent = walked[i + 1]!;
      if (!verifySignature(passport, parent.agentPublicKey)) {
        return deny(
          'BAD_SIGNATURE',
          `Passport ${passport.passportId} signature does not verify against the parent agent key ${parent.agentPublicKey}.`,
          passport.fingerprint,
        );
      }
    }

    // 4d. Check revocation: passport revocation records, and registry
    // revocation of the agent token. A revoked leaf is REVOKED; a revoked
    // passport above the leaf invalidates the whole branch.
    const registryRevoked = facts.registryStatus.get(passport.agent.tokenId) === 'revoked';
    if (facts.revocations.has(passport.fingerprint) || registryRevoked) {
      if (isLeaf) {
        return deny(
          'REVOKED',
          `Passport ${passport.passportId} has a revocation record.`,
          passport.fingerprint,
        );
      }
      return deny(
        'REVOKED_ANCESTOR',
        `Passport ${passport.passportId} above the leaf has a revocation record. The whole branch is invalid.`,
        passport.fingerprint,
      );
    }

    // 4e. Check expiry: now must be before expiry.
    if (!Number.isNaN(nowMs) && nowMs >= Date.parse(passport.expiry)) {
      return deny(
        'EXPIRED',
        `Passport ${passport.passportId} expired at ${passport.expiry}.`,
        passport.fingerprint,
      );
    }
  }

  // Step 5: attenuation at every hop, leaf upward. First failure denies.
  for (let i = 0; i < walked.length - 1; i += 1) {
    const failure = checkAttenuation(walked[i + 1]!, walked[i]!);
    if (failure) {
      return deny(
        failure.reason,
        `${failure.detail} (passport ${walked[i]!.passportId}).`,
        walked[i]!.fingerprint,
      );
    }
  }

  // Step 6: the root. Granted by the stated human, signed by a key on
  // that human's account.
  const root = walked[walked.length - 1]!;
  const rootSignatureOk = facts.rootAccountKeys.some((key) => verifySignature(root, key));
  if (
    root.grantedBy.kind !== 'human' ||
    root.grantedBy.account !== root.rootPrincipal ||
    !rootSignatureOk
  ) {
    return deny(
      'BAD_ROOT',
      `Root passport ${root.passportId} was not granted by its stated human ${root.rootPrincipal}, or its signature does not match the account keys.`,
      root.fingerprint,
    );
  }

  // Step 7: the action.
  if (!PERMISSIONS.includes(action as Permission)) {
    return deny(
      'UNKNOWN_ACTION',
      `Unknown action "${action}"; it is not in the permission vocabulary.`,
      leaf.fingerprint,
    );
  }
  const actionPermission = action as Permission;
  if (!leaf.permitted.includes(actionPermission)) {
    return deny(
      'ACTION_NOT_PERMITTED',
      `Agent ${leafAgent.tokenId} was never granted ${action}.`,
      leaf.fingerprint,
    );
  }
  if (leaf.prohibited.includes(actionPermission)) {
    return deny(
      'ACTION_PROHIBITED',
      `Action ${action} is prohibited for agent ${leafAgent.tokenId}.`,
      leaf.fingerprint,
    );
  }
  if (
    options?.amountCcd !== undefined &&
    leaf.constraints?.maxSpendCcd !== undefined &&
    options.amountCcd > leaf.constraints.maxSpendCcd
  ) {
    return deny(
      'SPEND_LIMIT_EXCEEDED',
      `Amount ${options.amountCcd} CCD exceeds the spend limit of ${leaf.constraints.maxSpendCcd} CCD for ${action}.`,
      leaf.fingerprint,
    );
  }

  // Step 8: freshness. Runs even when everything else passes: stale good
  // news is not good news. Fail closed.
  const asOfMs = Date.parse(facts.revocationDataAsOf);
  if (Number.isNaN(asOfMs) || (nowMs - asOfMs) / 1000 > maxAgeSec) {
    return deny(
      'STALE_REVOCATION_DATA',
      `Revocation data as of ${facts.revocationDataAsOf} is older than the ${maxAgeSec}s freshness window; failing closed.`,
      leaf.fingerprint,
    );
  }

  // Step 9: allow, with the full chain trace.
  return {
    decision: 'ALLOW',
    reason: 'ALLOW',
    explanation: `Agent ${leafAgent.tokenId} may ${action}; chain valid from root principal ${root.rootPrincipal}.`,
    chain: buildTrace(walked, nowIso, facts),
    rootPrincipal: root.rootPrincipal,
    revocationDataAsOf: facts.revocationDataAsOf,
  };
}
