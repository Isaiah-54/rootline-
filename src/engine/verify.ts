/**
 * Chain verification. ARCHITECTURE.md section 6.
 * Implemented Day 3 (4 December). Pure function over fetched facts:
 * the engine makes no network calls, which is what makes it unit testable
 * without a chain.
 *
 * Steps run in section 6.2 order, literally: leaf resolution, chain walk,
 * leaf agent match, per-passport checks (fingerprint, anchor, signature,
 * revocation, expiry, badge), attenuation at every hop, root check, action check,
 * freshness check, then ALLOW.
 */
import nacl from 'tweetnacl';
import { createHash } from 'node:crypto';
import { canonicalBytes, fingerprint, passportBody } from '../passport/canonical.js';
import { parseStrictIso8601Utc } from '../passport/dates.js';
import { ccdToMicroCcd, isValidSpendLimit, SPENDING_ACTIONS } from './money.js';
import { checkAttenuation } from './attenuation.js';
import type {
  BadgeFact,
  ChainHop,
  Passport,
  Permission,
  ReasonCode,
  RevocationSnapshot,
  TokenAddress,
  VerifyDecision,
} from '../passport/types.js';
import { PERMISSIONS } from '../passport/types.js';

/** Default freshness window (ARCHITECTURE.md section 8.3): 600 seconds. */
export const ROOTLINE_MAX_REVOCATION_AGE_SEC = 600;

/**
 * Clock-skew allowance for revocation data (P0 fix): a revocation
 * snapshot timestamped in the future is only tolerated within this
 * window, to absorb honest clock differences between the indexer and
 * the verifier. Anything further ahead is treated as a bad snapshot
 * and fails closed with STALE_REVOCATION_DATA.
 */
export const REVOCATION_CLOCK_SKEW_SEC = 300;

/** Chain facts fetched by the caller and handed to the engine. */
export interface ChainFacts {
  /** Passports in chain order, leaf first, root last. */
  chain: Passport[];
  /** Fingerprint -> true when a finalised RegisterData anchor exists, or the token metadata links the fingerprint on chain. */
  anchors: Map<string, boolean>;
  /** Fingerprint -> revocation record, when one exists. */
  revocations: Map<string, { revokedBy: string; revokedAt: string }>;
  /** Token id -> registry status for every agent in the chain. */
  registryStatus: Map<string, 'active' | 'revoked'>;
  /**
   * Token id -> Verified by Concordium badge fact for every agent in the chain, when
   * the caller read the hosted badge check (server paths: the REST
   * endpoint and the MCP tool). Optional for back compatibility:
   * callers that cannot read the badge check (the frontend saved
   * chain, which builds its facts locally with no network) omit the
   * map and step 4f is skipped. A caller that supplies the map
   * enforces it: a hop whose badge is presented but invalid denies
   * with BADGE_INVALID, and a hop with no card (status 'none') is
   * reported as such and decided by the passport chain alone.
   */
  badges?: Map<string, BadgeFact>;
  /** Public keys listed on the root principal Concordium account. */
  rootAccountKeys: string[];
  /** ISO 8601 UTC timestamp of the revocation data used. */
  revocationDataAsOf: string;
  /**
   * Finalized-block snapshot the revocation reads are current as of,
   * when the caller took one (server paths). When present, Step 8
   * measures freshness from the snapshot's block time, not from
   * revocationDataAsOf: the block time is the chain's time, so the
   * window is meaningful. When absent (frontend saved chain, older
   * callers), Step 8 uses revocationDataAsOf exactly as before.
   */
  revocationSnapshot?: RevocationSnapshot;
  /**
   * Owner of the root agent token, as the registry reports it (P0 fix:
   * authority-root ownership). When the caller supplies it, the engine
   * requires it to be the human root principal: a valid signature alone
   * must not conceal an ownership mismatch. When it is absent (callers
   * that cannot read the owner), the check is skipped and the signature
   * checks are the only root proof.
   */
  rootAgentOwner?: string;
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

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** Decode a base58 string to bytes, or null when it is not valid base58. */
function base58Decode(text: string): Buffer | null {
  let n = 0n;
  for (const char of text) {
    const digit = BASE58_ALPHABET.indexOf(char);
    if (digit < 0) return null;
    n = n * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  let leading = 0;
  while (leading < text.length && text[leading] === '1') leading++;
  return Buffer.concat([Buffer.alloc(leading), Buffer.from(bytes)]);
}

/**
 * Compare two Concordium account addresses that may be in different
 * encodings (P0 fix: authority-root ownership). The registry reports an
 * owner either as the base58 account address (indexer path) or as the
 * raw 32-byte address hex (node path), while a passport names the human
 * root principal as the base58 address. Exact string equality is the
 * common case; otherwise a base58check payload (32 address bytes plus
 * a 4-byte double-SHA-256 checksum, with or without a 1-byte version
 * prefix) is decoded and compared against the hex form byte for byte.
 */
export function accountAddressesEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a === b) return true;
  if (a.toLowerCase() === b.toLowerCase()) return true;
  const hexForm = /^[0-9a-fA-F]{64}$/.test(a) ? a.toLowerCase() : /^[0-9a-fA-F]{64}$/.test(b) ? b.toLowerCase() : null;
  const base58Form = hexForm === a.toLowerCase() ? b : hexForm === b.toLowerCase() ? a : null;
  if (hexForm === null || base58Form === null) return false;
  const decoded = base58Decode(base58Form);
  if (decoded === null || (decoded.length !== 36 && decoded.length !== 37)) return false;
  const payload = decoded.length === 37 ? decoded.subarray(1, 33) : decoded.subarray(0, 32);
  const checksum = decoded.subarray(decoded.length - 4);
  const expect = createHash('sha256')
    .update(createHash('sha256').update(decoded.subarray(0, decoded.length - 4)).digest())
    .digest()
    .subarray(0, 4);
  if (!checksum.equals(expect)) return false;
  return Buffer.from(hexForm, 'hex').equals(payload);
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
  if (!passport || typeof passport !== 'object') return false;
  if (!passport.signature || typeof passport.signature !== 'object') return false;
  if (passport.signature.algorithm !== 'ed25519') return false;
  // A signature that does not record its signer key cannot be checked
  // against the expected key: deny, never throw. (The live-run dApp
  // records publicKey null for a wallet signature — the page cannot read
  // the wallet key — and the old code crashed here on null.toLowerCase().)
  if (typeof passport.signature.publicKey !== 'string') return false;
  if (typeof expectedPublicKeyHex !== 'string') return false;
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

function accountAddressBytes(address: string): Buffer | null {
  if (/^[0-9a-fA-F]{64}$/.test(address)) return Buffer.from(address, 'hex');
  const decoded = base58Decode(address);
  if (decoded === null || (decoded.length !== 36 && decoded.length !== 37)) return null;
  const payload = decoded.length === 37 ? decoded.subarray(1, 33) : decoded.subarray(0, 32);
  const checksum = decoded.subarray(decoded.length - 4);
  const expect = createHash('sha256')
    .update(createHash('sha256').update(decoded.subarray(0, decoded.length - 4)).digest())
    .digest()
    .subarray(0, 4);
  return checksum.equals(expect) ? Buffer.from(payload) : null;
}

/**
 * Root passport signature. Two valid forms: a raw Ed25519 signature over
 * the canonical passport bytes (seed signer), and the Concordium wallet
 * account signature, which signs sha256(account address bytes, eight
 * zero bytes, canonical bytes). The wallet form is how any wallet owner
 * signs as their own root, so accepting it is what makes the live demo
 * runnable by anyone. The recorded publicKey may be null for a wallet
 * signature because the page cannot read the wallet key; the expected
 * key here comes from the root account on chain, so a null recorded key
 * is not a weakness. A recorded key that differs still denies.
 */
function verifyRootSignature(passport: Passport, expectedPublicKeyHex: string): boolean {
  if (!passport?.signature || passport.signature.algorithm !== 'ed25519') return false;
  const recorded = passport.signature.publicKey;
  if (typeof recorded === 'string' && recorded.toLowerCase() !== expectedPublicKeyHex.toLowerCase()) return false;
  if (recorded !== null && typeof recorded !== 'string') return false;
  const keyBytes = hexToBytes(expectedPublicKeyHex);
  const sigBytes = hexToBytes(passport.signature.signature);
  if (!keyBytes || !sigBytes || keyBytes.length !== 32 || sigBytes.length !== 64) return false;
  const body = canonicalBytes(passportBody(passport));
  try {
    if (nacl.sign.detached.verify(body, sigBytes, keyBytes)) return true;
  } catch { return false; }
  const accountBytes = accountAddressBytes(passport.rootPrincipal);
  if (!accountBytes) return false;
  const walletHash = createHash('sha256')
    .update(accountBytes)
    .update(Buffer.alloc(8))
    .update(body)
    .digest();
  try {
    return nacl.sign.detached.verify(new Uint8Array(walletHash), sigBytes, keyBytes);
  } catch { return false; }
}

/**
 * Verify a single presented passport is genuine: its Ed25519 signature
 * must verify over the canonical bytes of its body against the key the
 * passport itself names as its signer (signature.publicKey). Exported
 * for the anchor endpoint (api/anchor.ts), which must check one
 * presented passport without running the full chain verification. This
 * is the engine's step 4c logic, factored out so there is exactly one
 * implementation: for a delegated passport the engine compares against
 * the parent passport's agentPublicKey, which is the same key the
 * passport records here; for a root passport the engine tries the keys
 * on the root account, and the anchor endpoint additionally requires
 * the authorization to be signed by this same key.
 */
export function verifyPassportSignature(
  passport: Passport,
  expectedPublicKeyHex: string,
): boolean {
  return verifySignature(passport, expectedPublicKeyHex);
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
  const childExpiryMs = parseStrictIso8601Utc(child.expiry);
  const parentExpiryMs = parseStrictIso8601Utc(parent.expiry);
  if (childExpiryMs !== null && parentExpiryMs !== null && childExpiryMs < parentExpiryMs) {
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
  const nowMs = parseStrictIso8601Utc(nowIso);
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
    } else {
      // Fail closed on display too: an unparseable expiry is shown as
      // expired, never as valid.
      const expiryMs = parseStrictIso8601Utc(passport.expiry);
      if (expiryMs === null || (nowMs !== null && nowMs >= expiryMs)) {
        status = 'expired';
      }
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
  const nowMs = parseStrictIso8601Utc(nowIso);
  const maxAgeSec = options?.maxRevocationAgeSec ?? ROOTLINE_MAX_REVOCATION_AGE_SEC;

  // Freshness anchor (item 3): when the caller took a finalized-block
  // snapshot, the snapshot's block time IS the data's as-of time. A
  // caller-supplied revocationDataAsOf is ignored in that case, so a
  // server clock can never make stale data look fresh by asserting a
  // recent timestamp. Without a snapshot the old behaviour stands.
  const effectiveAsOf = facts.revocationSnapshot?.blockTime ?? facts.revocationDataAsOf;
  const snapshotOut =
    facts.revocationSnapshot !== undefined
      ? { revocationSnapshot: facts.revocationSnapshot }
      : {};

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
    revocationDataAsOf: effectiveAsOf,
    ...snapshotOut,
  });

  // Step 0: the verifier clock itself must parse. P0 fix: an
  // unparseable clock used to disable the expiry check (NaN comparisons
  // are false) and let the freshness check pass. Fail closed instead of
  // verifying against a clock that cannot be read.
  if (nowMs === null) {
    return deny(
      'STALE_REVOCATION_DATA',
      `Verifier clock ${nowIso} is not a valid ISO-8601 UTC timestamp; failing closed.`,
    );
  }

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
    // A body that cannot be canonicalised at all (e.g. a non-finite
    // spend limit smuggled in-process, where JSON cannot carry it) is
    // not a passport the verifier can trust: deny, never throw.
    let recomputed: string;
    try {
      recomputed = issuedFingerprint(passport);
    } catch {
      return deny(
        'FINGERPRINT_MISMATCH',
        `Passport ${passport.passportId} body cannot be canonicalised; the passport cannot be verified.`,
        passport.fingerprint,
      );
    }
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
      const rootOk = facts.rootAccountKeys.some((key) => verifyRootSignature(passport, key));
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

    // 4e. Check expiry: now must be before expiry. P0 fix: an
    // unparseable expiry (or issuedAt) is a denial, never a pass —
    // the old `!isNaN(nowMs) && nowMs >= Date.parse(expiry)` guard let
    // a malformed expiry through whenever Date.parse returned NaN.
    const expiryMs = parseStrictIso8601Utc(passport.expiry);
    const issuedAtMs = parseStrictIso8601Utc(passport.issuedAt);
    if (expiryMs === null) {
      return deny(
        'INVALID_DATE',
        `Passport ${passport.passportId} expiry ${passport.expiry} is not a valid ISO-8601 UTC timestamp.`,
        passport.fingerprint,
      );
    }
    if (issuedAtMs === null) {
      return deny(
        'INVALID_DATE',
        `Passport ${passport.passportId} issuedAt ${passport.issuedAt} is not a valid ISO-8601 UTC timestamp.`,
        passport.fingerprint,
      );
    }
    if (nowMs >= expiryMs) {
      return deny(
        'EXPIRED',
        `Passport ${passport.passportId} expired at ${passport.expiry}.`,
        passport.fingerprint,
      );
    }

    // 4f. Check the Verified by Concordium badge (ARCHITECTURE.md section
    // 6.2 step 4f): when the caller supplied badge facts, a hop whose
    // badge is presented but fails the hosted badge check denies
    // BADGE_INVALID. A hop with no Agent Card has no badge to check
    // (status 'none') and the passport chain decides alone: the
    // revocation experiment branch (tokens 1780-1782) has no cards,
    // and its ALLOW-then-DENY proof must keep working. The check runs
    // after revocation (4d), so a revoked passport still denies with
    // REVOKED or REVOKED_ANCESTOR, not BADGE_INVALID. When the caller
    // supplied no badge facts at all, the step is skipped.
    const badgeFact = facts.badges?.get(passport.agent.tokenId);
    if (badgeFact !== undefined && badgeFact.status === 'invalid') {
      return deny(
        'BADGE_INVALID',
        `Agent ${passport.agent.tokenId} badge ${badgeFact.badge} is invalid: ${
          badgeFact.issues.length > 0
            ? badgeFact.issues.join('; ')
            : 'the hosted badge check failed'
        }.`,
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
  // that human's account, AND the root agent token owned by that human
  // (P0 fix: authority-root ownership). A valid signature alone must
  // not conceal an ownership mismatch: the registry owner is resolved
  // independently of the passport's own claims.
  const root = walked[walked.length - 1]!;
  const rootSignatureOk = facts.rootAccountKeys.some((key) => verifyRootSignature(root, key));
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
  if (
    facts.rootAgentOwner !== undefined &&
    !accountAddressesEqual(facts.rootAgentOwner, root.rootPrincipal)
  ) {
    return deny(
      'ROOT_OWNER_MISMATCH',
      `Root agent ${root.agent.tokenId} is owned by ${facts.rootAgentOwner}, not by the root principal ${root.rootPrincipal} named in passport ${root.passportId}. A signature cannot transfer registry ownership.`,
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
  // Spend gate (P0 fix: spending bypass). The old check only ran when
  // options.amountCcd was supplied, so a MAKE_PURCHASE or TRANSFER_FUNDS
  // call with no amount skipped the limit entirely. Spending actions
  // now REQUIRE an amount; the amount must be a positive, finite CCD
  // value representable in whole microCCD; the leaf limit, when present,
  // must itself be finite, non-negative and exactly representable; and
  // the comparison is done in integer microCCD, never in floats.
  // The amount verified here is the amount the caller passes in: every
  // merchant path must pass the amount it is actually about to charge
  // (the x402 dataset service passes its 1 test CCD price).
  if (SPENDING_ACTIONS.includes(action)) {
    if (options?.amountCcd === undefined) {
      return deny(
        'AMOUNT_REQUIRED',
        `Action ${action} moves money but no amount was supplied; the spend cannot be verified against the passport limit.`,
        leaf.fingerprint,
      );
    }
    const amountMicro = ccdToMicroCcd(options.amountCcd);
    if (amountMicro === null || amountMicro <= 0n) {
      return deny(
        'INVALID_AMOUNT',
        `Amount ${String(options.amountCcd)} CCD for ${action} is not a positive CCD amount representable in whole microCCD.`,
        leaf.fingerprint,
      );
    }
    const limit = leaf.constraints?.maxSpendCcd;
    if (limit !== undefined) {
      if (!isValidSpendLimit(limit)) {
        return deny(
          'INVALID_SPEND_LIMIT',
          `Spend limit ${String(limit)} CCD on passport ${leaf.passportId} is not a finite, non-negative CCD amount.`,
          leaf.fingerprint,
        );
      }
      const limitMicro = ccdToMicroCcd(limit)!;
      if (amountMicro > limitMicro) {
        return deny(
          'SPEND_LIMIT_EXCEEDED',
          `Amount ${options.amountCcd} CCD exceeds the spend limit of ${limit} CCD for ${action}.`,
          leaf.fingerprint,
        );
      }
    }
  } else if (options?.amountCcd !== undefined) {
    // Non-spending actions with an amount supplied (e.g. a merchant
    // quoting a price for a read): the amount still has to be a real
    // number and the leaf limit still binds, in integer microCCD.
    const amountMicro = ccdToMicroCcd(options.amountCcd);
    if (amountMicro === null || amountMicro < 0n) {
      return deny(
        'INVALID_AMOUNT',
        `Amount ${String(options.amountCcd)} CCD for ${action} is not a CCD amount representable in whole microCCD.`,
        leaf.fingerprint,
      );
    }
    const limit = leaf.constraints?.maxSpendCcd;
    if (limit !== undefined) {
      if (!isValidSpendLimit(limit)) {
        return deny(
          'INVALID_SPEND_LIMIT',
          `Spend limit ${String(limit)} CCD on passport ${leaf.passportId} is not a finite, non-negative CCD amount.`,
          leaf.fingerprint,
        );
      }
      const limitMicro = ccdToMicroCcd(limit)!;
      if (amountMicro > limitMicro) {
        return deny(
          'SPEND_LIMIT_EXCEEDED',
          `Amount ${options.amountCcd} CCD exceeds the spend limit of ${limit} CCD for ${action}.`,
          leaf.fingerprint,
        );
      }
    }
  }

  // Step 8: freshness. Runs even when everything else passes: stale good
  // news is not good news. Fail closed. P0 fix: an unparseable snapshot
  // timestamp used to pass (NaN age is never over the window), and a
  // snapshot dated in the future was accepted without question. Both
  // now deny; a future-dated snapshot is tolerated only inside the
  // REVOCATION_CLOCK_SKEW_SEC allowance for honest clock differences.
  // Item 3: the timestamp measured here is the finalized-block time
  // when the caller took a snapshot, never a server clock asserting
  // its own freshness.
  const asOfMs = parseStrictIso8601Utc(effectiveAsOf);
  if (asOfMs === null) {
    return deny(
      'STALE_REVOCATION_DATA',
      `Revocation data timestamp ${effectiveAsOf} is not a valid ISO-8601 UTC timestamp; failing closed.`,
      leaf.fingerprint,
    );
  }
  if (asOfMs - nowMs > REVOCATION_CLOCK_SKEW_SEC * 1000) {
    return deny(
      'STALE_REVOCATION_DATA',
      `Revocation data as of ${effectiveAsOf} is dated ${Math.round((asOfMs - nowMs) / 1000)}s in the future, beyond the ${REVOCATION_CLOCK_SKEW_SEC}s clock-skew allowance; failing closed.`,
      leaf.fingerprint,
    );
  }
  if ((nowMs - asOfMs) / 1000 > maxAgeSec) {
    return deny(
      'STALE_REVOCATION_DATA',
      `Revocation data as of ${effectiveAsOf}${facts.revocationSnapshot !== undefined ? ` (finalized block ${facts.revocationSnapshot.blockHeight})` : ''} is older than the ${maxAgeSec}s freshness window; failing closed.`,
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
    revocationDataAsOf: effectiveAsOf,
    ...snapshotOut,
  };
}
