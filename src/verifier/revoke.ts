/**
 * revokeDelegation, the production revocation path (ARCHITECTURE.md
 * section 8.2, P0 fix). Browser safe: no Node imports, no MCP SDK, no
 * zod, so the Rogue Subagent Test can run the exact same path in the
 * browser demo that the MCP verifier runs on the server.
 *
 * The caller supplies a `revoker` identity AND a signed authorization
 * (src/verifier/revoke-auth.ts) bound to this passport fingerprint,
 * this reason, a one-time nonce and an expiry. A bare revoker string
 * is a claim, not proof, and is never trusted on its own.
 *
 * - Human revocations (revoker is the granter account or the root
 *   principal) must be signed by a key listed on that Concordium
 *   account, resolved through the registry client.
 * - Agent revocations (revoker is the granting agent's token id) must
 *   be signed by the granting agent's key: the parent passport's
 *   agentPublicKey.
 * - A nonce the verifier has already seen is rejected as a replay.
 * - Only after the signature, expiry and nonce all check out is the
 *   revocation record anchored, and only then is the nonce spent.
 * Anything else is refused without anchoring anything.
 *
 * The only shortcut a demo takes is the registry client: the mock
 * client anchors in memory (mock_tx_revoke_...) instead of on chain.
 * Every check above runs on the same code either way.
 */
import {
  checkRevocationAuthorizationShape,
  verifyRevocationAuthorization,
  type RevocationAuthorization,
} from './revoke-auth.js';
import { simulateRevocation } from '../graph/simulator.js';
import type { Passport, RevocationRecord } from '../passport/types.js';

/** A lookup over the passports the verifier knows about. */
export interface RevocationPassportSource {
  get(fingerprint: string): Passport | undefined;
  all(): Passport[];
}

/**
 * The only registry calls the revocation path needs. The real
 * RegistryClient satisfies this; the demo fake client does too.
 */
export interface RevocationRegistryClient {
  getAccountKeys(accountAddress: string): Promise<string[]>;
  anchorRevocation(
    record: RevocationRecord,
    sender?: string,
    signerKeyHex?: string,
  ): Promise<string>;
}

export interface RevokeDeps {
  client: RevocationRegistryClient;
  passports: RevocationPassportSource;
  /**
   * Throwaway testnet account that pays for revocation anchors, with
   * its signing key. The verifier holds no production keys: this is
   * the demo key-custody shortcut (ARCHITECTURE.md section 11), a
   * throwaway testnet key configured from the environment. When
   * absent, anchoring is left to the registry client, which may
   * refuse; a test double may accept the call without one.
   */
  revocationSender?: { sender: string; signerKeyHex: string };
  /**
   * Nonces of revocation authorizations already spent. Created lazily
   * when absent. Process-local: a restart clears it, but a replayed
   * authorization can only re-revoke a passport that is already
   * revoked (revocation is permanent), and every authorization also
   * carries a short expiry.
   */
  usedRevocationNonces?: Set<string>;
}

export type RevokeError = {
  error:
    | 'PASSPORT_NOT_FOUND'
    | 'NOT_AUTHORISED'
    | 'INVALID_AUTHORIZATION'
    | 'REPLAYED_AUTHORIZATION'
    | 'REGISTRY_UNAVAILABLE'
    | 'ANCHOR_FAILED';
  explanation: string;
};

export interface RevokeSuccess {
  passportFingerprint: string;
  revokedBy: string;
  /**
   * Submission time, when the core built the record. The on chain
   * revocation time is the anchor transaction's block time: the
   * payload carries no revokedAt.
   */
  revokedAt: string;
  reason: string;
  transactionHash: string;
  affectedDescendants: { agentTokenId: string; depth: number; reason: 'REVOKED_ANCESTOR' }[];
}

export async function revokeDelegationCore(
  deps: RevokeDeps,
  input: {
    passportFingerprint: string;
    reason: string;
    revoker: string;
    authorization: RevocationAuthorization;
  },
): Promise<RevokeSuccess | RevokeError> {
  const { client, passports, revocationSender } = deps;
  const { passportFingerprint, reason, revoker, authorization } = input;

  const passport = passports.get(passportFingerprint);
  if (!passport) {
    return { error: 'PASSPORT_NOT_FOUND', explanation: `No passport with fingerprint ${passportFingerprint}.` };
  }

  const granter =
    passport.grantedBy.kind === 'human' ? passport.grantedBy.account : passport.grantedBy.tokenId;
  const authorised = new Set([granter, passport.rootPrincipal]);
  if (!authorised.has(revoker)) {
    return {
      error: 'NOT_AUTHORISED',
      explanation:
        `Revoker ${revoker} is not the granter (${granter}) or the root principal ` +
        `(${passport.rootPrincipal}) of passport ${passportFingerprint}. No revocation was anchored.`,
    };
  }

  // The revoker string is a claim; the authorization is the proof.
  const nowIso = new Date().toISOString();
  const shapeError = checkRevocationAuthorizationShape(authorization, nowIso);
  if (shapeError !== null) {
    return { error: 'INVALID_AUTHORIZATION', explanation: `Revocation authorization rejected: ${shapeError}. No revocation was anchored.` };
  }
  const authInput = { passportFingerprint, reason, nonce: authorization.nonce, expiry: authorization.expiry };

  const usedNonces = deps.usedRevocationNonces ?? (deps.usedRevocationNonces = new Set<string>());
  if (usedNonces.has(authorization.nonce)) {
    return { error: 'REPLAYED_AUTHORIZATION', explanation: `Revocation authorization nonce ${authorization.nonce} has already been used. No revocation was anchored.` };
  }

  const isHumanRevoker = revoker === passport.rootPrincipal || passport.grantedBy.kind === 'human';
  let signatureOk = false;
  if (isHumanRevoker) {
    // Human path: the signer key must be listed on the revoker's
    // Concordium account, resolved from the registry, not from the
    // caller's say-so.
    let accountKeys: string[];
    try {
      accountKeys = await client.getAccountKeys(revoker);
    } catch {
      return {
        error: 'REGISTRY_UNAVAILABLE',
        explanation: `The registry could not be reached to resolve the account keys for ${revoker}. Failing closed; no revocation was anchored.`,
      };
    }
    signatureOk = accountKeys.some((key) =>
      verifyRevocationAuthorization(authInput, authorization, key),
    );
  } else {
    // Agent path: the signer key must be the granting agent's key.
    const parent = passport.parentPassportHash === null ? undefined : passports.get(passport.parentPassportHash);
    if (!parent) {
      return {
        error: 'NOT_AUTHORISED',
        explanation: `Revoker ${revoker} is the granting agent of passport ${passportFingerprint}, but the parent passport is not held by the verifier, so the granting key cannot be resolved. No revocation was anchored.`,
      };
    }
    signatureOk = verifyRevocationAuthorization(authInput, authorization, parent.agentPublicKey);
  }
  if (!signatureOk) {
    return {
      error: 'INVALID_AUTHORIZATION',
      explanation:
        `Revocation authorization signature does not verify for revoker ${revoker} on passport ${passportFingerprint}. ` +
        `A caller-supplied revoker address is not proof of authority. No revocation was anchored.`,
    };
  }

  // Submission time, not the on chain revocation time: the payload
  // carries no revokedAt, and the anchor block time is the time.
  const revokedAt = new Date().toISOString();
  const record: RevocationRecord = {
    type: 'rootline/revoke/1',
    passportFingerprint,
    revokedBy: revoker,
    revokedAt,
    reason,
  };

  let transactionHash: string;
  try {
    // The revocation signer is passed through when configured; the real
    // client throws a clear error when it is absent (nothing is sent),
    // and a test double may accept the call without one.
    transactionHash = await client.anchorRevocation(
      record,
      revocationSender?.sender,
      revocationSender?.signerKeyHex,
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { error: 'ANCHOR_FAILED', explanation: `Anchoring the revocation failed: ${message}` };
  }

  // The revocation is anchored: spend the nonce so the authorization
  // can never be replayed.
  usedNonces.add(authorization.nonce);

  let affectedDescendants: RevokeSuccess['affectedDescendants'] = [];
  try {
    affectedDescendants = simulateRevocation(passports.all(), passportFingerprint);
  } catch {
    affectedDescendants = [];
  }

  return {
    passportFingerprint,
    revokedBy: revoker,
    revokedAt,
    reason,
    transactionHash,
    affectedDescendants,
  };
}
