/**
 * Signed revocation authorizations (P0 fix: revocation authorization).
 *
 * `revokeDelegation` used to trust a caller-supplied `revoker` string:
 * anyone who knew the granter's account address or agent token id could
 * claim to be them and revoke a passport. A revocation now requires a
 * cryptographic authorization bound to the exact revocation:
 *
 *   message = canonical JSON of {
 *     type: 'rootline/revoke-auth/1',
 *     passportFingerprint, reason, nonce, expiry
 *   }
 *
 *   - Human revocations are signed with a key listed on the authorised
 *     Concordium account (the granter account or the root principal).
 *   - Agent revocations are signed with the granting agent's key (the
 *     parent passport's agentPublicKey).
 *   - The signature is bound to the passport fingerprint, the reason,
 *     a one-time nonce and an expiry, so an authorization cannot be
 *     replayed for a different passport or reason, and cannot be reused
 *     after its expiry or once its nonce has been spent.
 *
 * The nonce set lives in the verifier process (VerifierDeps
 * `usedRevocationNonces`); a restart clears it, but a replayed
 * authorization can only re-revoke a passport that is already revoked —
 * revocation is permanent — so the durable harm of a cross-restart
 * replay is nil. The expiry bounds the replay window to at most
 * REVOCATION_AUTH_MAX_TTL_SEC.
 */
import canonicalize from 'canonicalize';
import nacl from 'tweetnacl';
import { parseStrictIso8601Utc } from '../passport/dates.js';

export const REVOCATION_AUTH_MESSAGE_TYPE = 'rootline/revoke-auth/1';
/** Maximum lifetime of a revocation authorization, in seconds. */
export const REVOCATION_AUTH_MAX_TTL_SEC = 600;

export interface RevocationAuthorization {
  /** Hex Ed25519 public key of the signer. */
  publicKey: string;
  /** Hex Ed25519 signature over the canonical authorization message. */
  signature: string;
  /** One-time value; the verifier rejects a nonce it has already seen. */
  nonce: string;
  /** Strict ISO-8601 UTC; the authorization is dead after this time. */
  expiry: string;
}

export interface RevocationAuthInput {
  passportFingerprint: string;
  reason: string;
  nonce: string;
  expiry: string;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

/** Canonical bytes of the authorization message. Throws on bad input. */
export function revocationAuthMessageBytes(input: RevocationAuthInput): Buffer {
  const text = canonicalize({
    type: REVOCATION_AUTH_MESSAGE_TYPE,
    passportFingerprint: input.passportFingerprint,
    reason: input.reason,
    nonce: input.nonce,
    expiry: input.expiry,
  });
  if (text === undefined) {
    throw new Error('revocation authorization cannot be canonicalised');
  }
  return Buffer.from(text, 'utf8');
}

/** Sign a revocation authorization with an Ed25519 secret key. */
export function signRevocationAuthorization(
  input: RevocationAuthInput,
  secretKey: Uint8Array,
): RevocationAuthorization {
  const keyPair = nacl.sign.keyPair.fromSecretKey(secretKey);
  const signature = nacl.sign.detached(revocationAuthMessageBytes(input), secretKey);
  return {
    publicKey: Buffer.from(keyPair.publicKey).toString('hex'),
    signature: Buffer.from(signature).toString('hex'),
    nonce: input.nonce,
    expiry: input.expiry,
  };
}

/**
 * Validate the shape and expiry of an authorization (not the signature):
 * nonce must be a non-empty string, expiry must be a strict ISO-8601 UTC
 * timestamp after `now` and within REVOCATION_AUTH_MAX_TTL_SEC of it.
 * Returns an error string, or null when the authorization is well-formed
 * and live.
 */
export function checkRevocationAuthorizationShape(
  auth: RevocationAuthorization,
  nowIso: string,
): string | null {
  if (!auth || typeof auth !== 'object') return 'authorization is missing';
  if (typeof auth.nonce !== 'string' || auth.nonce.length === 0 || auth.nonce.length > 128) {
    return 'authorization nonce must be a non-empty string of at most 128 characters';
  }
  if (typeof auth.publicKey !== 'string' || typeof auth.signature !== 'string') {
    return 'authorization must carry a publicKey and a signature';
  }
  const expiryMs = parseStrictIso8601Utc(auth.expiry);
  const nowMs = parseStrictIso8601Utc(nowIso);
  if (expiryMs === null) return `authorization expiry ${auth.expiry} is not a valid ISO-8601 UTC timestamp`;
  if (nowMs === null) return `verifier clock ${nowIso} is not a valid ISO-8601 UTC timestamp`;
  if (expiryMs <= nowMs) return 'authorization has expired';
  if (expiryMs - nowMs > REVOCATION_AUTH_MAX_TTL_SEC * 1000) {
    return `authorization expiry is more than ${REVOCATION_AUTH_MAX_TTL_SEC}s in the future`;
  }
  return null;
}

/**
 * Verify an authorization signature against an expected Ed25519 public
 * key. The signer's stated publicKey must equal the expected key, and
 * the signature must verify over the canonical message. Returns false
 * (never throws) on any mismatch or malformed key/signature.
 */
export function verifyRevocationAuthorization(
  input: RevocationAuthInput,
  auth: RevocationAuthorization,
  expectedPublicKeyHex: string,
): boolean {
  if (auth.publicKey.toLowerCase() !== expectedPublicKeyHex.toLowerCase()) return false;
  const keyBytes = hexToBytes(expectedPublicKeyHex);
  const sigBytes = hexToBytes(auth.signature);
  if (keyBytes === null || sigBytes === null || keyBytes.length !== 32 || sigBytes.length !== 64) {
    return false;
  }
  try {
    return nacl.sign.detached.verify(revocationAuthMessageBytes(input), sigBytes, keyBytes);
  } catch {
    return false;
  }
}
