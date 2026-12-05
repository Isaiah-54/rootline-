/**
 * Signed anchor authorizations (endpoint protection: anchor auth).
 *
 * POST /api/anchor used to trust any caller who knew a fingerprint:
 * anyone could spend the facilitator's CCD anchoring arbitrary
 * passports, with no proof they held the issuing key. An anchor now
 * requires a cryptographic authorization bound to the exact anchor:
 *
 *   message = canonical JSON of {
 *     type: 'rootline/anchor-auth/1',
 *     passportFingerprint, passportId, nonce, expiry
 *   }
 *
 *   - The authorization is signed with the passport's issuer key: the
 *     key that signed the passport itself (the parent agent key for a
 *     child passport, the human root key for a root passport). The
 *     endpoint checks the passport signature against that same key
 *     first, so the authorization cannot be presented for a passport
 *     the signer did not issue.
 *   - The signature is bound to the passport fingerprint and id, a
 *     one-time nonce and an expiry, so an authorization cannot be
 *     replayed for a different passport, and cannot be reused after
 *     its expiry or once its nonce has been spent.
 *
 * The nonce set lives in the anchor handler process (AnchorHandlerDeps
 * `usedAnchorNonces`); a restart clears it, but a replayed
 * authorization can only re-anchor a passport that is already anchored
 * — the duplicate check answers 409 ALREADY_ANCHORED from chain state,
 * which survives restarts — so the durable harm of a cross-restart
 * replay is nil. The expiry bounds the replay window to at most
 * ANCHOR_AUTH_MAX_TTL_SEC.
 *
 * The dApp delegation flow signs this message with the saved parent
 * agent key (RL.ed25519Sign over RL.canonicalText in index.html).
 * The canonical JSON here and in the dApp must stay identical: flat
 * string fields, keys sorted, no whitespace (RFC 8785).
 */
import canonicalize from 'canonicalize';
import nacl from 'tweetnacl';
import { parseStrictIso8601Utc } from '../passport/dates.js';

export const ANCHOR_AUTH_MESSAGE_TYPE = 'rootline/anchor-auth/1';
/** Maximum lifetime of an anchor authorization, in seconds. */
export const ANCHOR_AUTH_MAX_TTL_SEC = 600;

export interface AnchorAuthorization {
  /** Hex Ed25519 public key of the signer (the passport issuer key). */
  publicKey: string;
  /** Hex Ed25519 signature over the canonical authorization message. */
  signature: string;
  /** One-time value; the endpoint rejects a nonce it has already seen. */
  nonce: string;
  /** Strict ISO-8601 UTC; the authorization is dead after this time. */
  expiry: string;
}

export interface AnchorAuthInput {
  passportFingerprint: string;
  passportId: string;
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
export function anchorAuthMessageBytes(input: AnchorAuthInput): Buffer {
  const text = canonicalize({
    type: ANCHOR_AUTH_MESSAGE_TYPE,
    passportFingerprint: input.passportFingerprint,
    passportId: input.passportId,
    nonce: input.nonce,
    expiry: input.expiry,
  });
  if (text === undefined) {
    throw new Error('anchor authorization cannot be canonicalised');
  }
  return Buffer.from(text, 'utf8');
}

/** Sign an anchor authorization with an Ed25519 secret key. */
export function signAnchorAuthorization(
  input: AnchorAuthInput,
  secretKey: Uint8Array,
): AnchorAuthorization {
  const keyPair = nacl.sign.keyPair.fromSecretKey(secretKey);
  const signature = nacl.sign.detached(anchorAuthMessageBytes(input), secretKey);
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
 * timestamp after `now` and within ANCHOR_AUTH_MAX_TTL_SEC of it.
 * Returns an error string, or null when the authorization is well-formed
 * and live.
 */
export function checkAnchorAuthorizationShape(
  auth: AnchorAuthorization,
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
  if (expiryMs - nowMs > ANCHOR_AUTH_MAX_TTL_SEC * 1000) {
    return `authorization expiry is more than ${ANCHOR_AUTH_MAX_TTL_SEC}s in the future`;
  }
  return null;
}

/**
 * Verify an authorization signature against an expected Ed25519 public
 * key. The signer's stated publicKey must equal the expected key, and
 * the signature must verify over the canonical message. Returns false
 * (never throws) on any mismatch or malformed key/signature.
 */
export function verifyAnchorAuthorization(
  input: AnchorAuthInput,
  auth: AnchorAuthorization,
  expectedPublicKeyHex: string,
): boolean {
  if (auth.publicKey.toLowerCase() !== expectedPublicKeyHex.toLowerCase()) return false;
  const keyBytes = hexToBytes(expectedPublicKeyHex);
  const sigBytes = hexToBytes(auth.signature);
  if (keyBytes === null || sigBytes === null || keyBytes.length !== 32 || sigBytes.length !== 64) {
    return false;
  }
  try {
    return nacl.sign.detached.verify(anchorAuthMessageBytes(input), sigBytes, keyBytes);
  } catch {
    return false;
  }
}
