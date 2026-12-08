/**
 * Passport issuance: create, sign, and fingerprint Authority Passports.
 * ARCHITECTURE.md sections 3 and 4. Pure logic, no chain calls: anchoring
 * is the caller's job (RegisterData), this module only builds the passport.
 *
 * Fingerprint / passportId circularity, and how it is resolved here:
 * section 3.1 defines passportId as "rl_" plus the first 16 hex characters
 * of the fingerprint, while section 3.3 defines the fingerprint as the
 * SHA-256 of the canonical bytes of the passport body, and the body
 * includes passportId. A fingerprint taken over the final body cannot
 * determine the passportId that is part of that body (a 64-bit fixed
 * point), so the two definitions cannot both hold literally. The
 * resolution (ARCHITECTURE.md section 3.3, as corrected Day 2): the
 * fingerprint and the signature are BOTH taken over one canonical body,
 * the passport body with signature, fingerprint, AND passportId omitted
 * (src/passport/canonical.ts passportBody). The passportId is derived
 * from the fingerprint afterwards and never enters the signed or
 * fingerprinted bytes, so there is exactly one byte string to agree on.
 * The verifier (src/engine/verify.ts) and the attenuation parent-link
 * check (src/engine/attenuation.ts) recompute the fingerprint the same
 * way, and verify additionally requires passportId to equal
 * "rl_" + fingerprint[0:16], so tampering with the id is still caught.
 */
import nacl from 'tweetnacl';
import { canonicalBytes, fingerprint, passportId } from './canonical.js';
import { passportBody } from './canonical.js';
import { parseStrictIso8601Utc } from './dates.js';
import { ccdToMicroCcd } from '../engine/money.js';
import { checkAttenuation } from '../engine/attenuation.js';
import type {
  GrantedBy,
  Passport,
  PassportBody,
  PassportConstraints,
  PassportSignature,
  Permission,
  TokenAddress,
} from './types.js';
import { MAX_DELEGATION_DEPTH, PERMISSIONS } from './types.js';

export interface IssuePassportInput {
  agent: TokenAddress;
  agentPublicKey: string;
  /** Null for a root passport; the parent passport for a delegation. */
  parent: Passport | null;
  rootPrincipal: string;
  grantedBy: GrantedBy;
  permitted: Permission[];
  prohibited: Permission[];
  /** ISO 8601 UTC. Authority ends at this time. */
  expiry: string;
  /** ISO 8601 UTC. */
  issuedAt: string;
  constraints?: PassportConstraints;
}

function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

/**
 * Fingerprint of a passport body as issued: SHA-256 of the canonical bytes
 * of the body, passportId omitted (see the module note above). The body
 * passed in already omits passportId, signature and fingerprint.
 */
export function issuedFingerprint(body: PassportBody): string {
  return fingerprint(body);
}

/**
 * Sign a passport body with an Ed25519 private key. The signature is over
 * the canonical bytes of the body exactly as given, and the returned
 * publicKey is the public key of the signing key.
 */
export function signBody(body: PassportBody, privateKey: Uint8Array): PassportSignature {
  const keyPair = nacl.sign.keyPair.fromSecretKey(privateKey);
  const signature = nacl.sign.detached(canonicalBytes(body), privateKey);
  return {
    algorithm: 'ed25519',
    publicKey: bytesToHex(keyPair.publicKey),
    signature: bytesToHex(signature),
  };
}

/**
 * Verify a passport's signature against an expected Ed25519 public key
 * (hex). The signature is checked over the canonical bytes of the passport
 * body, passportId omitted (the same bytes the fingerprint is taken over),
 * and the passport's stated signer key must equal the expected key.
 * Returns false (never throws) on any mismatch or malformed key/signature.
 */
export function verifyPassportSignature(passport: Passport, expectedPublicKeyHex: string): boolean {
  if (passport.signature.algorithm !== 'ed25519') return false;
  if (!passport.signature.publicKey || passport.signature.publicKey.toLowerCase() !== expectedPublicKeyHex.toLowerCase()) {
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

/**
 * Issue a passport. For a root passport (parent null) the depth is 0 and
 * maxDepth is MAX_DELEGATION_DEPTH; for a child the depth is the parent's
 * depth plus one and maxDepth is the parent's maxDepth minus one, so each
 * hop spends one unit of remaining depth.
 *
 * Throws an Error when a permission string is outside the vocabulary, when
 * expiry is not after issuedAt, or when a child fails attenuation against
 * its parent (the error names the reason code, e.g.
 * PERMISSION_EXCEEDS_PARENT).
 */
export function issuePassport(
  input: IssuePassportInput,
  signerPrivateKey: Uint8Array,
): Passport {
  const body = buildUnsignedBody(input);
  return assemblePassport(body, signBody(body, signerPrivateKey), input.parent);
}

/**
 * Issue a passport with an async signer: the signer receives the canonical
 * body and returns its signature. The WalletConnect live run uses this for
 * the root passport, whose key lives in the wallet app on the phone.
 * Same validation and attenuation checks as issuePassport.
 */
export async function issuePassportAsync(
  input: IssuePassportInput,
  sign: (body: PassportBody) => Promise<PassportSignature>,
): Promise<Passport> {
  const body = buildUnsignedBody(input);
  const signature = await sign(body);
  return assemblePassport(body, signature, input.parent);
}

/**
 * Validate an issuance input and build the unsigned body (the bytes the
 * fingerprint and the signature are both taken over, passportId omitted).
 * Shared by issuePassport and issuePassportAsync so the two paths can
 * never disagree about the body.
 */
function buildUnsignedBody(input: IssuePassportInput): PassportBody {
  for (const permission of [...input.permitted, ...input.prohibited]) {
    if (!PERMISSIONS.includes(permission as Permission)) {
      throw new Error(`unknown permission: ${permission}`);
    }
  }
  // P0 fix (invalid expiration dates): Date.parse returns NaN for a bad
  // date and NaN comparisons are false, so `expiry <= issuedAt` used to
  // pass for malformed dates. Both timestamps must parse as strict
  // ISO-8601 UTC, and expiry must be strictly after issuedAt.
  const expiryMs = parseStrictIso8601Utc(input.expiry);
  const issuedAtMs = parseStrictIso8601Utc(input.issuedAt);
  if (expiryMs === null) {
    throw new Error(`expiry ${input.expiry} is not a valid ISO-8601 UTC timestamp`);
  }
  if (issuedAtMs === null) {
    throw new Error(`issuedAt ${input.issuedAt} is not a valid ISO-8601 UTC timestamp`);
  }
  if (expiryMs <= issuedAtMs) {
    throw new Error(`expiry ${input.expiry} must be after issuedAt ${input.issuedAt}`);
  }
  // P0 fix (spending bypass): a non-finite or sub-microCCD spend limit
  // compares false against every amount and would let any spend through.
  // Reject it at issuance instead of letting the verifier guess.
  if (
    input.constraints?.maxSpendCcd !== undefined &&
    (typeof input.constraints.maxSpendCcd !== 'number' ||
      !Number.isFinite(input.constraints.maxSpendCcd) ||
      input.constraints.maxSpendCcd < 0 ||
      ccdToMicroCcd(input.constraints.maxSpendCcd) === null)
  ) {
    throw new Error(
      `maxSpendCcd ${String(input.constraints.maxSpendCcd)} must be a finite, non-negative CCD amount representable in whole microCCD`,
    );
  }

  const parent = input.parent;
  const depth = parent ? parent.depth + 1 : 0;
  const maxDepth = parent ? parent.maxDepth - 1 : MAX_DELEGATION_DEPTH;

  // Fingerprint first, over the body with passportId omitted; the id is
  // then derived from the fingerprint, and the signature is taken over
  // the very same bytes, so one canonical body serves both.
  const unsignedBody: PassportBody = {
    version: 'rootline/1',
    agent: input.agent,
    agentPublicKey: input.agentPublicKey,
    parentPassportHash: parent ? parent.fingerprint : null,
    rootPrincipal: input.rootPrincipal,
    grantedBy: input.grantedBy,
    permitted: [...input.permitted],
    prohibited: [...input.prohibited],
    expiry: input.expiry,
    issuedAt: input.issuedAt,
    depth,
    maxDepth,
    ...(input.constraints ? { constraints: { ...input.constraints } } : {}),
  };
  return unsignedBody;
}

/**
 * Attach a signature to an unsigned body: derive the fingerprint and the
 * passportId, then run the attenuation check against the parent.
 */
function assemblePassport(
  body: PassportBody,
  signature: PassportSignature,
  parent: Passport | null,
): Passport {
  const fingerprintHex = issuedFingerprint(body);
  const passport: Passport = {
    ...body,
    passportId: passportId(fingerprintHex),
    signature,
    fingerprint: fingerprintHex,
  };

  if (parent) {
    const failure = checkAttenuation(parent, passport);
    if (failure) {
      throw new Error(
        `attenuation failed: ${failure.reason}: ${failure.detail}`,
      );
    }
  }

  return passport;
}
