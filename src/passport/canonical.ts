/**
 * Canonicalisation and fingerprinting for Authority Passports.
 * See ARCHITECTURE.md section 3.3.
 *
 * The fingerprint is the SHA-256 of the canonical bytes of the passport
 * body (the passport without its signature and fingerprint fields).
 * Canonical bytes: JSON with object keys sorted recursively in lexicographic
 * byte order, no whitespace, UTF-8. Implemented with the `canonicalize`
 * package (RFC 8785 JSON Canonicalization Scheme).
 *
 * Signer and verifier share this one function. Fixed-body determinism
 * is covered by the suite: the verifier recomputes the fingerprint
 * from the body and rejects any mismatch (FINGERPRINT_MISMATCH).
 */
import canonicalize from 'canonicalize';
import { createHash } from 'node:crypto';
import type { Passport, PassportBody } from './types.js';

/** The passport body: everything except signature, fingerprint, and
 * passportId. passportId is derived FROM the fingerprint, so it cannot
 * be an input to it (Day 2 fix: the Day 1 text omitted this and the
 * fingerprint was circular). */
export function passportBody(passport: Passport): PassportBody {
  const {
    signature: _signature,
    fingerprint: _fingerprint,
    passportId: _passportId,
    ...body
  } = passport;
  return body;
}

/** Canonical bytes of a passport body. Throws if the body cannot be canonicalised. */
export function canonicalBytes(body: PassportBody): Buffer {
  const text = canonicalize(body);
  if (text === undefined) {
    throw new Error('passport body cannot be canonicalised');
  }
  return Buffer.from(text, 'utf8');
}

/** SHA-256 hex fingerprint of the canonical bytes. */
export function fingerprint(body: PassportBody): string {
  return createHash('sha256').update(canonicalBytes(body)).digest('hex');
}

/** Deterministic passport id: "rl_" plus the first 16 hex chars of the fingerprint. */
export function passportId(fingerprintHex: string): string {
  return `rl_${fingerprintHex.slice(0, 16)}`;
}
