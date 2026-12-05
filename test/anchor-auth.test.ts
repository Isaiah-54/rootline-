/**
 * Anchor authorization module tests. No live chain, no network, no
 * real keys: tweetnacl keypairs generated in-process. Covers the
 * canonical message bytes (exact text — the dApp must produce the
 * same bytes), sign/verify round trip, wrong-key and tampered-message
 * rejection, and the shape/expiry checks.
 */
import { describe, test, expect } from 'vitest';
import nacl from 'tweetnacl';
import {
  ANCHOR_AUTH_MESSAGE_TYPE,
  ANCHOR_AUTH_MAX_TTL_SEC,
  anchorAuthMessageBytes,
  checkAnchorAuthorizationShape,
  signAnchorAuthorization,
  verifyAnchorAuthorization,
  type AnchorAuthInput,
} from '../src/verifier/anchor-auth.js';

const INPUT: AnchorAuthInput = {
  passportFingerprint: '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
  passportId: 'rl_0f157c3faa5f21c0',
  nonce: 'nonce-1',
  expiry: '2026-12-05T10:05:00.000Z',
};
const NOW_ISO = '2026-12-05T10:00:00.000Z';

const SECRET_KEY = nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(7)).secretKey;
const OTHER_SECRET_KEY = nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(9)).secretKey;

describe('anchorAuthMessageBytes', () => {
  test('canonical JSON with sorted keys, no whitespace', () => {
    expect(anchorAuthMessageBytes(INPUT).toString('utf8')).toBe(
      '{"expiry":"2026-12-05T10:05:00.000Z","nonce":"nonce-1","passportFingerprint":"0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b","passportId":"rl_0f157c3faa5f21c0","type":"rootline/anchor-auth/1"}',
    );
  });

  test('message type is rootline/anchor-auth/1', () => {
    expect(ANCHOR_AUTH_MESSAGE_TYPE).toBe('rootline/anchor-auth/1');
    expect(ANCHOR_AUTH_MAX_TTL_SEC).toBe(600);
  });
});

describe('signAnchorAuthorization / verifyAnchorAuthorization', () => {
  test('round trip verifies against the signer key', () => {
    const auth = signAnchorAuthorization(INPUT, SECRET_KEY);
    const publicKey = Buffer.from(
      nacl.sign.keyPair.fromSecretKey(SECRET_KEY).publicKey,
    ).toString('hex');
    expect(auth.publicKey).toBe(publicKey);
    expect(auth.nonce).toBe('nonce-1');
    expect(auth.expiry).toBe(INPUT.expiry);
    expect(verifyAnchorAuthorization(INPUT, auth, publicKey)).toBe(true);
  });

  test('a signature from another key does not verify', () => {
    const auth = signAnchorAuthorization(INPUT, OTHER_SECRET_KEY);
    const publicKey = Buffer.from(
      nacl.sign.keyPair.fromSecretKey(SECRET_KEY).publicKey,
    ).toString('hex');
    expect(verifyAnchorAuthorization(INPUT, auth, publicKey)).toBe(false);
  });

  test('a tampered fingerprint does not verify', () => {
    const auth = signAnchorAuthorization(INPUT, SECRET_KEY);
    const publicKey = Buffer.from(
      nacl.sign.keyPair.fromSecretKey(SECRET_KEY).publicKey,
    ).toString('hex');
    expect(
      verifyAnchorAuthorization(
        { ...INPUT, passportFingerprint: '00'.repeat(32) },
        auth,
        publicKey,
      ),
    ).toBe(false);
  });

  test('a tampered passportId does not verify', () => {
    const auth = signAnchorAuthorization(INPUT, SECRET_KEY);
    const publicKey = Buffer.from(
      nacl.sign.keyPair.fromSecretKey(SECRET_KEY).publicKey,
    ).toString('hex');
    expect(
      verifyAnchorAuthorization({ ...INPUT, passportId: 'rl_0000000000000000' }, auth, publicKey),
    ).toBe(false);
  });

  test('a stated publicKey that is not the expected key does not verify', () => {
    const auth = signAnchorAuthorization(INPUT, SECRET_KEY);
    const otherPublicKey = Buffer.from(
      nacl.sign.keyPair.fromSecretKey(OTHER_SECRET_KEY).publicKey,
    ).toString('hex');
    expect(
      verifyAnchorAuthorization(
        INPUT,
        { ...auth, publicKey: otherPublicKey },
        Buffer.from(nacl.sign.keyPair.fromSecretKey(SECRET_KEY).publicKey).toString('hex'),
      ),
    ).toBe(false);
  });

  test('malformed key or signature bytes do not verify and never throw', () => {
    const auth = signAnchorAuthorization(INPUT, SECRET_KEY);
    const publicKey = Buffer.from(
      nacl.sign.keyPair.fromSecretKey(SECRET_KEY).publicKey,
    ).toString('hex');
    expect(verifyAnchorAuthorization(INPUT, { ...auth, signature: 'zz' }, publicKey)).toBe(false);
    expect(verifyAnchorAuthorization(INPUT, { ...auth, signature: '00'.repeat(10) }, publicKey)).toBe(false);
    expect(verifyAnchorAuthorization(INPUT, auth, 'zz')).toBe(false);
  });
});

describe('checkAnchorAuthorizationShape', () => {
  test('a live authorization passes', () => {
    const auth = signAnchorAuthorization(INPUT, SECRET_KEY);
    expect(checkAnchorAuthorizationShape(auth, NOW_ISO)).toBeNull();
  });

  test('an expired authorization fails', () => {
    const auth = signAnchorAuthorization(
      { ...INPUT, expiry: '2026-12-05T09:59:59.000Z' },
      SECRET_KEY,
    );
    expect(checkAnchorAuthorizationShape(auth, NOW_ISO)).toMatch(/expired/);
  });

  test('an expiry more than 600s out fails', () => {
    const auth = signAnchorAuthorization(
      { ...INPUT, expiry: '2026-12-05T10:10:01.000Z' },
      SECRET_KEY,
    );
    expect(checkAnchorAuthorizationShape(auth, NOW_ISO)).toMatch(/more than 600s/);
  });

  test('an expiry exactly at the TTL passes', () => {
    const auth = signAnchorAuthorization(
      { ...INPUT, expiry: '2026-12-05T10:10:00.000Z' },
      SECRET_KEY,
    );
    expect(checkAnchorAuthorizationShape(auth, NOW_ISO)).toBeNull();
  });

  test('a malformed expiry fails', () => {
    const auth = signAnchorAuthorization({ ...INPUT, expiry: 'tomorrow' }, SECRET_KEY);
    expect(checkAnchorAuthorizationShape(auth, NOW_ISO)).toMatch(/not a valid ISO-8601/);
  });

  test('an empty nonce fails', () => {
    const auth = signAnchorAuthorization({ ...INPUT, nonce: '' }, SECRET_KEY);
    expect(checkAnchorAuthorizationShape(auth, NOW_ISO)).toMatch(/nonce must be/);
  });

  test('a nonce over 128 characters fails', () => {
    const auth = signAnchorAuthorization({ ...INPUT, nonce: 'n'.repeat(129) }, SECRET_KEY);
    expect(checkAnchorAuthorizationShape(auth, NOW_ISO)).toMatch(/nonce must be/);
  });

  test('a missing authorization fails', () => {
    expect(checkAnchorAuthorizationShape(undefined as never, NOW_ISO)).toMatch(/missing/);
    expect(checkAnchorAuthorizationShape(null as never, NOW_ISO)).toMatch(/missing/);
  });
});
