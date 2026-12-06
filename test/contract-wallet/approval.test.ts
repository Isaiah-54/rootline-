import { describe, expect, it } from 'vitest';
import nacl from 'tweetnacl';
import {
  AUTHORISATION_BYTES_LENGTH,
  AUTHORISATION_MAX_TTL_SECONDS,
  TESTNET_GENESIS_HASH,
  actionHash,
  authorisationBytes,
  createAuthorisation,
  publicKeyFromSecretKey,
  resourceHash,
  signAuthorisation,
  verifyAuthorisation,
  type SpendAuthorisation,
} from '../../src/contract-wallet/approval.js';

const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const PAYER = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';

function baseAuthorisation(): SpendAuthorisation {
  return {
    agentContractIndex: 12802,
    agentContractSubindex: 0,
    agentTokenId: 1703n,
    agentAccount: FACILITATOR,
    action: 'MAKE_PURCHASE',
    amountMicroCcd: 2_000_000n,
    recipient: PAYER,
    expiryUnixSeconds: BigInt(Math.floor(Date.now() / 1000) + 300),
    nonce: 'aa'.repeat(32),
    networkId: TESTNET_GENESIS_HASH,
    walletContractIndex: 99999,
    walletContractSubindex: 0,
    resourceId: 'northlight-market-data',
  };
}

describe('spend authorisation (verifier <-> contract wallet)', () => {
  it('signs and verifies a round trip', () => {
    const keyPair = nacl.sign.keyPair();
    const secret = Buffer.from(keyPair.secretKey).toString('hex');
    const publicKey = Buffer.from(keyPair.publicKey).toString('hex');
    const auth = baseAuthorisation();
    const signature = signAuthorisation(auth, secret);
    expect(signature).toHaveLength(128);
    expect(verifyAuthorisation(auth, publicKey, signature)).toBe(true);
  });

  it('is exactly 248 bytes with every bound field at its documented offset', () => {
    const bytes = authorisationBytes(baseAuthorisation());
    expect(bytes.length).toBe(AUTHORISATION_BYTES_LENGTH);
    expect(bytes.readBigUInt64BE(0)).toBe(12802n);
    expect(bytes.readBigUInt64BE(16)).toBe(1703n);
    expect(bytes.readBigUInt64BE(88)).toBe(2_000_000n);
    expect(bytes.subarray(56, 88)).toEqual(actionHash('MAKE_PURCHASE'));
    expect(bytes.subarray(168, 200).toString('hex')).toBe(TESTNET_GENESIS_HASH);
    expect(bytes.readBigUInt64BE(200)).toBe(99999n);
    expect(bytes.subarray(216, 248)).toEqual(resourceHash('northlight-market-data'));
    expect(bytes.subarray(136, 168).toString('hex')).toBe('aa'.repeat(32));
  });

  it('changing any bound field breaks the signature', () => {
    const keyPair = nacl.sign.keyPair();
    const secret = Buffer.from(keyPair.secretKey).toString('hex');
    const publicKey = Buffer.from(keyPair.publicKey).toString('hex');
    const auth = baseAuthorisation();
    const signature = signAuthorisation(auth, secret);
    const tampered: Array<[string, SpendAuthorisation]> = [
      ['amount', { ...auth, amountMicroCcd: 200_000_000n }],
      ['recipient', { ...auth, recipient: FACILITATOR }],
      ['action', { ...auth, action: 'TRANSFER_FUNDS' }],
      ['agent token', { ...auth, agentTokenId: 1704n }],
      ['agent wallet', { ...auth, agentAccount: PAYER }],
      ['network', { ...auth, networkId: '00'.repeat(32) }],
      ['wallet contract', { ...auth, walletContractIndex: 88888 }],
      ['resource', { ...auth, resourceId: 'another-dataset' }],
      ['expiry', { ...auth, expiryUnixSeconds: auth.expiryUnixSeconds + 3600n }],
      ['nonce', { ...auth, nonce: 'bb'.repeat(32) }],
    ];
    for (const [field, changed] of tampered) {
      expect(verifyAuthorisation(changed, publicKey, signature), `tampered ${field} must fail`).toBe(false);
    }
  });

  it('a signature from another key fails', () => {
    const keyPair = nacl.sign.keyPair();
    const other = nacl.sign.keyPair();
    const secret = Buffer.from(keyPair.secretKey).toString('hex');
    const otherPublic = Buffer.from(other.publicKey).toString('hex');
    const auth = baseAuthorisation();
    const signature = signAuthorisation(auth, secret);
    expect(verifyAuthorisation(auth, otherPublic, signature)).toBe(false);
  });

  it('createAuthorisation issues a fresh nonce and a 5-minute expiry', () => {
    const before = Math.floor(Date.now() / 1000);
    const auth = createAuthorisation({
      agentContractIndex: 12802,
      agentContractSubindex: 0,
      agentTokenId: 1703n,
      agentAccount: FACILITATOR,
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 2_000_000n,
      recipient: PAYER,
      networkId: TESTNET_GENESIS_HASH,
      walletContractIndex: 99999,
      walletContractSubindex: 0,
      resourceId: 'northlight-market-data',
    });
    expect(auth.nonce).toHaveLength(64);
    expect(auth.expiryUnixSeconds).toBeGreaterThanOrEqual(BigInt(before + AUTHORISATION_MAX_TTL_SECONDS - 1));
    expect(auth.expiryUnixSeconds).toBeLessThanOrEqual(BigInt(before + AUTHORISATION_MAX_TTL_SECONDS + 1));
    const second = createAuthorisation({ ...auth, nonce: undefined });
    expect(second.nonce).not.toBe(auth.nonce);
  });

  it('publicKeyFromSecretKey matches the Ed25519 keypair', () => {
    const keyPair = nacl.sign.keyPair();
    const secret = Buffer.from(keyPair.secretKey).toString('hex');
    expect(publicKeyFromSecretKey(secret)).toBe(Buffer.from(keyPair.publicKey).toString('hex'));
  });

  it('a malformed agent or recipient address throws instead of signing garbage', () => {
    const keyPair = nacl.sign.keyPair();
    const secret = Buffer.from(keyPair.secretKey).toString('hex');
    expect(() => signAuthorisation({ ...baseAuthorisation(), agentAccount: 'not-an-address' }, secret)).toThrow(
      'malformed agent account address',
    );
    expect(() => signAuthorisation({ ...baseAuthorisation(), recipient: 'not-an-address' }, secret)).toThrow(
      'malformed recipient account address',
    );
  });

  it('the testnet genesis hash is the real one (32 bytes, from the wallet proxy consensusInfo)', () => {
    expect(TESTNET_GENESIS_HASH).toBe(
      '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796',
    );
    expect(Buffer.from(TESTNET_GENESIS_HASH, 'hex').length).toBe(32);
  });
});
