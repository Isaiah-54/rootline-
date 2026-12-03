/**
 * Passport issuance tests. Pure logic, no chain. Passports are built with
 * issuePassport and fresh tweetnacl keypairs.
 */
import { describe, expect, test } from 'vitest';
import nacl from 'tweetnacl';
import { issuePassport, signBody, verifyPassportSignature } from '../src/passport/issue.js';
import { fingerprint, passportBody } from '../src/passport/canonical.js';
import { agent, clone, EXPIRY, ISSUED_AT, ROOT_PRINCIPAL, hex, makeChain } from './helpers.js';

describe('issuePassport', () => {
  test('issues a valid root passport', () => {
    const human = nacl.sign.keyPair();
    const agentKeys = nacl.sign.keyPair();
    const root = issuePassport(
      {
        agent: agent(1),
        agentPublicKey: hex(agentKeys.publicKey),
        parent: null,
        rootPrincipal: ROOT_PRINCIPAL,
        grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
        permitted: ['READ_DATA', 'MAKE_PURCHASE'],
        prohibited: [],
        expiry: EXPIRY,
        issuedAt: ISSUED_AT,
      },
      human.secretKey,
    );
    expect(root.version).toBe('rootline/1');
    expect(root.depth).toBe(0);
    expect(root.maxDepth).toBe(3);
    expect(root.parentPassportHash).toBeNull();
    expect(root.passportId).toBe(`rl_${root.fingerprint.slice(0, 16)}`);
    expect(root.fingerprint).toHaveLength(64);
    expect(root.signature.algorithm).toBe('ed25519');
    expect(root.signature.publicKey).toBe(hex(human.publicKey));
    // The fingerprint is the hash of the body with passportId omitted
    // (the id is derived from the fingerprint; see issue.ts).
    expect(root.fingerprint).toBe(fingerprint(passportBody(root)));
    expect(verifyPassportSignature(root, hex(human.publicKey))).toBe(true);
  });

  test('issues a valid child with derived depth and maxDepth', () => {
    const chain = makeChain();
    expect(chain.research.depth).toBe(1);
    expect(chain.research.maxDepth).toBe(2);
    expect(chain.research.parentPassportHash).toBe(chain.root.fingerprint);
    expect(chain.price.depth).toBe(2);
    expect(chain.price.maxDepth).toBe(1);
    expect(chain.price.parentPassportHash).toBe(chain.research.fingerprint);
    expect(verifyPassportSignature(chain.research, hex(chain.procurementKeys.publicKey))).toBe(true);
    expect(verifyPassportSignature(chain.price, hex(chain.researchKeys.publicKey))).toBe(true);
  });

  test('issuing the same input twice is deterministic', () => {
    const human = nacl.sign.keyPair();
    const agentKeys = nacl.sign.keyPair();
    const input = {
      agent: agent(1),
      agentPublicKey: hex(agentKeys.publicKey),
      parent: null,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL } as const,
      permitted: ['READ_DATA'] as ('READ_DATA')[],
      prohibited: [] as never[],
      expiry: EXPIRY,
      issuedAt: ISSUED_AT,
    };
    const first = issuePassport(input, human.secretKey);
    const second = issuePassport(input, human.secretKey);
    expect(second.fingerprint).toBe(first.fingerprint);
    expect(second.passportId).toBe(first.passportId);
    expect(second.signature.signature).toBe(first.signature.signature);
  });

  test('rejects an unknown permission in permitted', () => {
    const human = nacl.sign.keyPair();
    expect(() =>
      issuePassport(
        {
          agent: agent(1),
          agentPublicKey: hex(human.publicKey),
          parent: null,
          rootPrincipal: ROOT_PRINCIPAL,
          grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
          permitted: ['READ_DATA', 'FLY_TO_MOON' as never],
          prohibited: [],
          expiry: EXPIRY,
          issuedAt: ISSUED_AT,
        },
        human.secretKey,
      ),
    ).toThrow(/unknown permission: FLY_TO_MOON/);
  });

  test('rejects an unknown permission in prohibited', () => {
    const human = nacl.sign.keyPair();
    expect(() =>
      issuePassport(
        {
          agent: agent(1),
          agentPublicKey: hex(human.publicKey),
          parent: null,
          rootPrincipal: ROOT_PRINCIPAL,
          grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
          permitted: ['READ_DATA'],
          prohibited: ['TIME_TRAVEL' as never],
          expiry: EXPIRY,
          issuedAt: ISSUED_AT,
        },
        human.secretKey,
      ),
    ).toThrow(/unknown permission: TIME_TRAVEL/);
  });

  test('rejects expiry at or before issuedAt', () => {
    const human = nacl.sign.keyPair();
    const base = {
      agent: agent(1),
      agentPublicKey: hex(human.publicKey),
      parent: null,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL } as const,
      permitted: ['READ_DATA'] as ('READ_DATA')[],
      prohibited: [] as never[],
      issuedAt: ISSUED_AT,
    };
    expect(() => issuePassport({ ...base, expiry: ISSUED_AT }, human.secretKey)).toThrow(/expiry .* must be after issuedAt/);
    expect(() => issuePassport({ ...base, expiry: '2026-12-01T00:00:00Z' }, human.secretKey)).toThrow(
      /expiry .* must be after issuedAt/,
    );
  });

  test('escalating child throws naming PERMISSION_EXCEEDS_PARENT', () => {
    const chain = makeChain();
    expect(() =>
      issuePassport(
        {
          agent: agent(3),
          agentPublicKey: hex(chain.priceKeys.publicKey),
          parent: chain.research,
          rootPrincipal: ROOT_PRINCIPAL,
          grantedBy: { kind: 'agent', tokenId: chain.researchAgent.tokenId },
          permitted: ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'],
          prohibited: ['TRANSFER_FUNDS'],
          expiry: EXPIRY,
          issuedAt: ISSUED_AT,
          constraints: { maxSpendCcd: 0 },
        },
        chain.researchKeys.secretKey,
      ),
    ).toThrow(/PERMISSION_EXCEEDS_PARENT/);
  });

  test('child signed with the wrong key throws naming BAD_SIGNATURE', () => {
    const chain = makeChain();
    const stranger = nacl.sign.keyPair();
    expect(() =>
      issuePassport(
        {
          agent: agent(3),
          agentPublicKey: hex(chain.priceKeys.publicKey),
          parent: chain.research,
          rootPrincipal: ROOT_PRINCIPAL,
          grantedBy: { kind: 'agent', tokenId: chain.researchAgent.tokenId },
          permitted: ['READ_DATA', 'QUERY_PRICE_API'],
          prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
          expiry: EXPIRY,
          issuedAt: ISSUED_AT,
          constraints: { maxSpendCcd: 0 },
        },
        stranger.secretKey,
      ),
    ).toThrow(/BAD_SIGNATURE/);
  });
});

describe('signBody and verifyPassportSignature', () => {
  test('round trip verifies with the right key and fails with the wrong key', () => {
    const chain = makeChain();
    const body = passportBody(chain.price);
    const signature = signBody(body, chain.researchKeys.secretKey);
    expect(signature.algorithm).toBe('ed25519');
    expect(signature.publicKey).toBe(hex(chain.researchKeys.publicKey));
    const signed = { ...chain.price, signature };
    expect(verifyPassportSignature(signed, hex(chain.researchKeys.publicKey))).toBe(true);
    expect(verifyPassportSignature(signed, hex(chain.procurementKeys.publicKey))).toBe(false);
  });

  test('tampered body fails verification', () => {
    const chain = makeChain();
    const tampered = clone(chain.price);
    tampered.permitted.push('SEARCH_WEB');
    expect(verifyPassportSignature(tampered, hex(chain.researchKeys.publicKey))).toBe(false);
  });

  test('malformed signature returns false instead of throwing', () => {
    const chain = makeChain();
    const malformed = clone(chain.price);
    malformed.signature = { algorithm: 'ed25519', publicKey: 'zz', signature: '00' };
    expect(verifyPassportSignature(malformed, hex(chain.researchKeys.publicKey))).toBe(false);
  });
});
