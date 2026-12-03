/**
 * Engine unit tests. Implemented Day 3 (4 December) alongside the engine.
 * Pure logic, no chain needed. Each test names the reason code it covers
 * (ARCHITECTURE.md section 6.3).
 */
import { describe, expect, test } from 'vitest';
import nacl from 'tweetnacl';
import { checkAttenuation, permittedIsSubset, prohibitedIsSuperset } from '../src/engine/attenuation.js';
import { verifyChain } from '../src/engine/verify.js';
import { issuePassport, signBody } from '../src/passport/issue.js';
import { passportBody } from '../src/passport/canonical.js';
import {
  EXPIRY,
  FRESH_AS_OF,
  ISSUED_AT,
  NOW,
  ROOT_PRINCIPAL,
  agent,
  clone,
  factsFor,
  hex,
  makeChain,
} from './helpers.js';

describe('attenuation', () => {
  test('valid chain allows', () => {
    const { root, research, price } = makeChain();
    expect(checkAttenuation(root, research)).toBeNull();
    expect(checkAttenuation(research, price)).toBeNull();
    expect(permittedIsSubset(root.permitted, research.permitted)).toBe(true);
    expect(permittedIsSubset(research.permitted, price.permitted)).toBe(true);
    expect(prohibitedIsSuperset(root.prohibited, research.prohibited)).toBe(true);
    expect(prohibitedIsSuperset(research.prohibited, price.prohibited)).toBe(true);
  });

  test('child gaining a permission fails PERMISSION_EXCEEDS_PARENT', () => {
    const { research, price } = makeChain();
    const escalated = clone(price);
    escalated.permitted.push('MAKE_PURCHASE');
    const failure = checkAttenuation(research, escalated);
    expect(failure?.reason).toBe('PERMISSION_EXCEEDS_PARENT');
    expect(failure?.detail).toContain('MAKE_PURCHASE');
    expect(permittedIsSubset(research.permitted, escalated.permitted)).toBe(false);
  });

  test('child dropping a prohibition fails PROHIBITION_REMOVED', () => {
    const { research, price } = makeChain();
    const dropped = clone(price);
    dropped.prohibited = dropped.prohibited.filter((p) => p !== 'TRANSFER_FUNDS');
    const failure = checkAttenuation(research, dropped);
    expect(failure?.reason).toBe('PROHIBITION_REMOVED');
    expect(failure?.detail).toContain('TRANSFER_FUNDS');
    expect(prohibitedIsSuperset(research.prohibited, dropped.prohibited)).toBe(false);
  });

  test('child expiry beyond parent fails EXPIRY_EXCEEDS_PARENT', () => {
    const { research, price } = makeChain();
    const late = clone(price);
    late.expiry = '2027-06-01T00:00:00Z';
    const failure = checkAttenuation(research, late);
    expect(failure?.reason).toBe('EXPIRY_EXCEEDS_PARENT');
    expect(failure?.detail).toContain('2027-06-01T00:00:00Z');
  });

  test('chain deeper than remaining depth fails DEPTH_EXCEEDED', () => {
    const { research, price } = makeChain();
    // Price spends no remaining depth: maxDepth stays at the parent value.
    const unspent = clone(price);
    unspent.maxDepth = research.maxDepth;
    expect(checkAttenuation(research, unspent)?.reason).toBe('DEPTH_EXCEEDED');
    // Negative remaining depth is also a failure.
    const negative = clone(price);
    negative.maxDepth = -1;
    expect(checkAttenuation(research, negative)?.reason).toBe('DEPTH_EXCEEDED');
    // Wrong hop depth is the same code.
    const wrongDepth = clone(price);
    wrongDepth.depth = research.depth + 2;
    expect(checkAttenuation(research, wrongDepth)?.reason).toBe('DEPTH_EXCEEDED');
  });

  test('changed root principal fails ROOT_PRINCIPAL_CHANGED', () => {
    const { research, price } = makeChain();
    const changed = clone(price);
    changed.rootPrincipal = '3someoneElseEntirely';
    const failure = checkAttenuation(research, changed);
    expect(failure?.reason).toBe('ROOT_PRINCIPAL_CHANGED');
    expect(failure?.detail).toContain('3someoneElseEntirely');
  });

  test('broken parent link fails PARENT_LINK_BROKEN', () => {
    const { research, price } = makeChain();
    const broken = clone(price);
    broken.parentPassportHash = '0'.repeat(64);
    const failure = checkAttenuation(research, broken);
    expect(failure?.reason).toBe('PARENT_LINK_BROKEN');
  });

  test('wrong granter fails GRANTER_MISMATCH', () => {
    const { research, price, procurementAgent } = makeChain();
    const wrongGranter = clone(price);
    wrongGranter.grantedBy = { kind: 'agent', tokenId: procurementAgent.tokenId };
    const failure = checkAttenuation(research, wrongGranter);
    expect(failure?.reason).toBe('GRANTER_MISMATCH');
  });

  test('child spend limit above parent fails SPEND_LIMIT_EXCEEDED', () => {
    const { research, price } = makeChain();
    const over = clone(price);
    over.constraints = { maxSpendCcd: 100 };
    expect(checkAttenuation(research, over)?.reason).toBe('SPEND_LIMIT_EXCEEDED');
    // Dropping the cap entirely when the parent caps spend also fails.
    const unbounded = clone(price);
    delete unbounded.constraints;
    expect(checkAttenuation(research, unbounded)?.reason).toBe('SPEND_LIMIT_EXCEEDED');
  });
});

describe('verifyChain', () => {
  test('legitimate read only action allows', () => {
    const chain = makeChain();
    const decision = verifyChain(chain.priceAgent, 'READ_DATA', factsFor([chain.price, chain.research, chain.root]), {
      now: NOW,
    });
    expect(decision.decision).toBe('ALLOW');
    expect(decision.reason).toBe('ALLOW');
    expect(decision.explanation).toContain('READ_DATA');
    expect(decision.chain).toHaveLength(3);
    expect(decision.chain[0]!.passport.fingerprint).toBe(chain.price.fingerprint);
    expect(decision.chain[2]!.passport.fingerprint).toBe(chain.root.fingerprint);
    expect(decision.rootPrincipal).toBe(ROOT_PRINCIPAL);
    expect(decision.revocationDataAsOf).toBe(FRESH_AS_OF);
  });

  test('purchase on a read only passport fails ACTION_NOT_PERMITTED', () => {
    const chain = makeChain();
    const decision = verifyChain(chain.priceAgent, 'MAKE_PURCHASE', factsFor([chain.price, chain.research, chain.root]), {
      now: NOW,
    });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('ACTION_NOT_PERMITTED');
    expect(decision.explanation).toContain('MAKE_PURCHASE');
    expect(decision.failedOn).toBe(chain.price.fingerprint);
  });

  test('prohibited action fails ACTION_PROHIBITED', () => {
    // ACTION_PROHIBITED fires when the action is granted but also
    // prohibited: a passport that both permits and prohibits
    // TRANSFER_FUNDS. (An action that is only prohibited, like
    // MAKE_PURCHASE on the price passport, is ACTION_NOT_PERMITTED.)
    const human = nacl.sign.keyPair();
    const both = issuePassport(
      {
        agent: agent(9),
        agentPublicKey: hex(human.publicKey),
        parent: null,
        rootPrincipal: ROOT_PRINCIPAL,
        grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
        permitted: ['READ_DATA', 'TRANSFER_FUNDS'],
        prohibited: ['TRANSFER_FUNDS'],
        expiry: EXPIRY,
        issuedAt: ISSUED_AT,
      },
      human.secretKey,
    );
    const decision = verifyChain(agent(9), 'TRANSFER_FUNDS', factsFor([both]), { now: NOW });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('ACTION_PROHIBITED');
    expect(decision.explanation).toContain('TRANSFER_FUNDS');
  });

  test('tampered passport fails FINGERPRINT_MISMATCH', () => {
    const chain = makeChain();
    const tampered = clone(chain.price);
    tampered.permitted.push('SEARCH_WEB');
    const decision = verifyChain(chain.priceAgent, 'READ_DATA', factsFor([tampered, chain.research, chain.root]), {
      now: NOW,
    });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('FINGERPRINT_MISMATCH');
    expect(decision.failedOn).toBe(chain.price.fingerprint);
  });

  test('wrong signing key fails BAD_SIGNATURE', () => {
    const chain = makeChain();
    const wrongKey = nacl.sign.keyPair();
    const resigned = clone(chain.price);
    resigned.signature = signBody(passportBody(resigned), wrongKey.secretKey);
    const decision = verifyChain(chain.priceAgent, 'READ_DATA', factsFor([resigned, chain.research, chain.root]), {
      now: NOW,
    });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('BAD_SIGNATURE');
    expect(decision.failedOn).toBe(chain.price.fingerprint);
  });

  test('unanchored passport fails ANCHOR_NOT_FOUND', () => {
    const chain = makeChain();
    const anchors = new Map<string, boolean>([
      [chain.research.fingerprint, true],
      [chain.root.fingerprint, true],
    ]);
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], { anchors }),
      { now: NOW },
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('ANCHOR_NOT_FOUND');
    expect(decision.failedOn).toBe(chain.price.fingerprint);
  });

  test('revoked middle passport fails REVOKED_ANCESTOR for the leaf', () => {
    const chain = makeChain();
    const revocations = new Map([
      [chain.research.fingerprint, { revokedBy: ROOT_PRINCIPAL, revokedAt: NOW }],
    ]);
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], { revocations }),
      { now: NOW },
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('REVOKED_ANCESTOR');
    expect(decision.failedOn).toBe(chain.research.fingerprint);
  });

  test('expired passport fails EXPIRED', () => {
    const chain = makeChain({ expiry: '2026-12-04T11:00:00Z' });
    const decision = verifyChain(chain.priceAgent, 'READ_DATA', factsFor([chain.price, chain.research, chain.root]), {
      now: NOW,
    });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('EXPIRED');
    expect(decision.failedOn).toBe(chain.price.fingerprint);
  });

  test('stale revocation data fails STALE_REVOCATION_DATA', () => {
    const chain = makeChain();
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], {
        revocationDataAsOf: '2026-12-04T10:00:00Z',
      }),
      { now: NOW },
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('STALE_REVOCATION_DATA');
  });

  test('unknown agent fails UNKNOWN_AGENT', () => {
    const chain = makeChain();
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], { registryStatus: new Map() }),
      { now: NOW },
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('UNKNOWN_AGENT');
    expect(decision.explanation).toContain(chain.priceAgent.tokenId);
  });
});
