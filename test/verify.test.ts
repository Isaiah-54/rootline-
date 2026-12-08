/**
 * verifyChain coverage for every remaining reason code in ARCHITECTURE.md
 * section 6.3, plus the chain trace, the freshness boundary, and the
 * amount spend check. Pure logic, no chain.
 */
import { describe, expect, test } from 'vitest';
import nacl from 'tweetnacl';
import { verifyChain, accountAddressesEqual } from '../src/engine/verify.js';
import { issuePassport } from '../src/passport/issue.js';
import { passportBody } from '../src/passport/canonical.js';
import type { Passport } from '../src/passport/types.js';
import {
  EXPIRY,
  ISSUED_AT,
  NOW,
  ROOT_PRINCIPAL,
  agent,
  clone,
  craftPassport,
  factsFor,
  hex,
  makeChain,
  tokenId,
} from './helpers.js';

const CHAIN = () => {
  const c = makeChain();
  return { ...c, leafFirst: [c.price, c.research, c.root] as Passport[] };
};

describe('verifyChain trace', () => {
  test('ALLOW carries what narrowed at each hop', () => {
    const c = CHAIN();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst), { now: NOW });
    expect(decision.reason).toBe('ALLOW');
    const [priceHop, researchHop, rootHop] = decision.chain;
    // Price vs research: lost SEARCH_WEB and CREATE_SUBAGENTS, gained the
    // MAKE_PURCHASE prohibition, spend capped 50 -> 0, depth spent 2 -> 1.
    expect(priceHop!.narrowed).toContain('removed permission SEARCH_WEB');
    expect(priceHop!.narrowed).toContain('removed permission CREATE_SUBAGENTS');
    expect(priceHop!.narrowed).toContain('added prohibition MAKE_PURCHASE');
    expect(priceHop!.narrowed).toContain('maxSpend lowered to 0 CCD');
    expect(priceHop!.narrowed).toContain('maxDepth 2 -> 1');
    expect(priceHop!.status).toBe('valid');
    // Research vs root: lost MAKE_PURCHASE, spend set to 50, depth 3 -> 2.
    expect(researchHop!.narrowed).toContain('removed permission MAKE_PURCHASE');
    expect(researchHop!.narrowed).toContain('maxSpend set to 50 CCD');
    expect(researchHop!.narrowed).toContain('maxDepth 3 -> 2');
    expect(rootHop!.narrowed).toEqual([]);
  });

  test('amount within the leaf spend limit allows; above it fails SPEND_LIMIT_EXCEEDED', () => {
    const c = CHAIN();
    const within = verifyChain(c.researchAgent, 'READ_DATA', factsFor([c.research, c.root]), {
      now: NOW,
      amountCcd: 40,
    });
    expect(within.reason).toBe('ALLOW');
    const over = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst), {
      now: NOW,
      amountCcd: 5,
    });
    expect(over.decision).toBe('DENY');
    expect(over.reason).toBe('SPEND_LIMIT_EXCEEDED');
    expect(over.explanation).toContain('5 CCD');
    // Zero spend against a zero cap is inside the limit.
    const zero = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst), {
      now: NOW,
      amountCcd: 0,
    });
    expect(zero.reason).toBe('ALLOW');
  });
});

describe('verifyChain attenuation failures', () => {
  test('escalated child fails PERMISSION_EXCEEDS_PARENT', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.price));
    body.permitted = [...body.permitted, 'MAKE_PURCHASE'];
    const escalated = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([escalated, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('PERMISSION_EXCEEDS_PARENT');
    expect(decision.explanation).toContain('MAKE_PURCHASE');
    expect(decision.failedOn).toBe(escalated.fingerprint);
  });

  test('dropped prohibition fails PROHIBITION_REMOVED', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.price));
    body.prohibited = body.prohibited.filter((p) => p !== 'TRANSFER_FUNDS');
    const dropped = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([dropped, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('PROHIBITION_REMOVED');
    expect(decision.explanation).toContain('TRANSFER_FUNDS');
  });

  test('child expiry beyond parent fails EXPIRY_EXCEEDS_PARENT', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.price));
    body.expiry = '2027-06-01T00:00:00Z';
    const late = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([late, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('EXPIRY_EXCEEDS_PARENT');
  });

  test('wrong hop depth fails DEPTH_EXCEEDED', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.price));
    body.depth = 3;
    const deep = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([deep, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('DEPTH_EXCEEDED');
  });

  test('changed root principal fails ROOT_PRINCIPAL_CHANGED', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.price));
    body.rootPrincipal = '3anotherHuman';
    const changed = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([changed, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('ROOT_PRINCIPAL_CHANGED');
  });

  test('wrong granter fails GRANTER_MISMATCH', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.price));
    body.grantedBy = { kind: 'agent', tokenId: tokenId(1) };
    const wrongGranter = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([wrongGranter, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('GRANTER_MISMATCH');
  });

  test('child spend limit above parent fails SPEND_LIMIT_EXCEEDED', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.price));
    body.constraints = { maxSpendCcd: 100 };
    const over = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([over, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('SPEND_LIMIT_EXCEEDED');
  });
});

describe('verifyChain chain walk', () => {
  test('more than 3 hops fails CHAIN_TOO_DEEP', () => {
    // Five passports, depths 0..4, each signed by its parent key.
    const keys = [nacl.sign.keyPair(), nacl.sign.keyPair(), nacl.sign.keyPair(), nacl.sign.keyPair(), nacl.sign.keyPair()];
    const chain: Passport[] = [];
    let parent: Passport | null = null;
    for (let i = 0; i < 5; i += 1) {
      const key = keys[i]!;
      const body = {
        version: 'rootline/1' as const,
        agent: agent(i + 1),
        agentPublicKey: hex(key.publicKey),
        parentPassportHash: parent ? parent.fingerprint : null,
        rootPrincipal: ROOT_PRINCIPAL,
        grantedBy:
          parent === null
            ? ({ kind: 'human', account: ROOT_PRINCIPAL } as const)
            : ({ kind: 'agent', tokenId: tokenId(i) } as const),
        permitted: ['READ_DATA'] as ('READ_DATA' | 'SEARCH_WEB' | 'QUERY_PRICE_API' | 'MAKE_PURCHASE' | 'TRANSFER_FUNDS' | 'CREATE_SUBAGENTS')[],
        prohibited: [] as ('READ_DATA' | 'SEARCH_WEB' | 'QUERY_PRICE_API' | 'MAKE_PURCHASE' | 'TRANSFER_FUNDS' | 'CREATE_SUBAGENTS')[],
        expiry: EXPIRY,
        issuedAt: ISSUED_AT,
        depth: i,
        maxDepth: 3 - i,
      };
      const passport = craftPassport(body, parent === null ? keys[0]!.secretKey : keys[i - 1]!.secretKey);
      chain.push(passport);
      parent = passport;
    }
    const leafFirst = [...chain].reverse();
    const decision = verifyChain(agent(5), 'READ_DATA', factsFor(leafFirst), { now: NOW });
    expect(decision.reason).toBe('CHAIN_TOO_DEEP');
  });

  test('missing parent passport fails CHAIN_BROKEN', () => {
    const c = CHAIN();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([c.price]), { now: NOW });
    expect(decision.reason).toBe('CHAIN_BROKEN');
    expect(decision.failedOn).toBe(c.price.fingerprint);
  });

  test('leaf passport naming another agent fails PASSPORT_AGENT_MISMATCH', () => {
    const c = CHAIN();
    const decision = verifyChain(c.researchAgent, 'READ_DATA', factsFor(c.leafFirst), { now: NOW });
    expect(decision.reason).toBe('PASSPORT_AGENT_MISMATCH');
    expect(decision.explanation).toContain(c.priceAgent.tokenId);
  });
});

describe('verifyChain root and registry', () => {
  test('root not granted by its human fails BAD_ROOT', () => {
    const c = CHAIN();
    const body = clone(passportBody(c.root));
    body.grantedBy = { kind: 'agent', tokenId: tokenId(1) };
    const badRoot = craftPassport(body, c.human.secretKey);
    // The child passports still link to the original root fingerprint,
    // so rebuild the chain against the new root fingerprint.
    const researchBody = clone(passportBody(c.research));
    researchBody.parentPassportHash = badRoot.fingerprint;
    const research = craftPassport(researchBody, c.procurementKeys.secretKey);
    const priceBody = clone(passportBody(c.price));
    priceBody.parentPassportHash = research.fingerprint;
    const price = craftPassport(priceBody, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([price, research, badRoot]), {
      now: NOW,
    });
    expect(decision.reason).toBe('BAD_ROOT');
    expect(decision.failedOn).toBe(badRoot.fingerprint);
  });

  test('root key not on the account fails BAD_ROOT', () => {
    const c = CHAIN();
    const stranger = nacl.sign.keyPair();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, {
      rootAccountKeys: [hex(stranger.publicKey)],
    }), { now: NOW });
    expect(decision.reason).toBe('BAD_ROOT');
    expect(decision.failedOn).toBe(c.root.fingerprint);
  });

  test('root signature with a null public key verifies against the account key', () => {
    // The live-run dApp records publicKey null for a wallet signature
    // (the page cannot read the wallet key). The expected key comes
    // from the root account on chain, so a valid signature allows and
    // a null recorded key never throws. This is what lets anyone run
    // the live demo as their own root.
    const c = CHAIN();
    const root = clone(c.root);
    root.signature.publicKey = null as unknown as string;
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([c.price, c.research, root], {
      rootAccountKeys: [hex(c.human.publicKey)],
    }), { now: NOW });
    expect(decision.decision).toBe('ALLOW');
  });

  test('root signature missing entirely fails BAD_ROOT, never throws', () => {
    const c = CHAIN();
    const root = clone(c.root);
    (root as unknown as { signature: null }).signature = null;
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([c.price, c.research, root], {
      rootAccountKeys: [hex(c.human.publicKey)],
    }), { now: NOW });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('BAD_ROOT');
    expect(decision.failedOn).toBe(c.root.fingerprint);
  });

  test('child signature with a null public key fails BAD_SIGNATURE, never throws', () => {
    const c = CHAIN();
    const research = clone(c.research);
    research.signature.publicKey = null as unknown as string;
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([c.price, research, c.root]), {
      now: NOW,
    });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('BAD_SIGNATURE');
    expect(decision.failedOn).toBe(c.research.fingerprint);
  });

  test('accountAddressesEqual with a missing address returns false, never throws', () => {
    expect(accountAddressesEqual(null as unknown as string, ROOT_PRINCIPAL)).toBe(false);
    expect(accountAddressesEqual(ROOT_PRINCIPAL, undefined as unknown as string)).toBe(false);
    expect(accountAddressesEqual(ROOT_PRINCIPAL, ROOT_PRINCIPAL)).toBe(true);
  });

  test('revoked leaf agent fails AGENT_REVOKED', () => {
    const c = CHAIN();
    const registryStatus = new Map<string, 'active' | 'revoked'>([
      [c.priceAgent.tokenId, 'revoked'],
      [c.researchAgent.tokenId, 'active'],
      [c.procurementAgent.tokenId, 'active'],
    ]);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, { registryStatus }), {
      now: NOW,
    });
    expect(decision.reason).toBe('AGENT_REVOKED');
  });

  test('revoked leaf passport fails REVOKED', () => {
    const c = CHAIN();
    const revocations = new Map([
      [c.price.fingerprint, { revokedBy: ROOT_PRINCIPAL, revokedAt: NOW }],
    ]);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, { revocations }), {
      now: NOW,
    });
    expect(decision.reason).toBe('REVOKED');
    expect(decision.failedOn).toBe(c.price.fingerprint);
  });

  test('revoked root fails REVOKED_ANCESTOR for the leaf', () => {
    const c = CHAIN();
    const revocations = new Map([
      [c.root.fingerprint, { revokedBy: ROOT_PRINCIPAL, revokedAt: NOW }],
    ]);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, { revocations }), {
      now: NOW,
    });
    expect(decision.reason).toBe('REVOKED_ANCESTOR');
    expect(decision.failedOn).toBe(c.root.fingerprint);
    expect(decision.chain[0]!.status).toBe('invalidated-by-ancestor');
  });

  test('registry unreachable fails REGISTRY_UNAVAILABLE', () => {
    const c = CHAIN();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, {
      registryUnavailable: true,
    }), { now: NOW });
    expect(decision.reason).toBe('REGISTRY_UNAVAILABLE');
  });

  test('unknown action fails UNKNOWN_ACTION', () => {
    const c = CHAIN();
    const decision = verifyChain(c.priceAgent, 'FLY_TO_MOON', factsFor(c.leafFirst), { now: NOW });
    expect(decision.reason).toBe('UNKNOWN_ACTION');
    expect(decision.explanation).toContain('FLY_TO_MOON');
  });
});

describe('verifyChain freshness', () => {
  test('revocation data exactly at the window boundary is still fresh', () => {
    const c = CHAIN();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, {
      revocationDataAsOf: '2026-12-04T11:50:00Z',
    }), { now: NOW });
    expect(decision.reason).toBe('ALLOW');
  });

  test('one second past the window fails STALE_REVOCATION_DATA', () => {
    const c = CHAIN();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, {
      revocationDataAsOf: '2026-12-04T11:49:59Z',
    }), { now: NOW });
    expect(decision.reason).toBe('STALE_REVOCATION_DATA');
  });

  test('maxRevocationAgeSec option overrides the default window', () => {
    const c = CHAIN();
    const stale = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, {
      revocationDataAsOf: '2026-12-04T11:58:00Z',
    }), { now: NOW, maxRevocationAgeSec: 60 });
    expect(stale.reason).toBe('STALE_REVOCATION_DATA');
    const fresh = verifyChain(c.priceAgent, 'READ_DATA', factsFor(c.leafFirst, {
      revocationDataAsOf: '2026-12-04T11:58:00Z',
    }), { now: NOW, maxRevocationAgeSec: 600 });
    expect(fresh.reason).toBe('ALLOW');
  });

  test('single passport root chain allows', () => {
    const c = CHAIN();
    // MAKE_PURCHASE moves money, so the amount being spent is required.
    const decision = verifyChain(c.procurementAgent, 'MAKE_PURCHASE', factsFor([c.root]), { now: NOW, amountCcd: 1 });
    expect(decision.reason).toBe('ALLOW');
    expect(decision.chain).toHaveLength(1);
  });
});

describe('issuePassport root granter', () => {
  test('a root issued by the human verifies end to end', () => {
    const human = nacl.sign.keyPair();
    const agentKeys = nacl.sign.keyPair();
    const root = issuePassport(
      {
        agent: agent(7),
        agentPublicKey: hex(agentKeys.publicKey),
        parent: null,
        rootPrincipal: ROOT_PRINCIPAL,
        grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
        permitted: ['READ_DATA'],
        prohibited: [],
        expiry: EXPIRY,
        issuedAt: ISSUED_AT,
      },
      human.secretKey,
    );
    expect(root.depth).toBe(0);
    expect(root.maxDepth).toBe(3);
    expect(root.parentPassportHash).toBeNull();
    const decision = verifyChain(agent(7), 'READ_DATA', factsFor([root], {
      rootAccountKeys: [hex(human.publicKey)],
    }), { now: NOW });
    expect(decision.reason).toBe('ALLOW');
  });
});
