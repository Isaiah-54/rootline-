/**
 * Identity proof flow tests. No live chain, no wallet, no CCD:
 * the chain reader is a stub, the store is the in-memory KV with
 * the same semantics as Upstash. These tests pin the Deplace
 * pattern guards and the root binding, and the honest claim
 * ceiling in every recorded proof.
 */
import { describe, test, expect } from 'vitest';
import {
  IDENTITY_CLAIM,
  IDENTITY_ROOT_ACCOUNT,
  IDENTITY_ROOT_CRED_ID,
  IDENTITY_ROOT_ISSUER,
  IdentityProofError,
  bindPresentationToRoot,
  consumeIdentityChallenge,
  identityCredentialStatements,
  issueIdentityChallenge,
  parseAndGuardPresentation,
  readIdentityProofRecord,
  verifyIdentityPresentation,
  type IdentityChainReader,
  type RootCredentialFact,
} from '../src/identity/proof.js';
import { createMemoryKvStore } from '../src/spend-ledger/store.js';
import { createIdentityChallengeHandler } from '../api/identity-challenge.js';
import { createIdentityVerifyHandler } from '../api/identity-verify.js';
import { createIdentityStatusHandler } from '../api/identity-status.js';

const NOW = new Date('2026-12-07T12:00:00Z');

function rootFact(overrides: Partial<RootCredentialFact> = {}): RootCredentialFact {
  return {
    account: IDENTITY_ROOT_ACCOUNT,
    credId: IDENTITY_ROOT_CRED_ID,
    ipIdentity: IDENTITY_ROOT_ISSUER,
    validTo: '203112',
    createdAt: '202612',
    revealedAttributes: {},
    commitmentAttributes: ['firstName', 'dob'],
    ...overrides,
  };
}

function presentation(challenge: string, overrides: Record<string, unknown> = {}): unknown {
  const statements = identityCredentialStatements() as Array<{ statement: unknown }>;
  return {
    presentationContext: challenge,
    type: 'VerifiablePresentation',
    proof: { type: 'ConcordiumWeakLinkingProofV1', created: NOW.toISOString(), proofValue: ['aa'] },
    verifiableCredential: [
      {
        type: ['VerifiableCredential', 'ConcordiumVerifiableCredential'],
        issuer: `did:ccd:testnet:idp:${IDENTITY_ROOT_ISSUER}`,
        credentialSubject: {
          id: `did:ccd:testnet:cred:${IDENTITY_ROOT_CRED_ID}`,
          statement: statements[0]!.statement,
          proof: {
            type: 'ConcordiumZKProofV3',
            created: NOW.toISOString(),
            proofValue: [
              { type: 'RevealAttribute', proof: 'bb', attribute: 'Isaiah' },
            ],
          },
        },
      },
    ],
    ...overrides,
  };
}

function stubChain(opts: {
  root?: RootCredentialFact;
  cryptoError?: Error;
  calls?: string[];
} = {}): IdentityChainReader {
  return {
    getRootCredential: async () => {
      opts.calls?.push('root');
      return opts.root ?? rootFact();
    },
    verifyPresentationCrypto: async () => {
      opts.calls?.push('crypto');
      if (opts.cryptoError) throw opts.cryptoError;
    },
  };
}

function mockRes() {
  const out: { status: number; body: unknown } = { status: 0, body: null };
  const res = {
    status(code: number) {
      out.status = code;
      return res;
    },
    json(body: unknown) {
      out.body = body;
    },
    setHeader() {},
    end() {},
  };
  return { res, out };
}

describe('identity challenge issuance and consumption', () => {
  test('issues a 64 hex challenge bound to the root with the reveal statement', async () => {
    const store = createMemoryKvStore();
    const issued = await issueIdentityChallenge(store, '1703', NOW);
    expect(issued.challenge).toMatch(/^[0-9a-f]{64}$/);
    expect(issued.account).toBe(IDENTITY_ROOT_ACCOUNT);
    expect(issued.agent).toBe('1703');
    expect(issued.credentialStatements).toEqual([
      {
        idQualifier: { type: 'cred', issuers: [3] },
        statement: [{ type: 'RevealAttribute', attributeTag: 'firstName' }],
      },
    ]);
    const consumed = await consumeIdentityChallenge(store, issued.challenge, NOW);
    expect(consumed?.agent).toBe('1703');
  });

  test('challenge is single use', async () => {
    const store = createMemoryKvStore();
    const issued = await issueIdentityChallenge(store, null, NOW);
    expect(await consumeIdentityChallenge(store, issued.challenge, NOW)).not.toBeNull();
    expect(await consumeIdentityChallenge(store, issued.challenge, NOW)).toBeNull();
  });

  test('expired challenge does not consume', async () => {
    const store = createMemoryKvStore();
    const issued = await issueIdentityChallenge(store, null, NOW);
    const later = new Date(NOW.getTime() + 301_000);
    expect(await consumeIdentityChallenge(store, issued.challenge, later)).toBeNull();
  });

  test('open challenge cap rate limits issuance', async () => {
    const store = createMemoryKvStore();
    for (let i = 0; i < 10; i += 1) {
      await issueIdentityChallenge(store, null, NOW);
    }
    await expect(issueIdentityChallenge(store, null, NOW)).rejects.toMatchObject({
      code: 'RATE_LIMITED',
      status: 429,
    });
  });
});

describe('presentation guards', () => {
  const challenge = 'a'.repeat(64);

  test('accepts a well formed root presentation and extracts the revealed value', () => {
    const parsed = parseAndGuardPresentation(presentation(challenge), challenge);
    expect(parsed.credId).toBe(IDENTITY_ROOT_CRED_ID);
    expect(parsed.issuer).toBe(3);
    expect(parsed.revealedValue).toBe('Isaiah');
  });

  test('rejects oversized presentations before parsing trust', () => {
    const big = 'x'.repeat(17 * 1024);
    expect(() => parseAndGuardPresentation(big, challenge)).toThrowError(
      expect.objectContaining({ code: 'PRESENTATION_TOO_LARGE', status: 413 }),
    );
  });

  test('rejects bogus JSON the SDK parser would not throw on', () => {
    expect(() => parseAndGuardPresentation('{"bogus":true}', challenge)).toThrowError(
      expect.objectContaining({ code: 'CHALLENGE_MISMATCH' }),
    );
    expect(() => parseAndGuardPresentation('not json', challenge)).toThrowError(
      expect.objectContaining({ code: 'PRESENTATION_MALFORMED' }),
    );
  });

  test('rejects wrong challenge context', () => {
    expect(() =>
      parseAndGuardPresentation(presentation('b'.repeat(64)), challenge),
    ).toThrowError(expect.objectContaining({ code: 'CHALLENGE_MISMATCH' }));
  });

  test('rejects wrong issuer', () => {
    const bad = presentation(challenge) as {
      verifiableCredential: Array<Record<string, unknown>>;
    };
    bad.verifiableCredential[0]!.issuer = 'did:ccd:testnet:idp:0';
    expect(() => parseAndGuardPresentation(bad, challenge)).toThrowError(
      expect.objectContaining({ code: 'WRONG_ISSUER' }),
    );
  });

  test('rejects statement mismatch, including document number reveals', () => {
    const bad = presentation(challenge) as {
      verifiableCredential: Array<{ credentialSubject: Record<string, unknown> }>;
    };
    bad.verifiableCredential[0]!.credentialSubject.statement = [
      { type: 'RevealAttribute', attributeTag: 'idDocNo' },
    ];
    expect(() => parseAndGuardPresentation(bad, challenge)).toThrowError(
      expect.objectContaining({ code: 'STATEMENT_MISMATCH' }),
    );
  });

  test('rejects web3 credential proofs carrying commitments', () => {
    const bad = presentation(challenge) as {
      verifiableCredential: Array<{
        credentialSubject: { proof: Record<string, unknown> };
      }>;
    };
    bad.verifiableCredential[0]!.credentialSubject.proof.commitments = {};
    expect(() => parseAndGuardPresentation(bad, challenge)).toThrowError(
      expect.objectContaining({ code: 'NOT_ACCOUNT_CREDENTIAL' }),
    );
  });

  test('rejects more than one credential proof', () => {
    const bad = presentation(challenge) as { verifiableCredential: unknown[] };
    bad.verifiableCredential = [bad.verifiableCredential[0], bad.verifiableCredential[0]];
    expect(() => parseAndGuardPresentation(bad, challenge)).toThrowError(
      expect.objectContaining({ code: 'PRESENTATION_MALFORMED' }),
    );
  });
});

describe('root binding', () => {
  const challenge = 'c'.repeat(64);

  test('binds when credId, issuer and expiry match the live root', () => {
    const parsed = parseAndGuardPresentation(presentation(challenge), challenge);
    expect(() => bindPresentationToRoot(parsed, rootFact(), NOW)).not.toThrow();
  });

  test('rejects a proven credential that is not the root first credential', () => {
    const parsed = parseAndGuardPresentation(presentation(challenge), challenge);
    expect(() =>
      bindPresentationToRoot(parsed, rootFact({ credId: 'd'.repeat(96) }), NOW),
    ).toThrowError(expect.objectContaining({ code: 'BINDING_MISMATCH' }));
  });

  test('rejects an expired root credential policy', () => {
    const parsed = parseAndGuardPresentation(presentation(challenge), challenge);
    expect(() =>
      bindPresentationToRoot(parsed, rootFact({ validTo: '202001' }), NOW),
    ).toThrowError(expect.objectContaining({ code: 'CREDENTIAL_EXPIRED' }));
  });
});

describe('verifyIdentityPresentation', () => {
  test('verifies, records metadata only, and states the honest claim', async () => {
    const store = createMemoryKvStore();
    const calls: string[] = [];
    const issued = await issueIdentityChallenge(store, '1703', NOW);
    const result = await verifyIdentityPresentation(
      store,
      stubChain({ calls }),
      { challenge: issued.challenge, presentation: presentation(issued.challenge) },
      NOW,
    );
    expect(calls).toEqual(['root', 'crypto']);
    expect(result.record.credId).toBe(IDENTITY_ROOT_CRED_ID);
    expect(result.record.revealedAttribute).toBe('firstName');
    expect(result.record.revealedValue).toBe('Isaiah');
    expect(result.record.claim).toBe(IDENTITY_CLAIM);
    expect(result.record.claim).toContain('without real-world document verification');
    const stored = await readIdentityProofRecord(store);
    expect(stored?.challengeHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(stored)).not.toContain('proofValue');
  });

  test('replay of the same presentation fails on the consumed challenge', async () => {
    const store = createMemoryKvStore();
    const issued = await issueIdentityChallenge(store, null, NOW);
    const body = { challenge: issued.challenge, presentation: presentation(issued.challenge) };
    await verifyIdentityPresentation(store, stubChain(), body, NOW);
    await expect(verifyIdentityPresentation(store, stubChain(), body, NOW)).rejects.toMatchObject({
      code: 'CHALLENGE_INVALID',
    });
  });

  test('crypto failure records nothing', async () => {
    const store = createMemoryKvStore();
    const issued = await issueIdentityChallenge(store, null, NOW);
    await expect(
      verifyIdentityPresentation(
        store,
        stubChain({ cryptoError: new Error('proof does not verify') }),
        { challenge: issued.challenge, presentation: presentation(issued.challenge) },
        NOW,
      ),
    ).rejects.toMatchObject({ code: 'PROOF_INVALID' });
    expect(await readIdentityProofRecord(store)).toBeNull();
  });

  test('binding failure happens before crypto and records nothing', async () => {
    const store = createMemoryKvStore();
    const calls: string[] = [];
    const issued = await issueIdentityChallenge(store, null, NOW);
    await expect(
      verifyIdentityPresentation(
        store,
        stubChain({ root: rootFact({ credId: 'e'.repeat(96) }), calls }),
        { challenge: issued.challenge, presentation: presentation(issued.challenge) },
        NOW,
      ),
    ).rejects.toBeInstanceOf(IdentityProofError);
    expect(calls).toEqual(['root']);
    expect(await readIdentityProofRecord(store)).toBeNull();
  });
});

describe('identity endpoint handlers', () => {
  test('challenge handler issues and verify handler verifies end to end', async () => {
    const store = createMemoryKvStore();
    const challengeHandler = createIdentityChallengeHandler({ store, now: () => NOW });
    const first = mockRes();
    await challengeHandler({ method: 'POST', body: { agent: '1703' } }, first.res as never);
    expect(first.out.status).toBe(200);
    const issued = first.out.body as { challenge: string; claim: string };
    expect(issued.claim).toContain('testnet identity');

    const verifyHandler = createIdentityVerifyHandler({
      store,
      chain: stubChain(),
      now: () => NOW,
    });
    const second = mockRes();
    await verifyHandler(
      {
        method: 'POST',
        body: { challenge: issued.challenge, presentation: presentation(issued.challenge) },
      },
      second.res as never,
    );
    expect(second.out.status).toBe(200);
    expect((second.out.body as { verified: boolean }).verified).toBe(true);
  });

  test('handlers fail closed without a store', async () => {
    const challengeHandler = createIdentityChallengeHandler({ store: null, env: {} });
    const first = mockRes();
    await challengeHandler({ method: 'POST', body: {} }, first.res as never);
    expect(first.out.status).toBe(503);

    const verifyHandler = createIdentityVerifyHandler({
      store: null,
      env: {},
      chain: stubChain(),
    });
    const second = mockRes();
    await verifyHandler(
      { method: 'POST', body: { challenge: 'a'.repeat(64), presentation: '{}' } },
      second.res as never,
    );
    expect(second.out.status).toBe(503);
  });

  test('status handler reads the root credential live and reports no proof yet', async () => {
    const store = createMemoryKvStore();
    const handler = createIdentityStatusHandler({ store, chain: stubChain() });
    const { res, out } = mockRes();
    await handler({ method: 'GET' }, res as never);
    expect(out.status).toBe(200);
    const body = out.body as {
      rootCredential: { ipIdentity: number; validTo: string };
      proofRecord: unknown;
    };
    expect(body.rootCredential.ipIdentity).toBe(3);
    expect(body.rootCredential.validTo).toBe('203112');
    expect(body.proofRecord).toBeNull();
  });

  test('status handler fails closed when the chain cannot be read', async () => {
    const handler = createIdentityStatusHandler({
      store: createMemoryKvStore(),
      chain: {
        getRootCredential: async () => {
          throw new Error('node unreachable');
        },
        verifyPresentationCrypto: async () => {},
      },
    });
    const { res, out } = mockRes();
    await handler({ method: 'GET' }, res as never);
    expect(out.status).toBe(502);
  });
});
