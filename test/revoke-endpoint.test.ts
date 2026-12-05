/**
 * Revoke endpoint tests. No live chain, no network, no real keys: the
 * registry client is a stub (getAccountKeys returns the test human
 * key, anchorRevocation records the call and returns a mock hash)
 * and the spend reader is injected. The real anchor is proven
 * separately by the live revocation experiment on the dApp, which
 * runs this same endpoint against testnet.
 *
 * What is covered:
 * - GET health, malformed input (400), tampered passport (400).
 * - Happy path, human revoker: the root passport revoked by the root
 *   principal with a valid authorization anchors once and reports
 *   both descendants invalidated with REVOKED_ANCESTOR.
 * - Happy path, agent revoker: the research passport revoked by its
 *   granting agent (procurement) with an authorization signed by the
 *   procurement agent key.
 * - Wrong revoker answers 403, a bad authorization signature answers
 *   401, an expired authorization answers 400.
 * - A replayed nonce answers 409 REPLAYED_AUTHORIZATION; an already
 *   revoked fingerprint answers 409 ALREADY_REVOKED with no send.
 * - Kill switch answers 503 REVOKE_DISABLED; a reached daily cap
 *   answers 429 SPEND_CAP_REACHED; missing facilitator config
 *   answers 503 REVOKE_NOT_CONFIGURED; a spend read failure answers
 *   502.
 */
import { describe, test, expect } from 'vitest';
import nacl from 'tweetnacl';
import {
  createRevokeHandler,
  validateRevokeInput,
} from '../api/revoke.js';
import { signRevocationAuthorization } from '../src/verifier/revoke-auth.js';
import type { RevocationRecord } from '../src/passport/types.js';
import { makeChain, hex, ROOT_PRINCIPAL } from './helpers.js';

const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const FACILITATOR_SEED =
  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const MOCK_TX =
  'revoke-tx-hash-finalised-000000000000000000000000000000000000000000000000';

function fakeRes(): {
  statusCode: number;
  body: unknown;
  status(code: number): unknown;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
  end(): void;
} {
  const res = {
    statusCode: 0,
    body: undefined as unknown,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(body: unknown) {
      this.body = body;
    },
    setHeader(_name: string, _value: string) {},
    end() {},
  };
  return res;
}

function baseEnv(): NodeJS.ProcessEnv {
  return {
    CCD_FACILITATOR_ADDRESS: FACILITATOR,
    CCD_FACILITATOR_PRIVATE_KEY: FACILITATOR_SEED,
  };
}

function futureExpiry(): string {
  return new Date(Date.now() + 300_000).toISOString();
}

function pastExpiry(): string {
  return new Date(Date.now() - 60_000).toISOString();
}

describe('validateRevokeInput', () => {
  test('accepts a well formed human revocation', () => {
    const chain = makeChain();
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        nonce: 'nonce-1',
        expiry: futureExpiry(),
      },
      chain.human.secretKey,
    );
    const input = validateRevokeInput({
      passports: [chain.root, chain.research, chain.price],
      passportFingerprint: chain.root.fingerprint,
      reason: 'Revocation experiment: disposable branch',
      revoker: ROOT_PRINCIPAL,
      authorization,
    });
    expect(input.passport.fingerprint).toBe(chain.root.fingerprint);
    expect(input.revoker).toBe(ROOT_PRINCIPAL);
  });

  test('a revoker who is neither granter nor root answers 403', () => {
    const chain = makeChain();
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        nonce: 'nonce-1',
        expiry: futureExpiry(),
      },
      chain.human.secretKey,
    );
    expect(() =>
      validateRevokeInput({
        passports: [chain.root],
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        revoker: '3someoneElse',
        authorization,
      }),
    ).toThrow(/neither the granter nor the root principal/);
  });

  test('an expired authorization answers 400', () => {
    const chain = makeChain();
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        nonce: 'nonce-1',
        expiry: pastExpiry(),
      },
      chain.human.secretKey,
    );
    expect(() =>
      validateRevokeInput({
        passports: [chain.root],
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        revoker: ROOT_PRINCIPAL,
        authorization,
      }),
    ).toThrow(/expired/);
  });

  test('a tampered passport answers 400', () => {
    const chain = makeChain();
    const tampered = { ...chain.root, permitted: ['MAKE_PURCHASE'] };
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        nonce: 'nonce-1',
        expiry: futureExpiry(),
      },
      chain.human.secretKey,
    );
    expect(() =>
      validateRevokeInput({
        passports: [tampered],
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        revoker: ROOT_PRINCIPAL,
        authorization,
      }),
    ).toThrow(/does not match its contents/);
  });

  test('a reason longer than 62 characters answers 400', () => {
    const chain = makeChain();
    const longReason = 'r'.repeat(63);
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: longReason,
        nonce: 'nonce-1',
        expiry: futureExpiry(),
      },
      chain.human.secretKey,
    );
    expect(() =>
      validateRevokeInput({
        passports: [chain.root],
        passportFingerprint: chain.root.fingerprint,
        reason: longReason,
        revoker: ROOT_PRINCIPAL,
        authorization,
      }),
    ).toThrow(/at most 62 characters/);
  });

  test('a 62 character reason passes validation', () => {
    const chain = makeChain();
    const maxReason = 'r'.repeat(62);
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: maxReason,
        nonce: 'nonce-1',
        expiry: futureExpiry(),
      },
      chain.human.secretKey,
    );
    const input = validateRevokeInput({
      passports: [chain.root],
      passportFingerprint: chain.root.fingerprint,
      reason: maxReason,
      revoker: ROOT_PRINCIPAL,
      authorization,
    });
    expect(input.reason).toBe(maxReason);
  });
});

describe('createRevokeHandler', () => {
  function stubClient(overrides: Record<string, unknown> = {}) {
    const chain = makeChain();
    const anchored: RevocationRecord[] = [];
    const client = {
      getAccountKeys: async (address: string) => {
        if (address === ROOT_PRINCIPAL) return [hex(chain.human.publicKey)];
        return [];
      },
      anchorRevocation: async (record: RevocationRecord) => {
        anchored.push(record);
        return MOCK_TX;
      },
      getRevocation: async () => null,
      ...overrides,
    };
    return { chain, client, anchored };
  }

  function revokeBody(
    chain: ReturnType<typeof makeChain>,
    overrides: Record<string, unknown> = {},
  ) {
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        nonce: 'nonce-1',
        expiry: futureExpiry(),
      },
      chain.human.secretKey,
    );
    return {
      passports: [chain.root, chain.research, chain.price],
      passportFingerprint: chain.root.fingerprint,
      reason: 'Revocation experiment: disposable branch',
      revoker: ROOT_PRINCIPAL,
      authorization,
      ...overrides,
    };
  }

  test('GET health reports the service', async () => {
    const handler = createRevokeHandler({ env: baseEnv() });
    const res = fakeRes();
    await handler({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as any).service).toBe('rootline-revoke');
    expect((res.body as any).revokeConfigured).toBe(true);
  });

  test('human revoker anchors once and reports both descendants invalidated', async () => {
    const { chain, client, anchored } = stubClient();
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: revokeBody(chain) }, res as never);
    expect(res.statusCode).toBe(200);
    const body = res.body as any;
    expect(body.transactionHash).toBe(MOCK_TX);
    expect(body.revokedBy).toBe(ROOT_PRINCIPAL);
    expect(body.affectedDescendants).toHaveLength(2);
    for (const descendant of body.affectedDescendants) {
      expect(descendant.reason).toBe('REVOKED_ANCESTOR');
    }
    expect(anchored).toHaveLength(1);
    expect(anchored[0].type).toBe('rootline/revoke/1');
    expect(anchored[0].passportFingerprint).toBe(chain.root.fingerprint);
  });

  test('agent revoker anchors with the granting agent key', async () => {
    const { chain, client, anchored } = stubClient();
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.research.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        nonce: 'nonce-agent-1',
        expiry: futureExpiry(),
      },
      chain.procurementKeys.secretKey,
    );
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          passports: [chain.root, chain.research, chain.price],
          passportFingerprint: chain.research.fingerprint,
          reason: 'Revocation experiment: disposable branch',
          revoker: chain.root.agent.tokenId,
          authorization,
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as any).transactionHash).toBe(MOCK_TX);
    expect(anchored).toHaveLength(1);
    expect(anchored[0].passportFingerprint).toBe(chain.research.fingerprint);
  });

  test('a bad authorization signature answers 401', async () => {
    const { chain, client } = stubClient();
    const wrongKey = nacl.sign.keyPair();
    const authorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: 'Revocation experiment: disposable branch',
        nonce: 'nonce-1',
        expiry: futureExpiry(),
      },
      wrongKey.secretKey,
    );
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler(
      { method: 'POST', body: revokeBody(chain, { authorization }) },
      res as never,
    );
    expect(res.statusCode).toBe(401);
    expect((res.body as any).error).toBe('INVALID_AUTHORIZATION');
  });

  test('a replayed nonce answers 409 with no second send', async () => {
    const { chain, client, anchored } = stubClient();
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const body = revokeBody(chain);
    const first = fakeRes();
    await handler({ method: 'POST', body }, first as never);
    expect(first.statusCode).toBe(200);
    const second = fakeRes();
    await handler({ method: 'POST', body }, second as never);
    expect(second.statusCode).toBe(409);
    expect((second.body as any).error).toBe('REPLAYED_AUTHORIZATION');
    expect(anchored).toHaveLength(1);
  });

  test('an already revoked fingerprint answers 409 with no send', async () => {
    const { chain, anchored } = stubClient();
    const clientWithRevocation = {
      getAccountKeys: async () => [hex(chain.human.publicKey)],
      anchorRevocation: async (record: RevocationRecord) => {
        anchored.push(record);
        return MOCK_TX;
      },
      getRevocation: async () => ({
        revokedBy: ROOT_PRINCIPAL,
        revokedAt: '2026-12-05T10:00:00Z',
      }),
    };
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => clientWithRevocation as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: revokeBody(chain) }, res as never);
    expect(res.statusCode).toBe(409);
    expect((res.body as any).error).toBe('ALREADY_REVOKED');
    expect(anchored).toHaveLength(0);
  });

  test('a reason longer than 62 characters answers 400 with no send', async () => {
    const { chain, client, anchored } = stubClient();
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler(
      { method: 'POST', body: revokeBody(chain, { reason: 'r'.repeat(63) }) },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as any).error).toBe('INVALID_INPUT');
    expect((res.body as any).explanation).toMatch(/at most 62 characters/);
    expect(anchored).toHaveLength(0);
  });

  test('kill switch answers 503 with no send', async () => {
    const { chain, client, anchored } = stubClient();
    const handler = createRevokeHandler({
      env: { ...baseEnv(), ROOTLINE_REVOKE_DISABLED: '1' },
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: revokeBody(chain) }, res as never);
    expect(res.statusCode).toBe(503);
    expect((res.body as any).error).toBe('REVOKE_DISABLED');
    expect(anchored).toHaveLength(0);
  });

  test('a reached daily cap answers 429 with no send', async () => {
    const { chain, client, anchored } = stubClient();
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 25_000_000n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: revokeBody(chain) }, res as never);
    expect(res.statusCode).toBe(429);
    expect((res.body as any).error).toBe('SPEND_CAP_REACHED');
    expect(anchored).toHaveLength(0);
  });

  test('missing facilitator config answers 503 with no send', async () => {
    const { chain, client, anchored } = stubClient();
    const handler = createRevokeHandler({
      env: {},
      getRegistryClient: () => client as any,
      fetchSpend: async () => ({ spentMicroCcd: 0n, pageFullToday: false }),
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: revokeBody(chain) }, res as never);
    expect(res.statusCode).toBe(503);
    expect((res.body as any).error).toBe('REVOKE_NOT_CONFIGURED');
    expect(anchored).toHaveLength(0);
  });

  test('a spend read failure answers 502 with no send', async () => {
    const { chain, client, anchored } = stubClient();
    const handler = createRevokeHandler({
      env: baseEnv(),
      getRegistryClient: () => client as any,
      fetchSpend: async () => {
        throw new Error('proxy down');
      },
    });
    const res = fakeRes();
    await handler({ method: 'POST', body: revokeBody(chain) }, res as never);
    expect(res.statusCode).toBe(502);
    expect((res.body as any).error).toBe('REGISTRY_UNAVAILABLE');
    expect(anchored).toHaveLength(0);
  });

  test('a non POST method answers 405', async () => {
    const handler = createRevokeHandler({ env: baseEnv() });
    const res = fakeRes();
    await handler({ method: 'PUT' }, res as never);
    expect(res.statusCode).toBe(405);
  });
});
