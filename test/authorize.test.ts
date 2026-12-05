/**
 * Tests for src/client/authorize.ts and the authorize merchant example.
 *
 * The verifier is mocked: no live network in these tests. The live
 * smoke check against the real public verifier is a separate manual
 * step, not part of this file.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { authorize, DEFAULT_VERIFIER_URL } from '../src/client/authorize.js';
import { dirname, join } from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { Passport, TokenAddress } from '../src/passport/types.js';

// The example server is plain JavaScript with no type declarations, and
// the test runs twice: once from test/ and once from the compiled
// dist/test/ copy, so a relative import cannot resolve from both. Walk
// up to the repo root and import the server by absolute file URL.
function findRoot(): string {
  let dir = dirname(dirname(fileURLToPath(import.meta.url)));
  while (!existsSync(join(dir, 'examples', 'authorize-merchant', 'server.mjs')) && dirname(dir) !== dir) {
    dir = dirname(dir);
  }
  return dir;
}

// @ts-ignore the example server is plain JavaScript with no type declarations
const { createBuyHandler } = await import(
  pathToFileURL(join(findRoot(), 'examples', 'authorize-merchant', 'server.mjs')).href
);

const AGENT: TokenAddress = {
  registryContract: { index: 12802, subindex: 0 },
  tokenId: 'a906000000000000',
};

const PASSPORT = {
  version: 'rootline/1',
  passportId: 'rl_testpassport0001',
  agent: AGENT,
  agentPublicKey: 'aa'.repeat(32),
  parentPassportHash: 'bb'.repeat(32),
  rootPrincipal: '3TestRootPrincipalxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
  grantedBy: { kind: 'agent', tokenId: 'a806000000000000' },
  permitted: ['READ_DATA'],
  prohibited: [],
  expiry: '2027-12-09T23:59:00Z',
  issuedAt: '2026-12-04T10:00:00Z',
  depth: 2,
  maxDepth: 1,
  signature: { algorithm: 'ed25519', publicKey: 'aa'.repeat(32), signature: 'cc'.repeat(64) },
  fingerprint: 'dd'.repeat(32),
} as unknown as Passport;

function jsonResponse(body: unknown, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

function stubFetch(impl: (url: string, init?: RequestInit) => unknown) {
  vi.stubGlobal('fetch', vi.fn(impl) as unknown as typeof fetch);
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('authorize()', () => {
  it('returns ALLOW with reason, explanation and the raw decision', async () => {
    const decision = {
      decision: 'ALLOW',
      reason: 'ALLOW',
      explanation: 'The chain is valid and the action is permitted.',
      chain: [],
      rootPrincipal: '3TestRootPrincipalxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
      revocationDataAsOf: '2026-12-05T10:00:00Z',
      revocationSnapshot: {
        blockHeight: '123456',
        blockHash: 'ee'.repeat(32),
        blockTime: '2026-12-05T10:00:00Z',
      },
    };
    stubFetch(async () => jsonResponse(decision));
    const result = await authorize({ agent: AGENT, action: 'READ_DATA', passports: [PASSPORT] });
    expect(result.decision).toBe('ALLOW');
    expect(result.reason).toBe('ALLOW');
    expect(result.explanation).toBe('The chain is valid and the action is permitted.');
    expect(result.revocationSnapshot?.blockHeight).toBe('123456');
    expect(result.raw).toEqual(decision);
  });

  it('returns DENY with the verifier reason instead of throwing', async () => {
    stubFetch(async () =>
      jsonResponse({
        decision: 'DENY',
        reason: 'ACTION_NOT_PERMITTED',
        explanation: 'The price agent may not buy.',
        chain: [],
        rootPrincipal: '3TestRootPrincipalxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
        revocationDataAsOf: '2026-12-05T10:00:00Z',
      }),
    );
    const result = await authorize({ agent: AGENT, action: 'MAKE_PURCHASE', passports: [PASSPORT] });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('ACTION_NOT_PERMITTED');
  });

  it('posts to the live public verifier by default', async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse({ decision: 'ALLOW', reason: 'ALLOW', explanation: 'ok' }),
    );
    vi.stubGlobal('fetch', fetchMock);
    await authorize({ agent: AGENT, action: 'READ_DATA', passports: [PASSPORT] });
    expect(fetchMock).toHaveBeenCalledWith(
      DEFAULT_VERIFIER_URL,
      expect.objectContaining({ method: 'POST' }),
    );
    expect(DEFAULT_VERIFIER_URL).toBe('https://rootline-fawn.vercel.app/api/verify-authority');
  });

  it('sends amountCcd when given and leaves it out when absent', async () => {
    let sentBody = '';
    stubFetch(async (_url: string, init?: RequestInit) => {
      sentBody = String(init?.body ?? '');
      return jsonResponse({ decision: 'ALLOW', reason: 'ALLOW', explanation: 'ok' });
    });
    await authorize({ agent: AGENT, action: 'MAKE_PURCHASE', amountCcd: 1.5, passports: [PASSPORT] });
    expect(JSON.parse(sentBody).amountCcd).toBe(1.5);
    await authorize({ agent: AGENT, action: 'READ_DATA', passports: [PASSPORT] });
    expect(JSON.parse(sentBody)).not.toHaveProperty('amountCcd');
  });

  it('throws on a verifier error status and never returns a guessed decision', async () => {
    stubFetch(async () => jsonResponse({ error: 'INVALID_INPUT' }, 400));
    await expect(
      authorize({ agent: AGENT, action: 'READ_DATA', passports: [PASSPORT] }),
    ).rejects.toThrow('verifier answered 400');
  });

  it('throws when the verifier cannot be reached', async () => {
    stubFetch(async () => {
      throw new Error('fetch failed');
    });
    await expect(
      authorize({ agent: AGENT, action: 'READ_DATA', passports: [PASSPORT] }),
    ).rejects.toThrow('could not be reached');
  });

  it('throws when the verifier answers with a decision it does not understand', async () => {
    stubFetch(async () => jsonResponse({ decision: 'MAYBE', reason: 'ALLOW', explanation: 'ok' }));
    await expect(
      authorize({ agent: AGENT, action: 'READ_DATA', passports: [PASSPORT] }),
    ).rejects.toThrow('does not understand');
  });

  it('rejects bad inputs before any network call', async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse({ decision: 'ALLOW', reason: 'ALLOW', explanation: 'ok' }),
    );
    vi.stubGlobal('fetch', fetchMock);
    await expect(authorize({ agent: AGENT, action: 'READ_DATA', passports: [] })).rejects.toThrow(
      'non empty array',
    );
    await expect(authorize({ agent: AGENT, action: '', passports: [PASSPORT] })).rejects.toThrow(
      'non empty string',
    );
    await expect(
      authorize({
        agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: '' },
        action: 'READ_DATA',
        passports: [PASSPORT],
      }),
    ).rejects.toThrow('tokenId');
    await expect(
      authorize({ agent: AGENT, action: 'MAKE_PURCHASE', amountCcd: -1, passports: [PASSPORT] }),
    ).rejects.toThrow('amountCcd');
    await expect(
      authorize({
        agent: AGENT,
        action: 'MAKE_PURCHASE',
        amountCcd: Number.NaN,
        passports: [PASSPORT],
      }),
    ).rejects.toThrow('amountCcd');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('merchant example handler', () => {
  function fakeReq(body: string) {
    return {
      method: 'POST',
      url: '/buy',
      async *[Symbol.asyncIterator]() {
        yield Buffer.from(body);
      },
    };
  }

  function fakeRes() {
    const chunks: string[] = [];
    const res = {
      statusCode: 0,
      headers: {} as Record<string, string>,
      body: '',
      writeHead(status: number, headers: Record<string, string>) {
        res.statusCode = status;
        Object.assign(res.headers, headers);
      },
      end(data?: string) {
        if (data) chunks.push(data);
        res.body = chunks.join('');
      },
    };
    return res;
  }

  const buyBody = JSON.stringify({
    agent: AGENT,
    action: 'READ_DATA',
    passports: [PASSPORT],
  });

  it('serves the resource on ALLOW', async () => {
    const handler = createBuyHandler(async () => ({
      decision: 'ALLOW',
      reason: 'ALLOW',
      explanation: 'ok',
      raw: {},
    }));
    const res = fakeRes();
    await handler(fakeReq(buyBody), res);
    expect(res.statusCode).toBe(200);
    const parsed = JSON.parse(res.body) as Record<string, unknown>;
    expect(parsed.decision).toBe('ALLOW');
    expect(parsed.resource).toBe('price feed snapshot');
  });

  it('answers 403 with the reason on DENY', async () => {
    const handler = createBuyHandler(async () => ({
      decision: 'DENY',
      reason: 'ACTION_NOT_PERMITTED',
      explanation: 'The price agent may not buy.',
      raw: {},
    }));
    const res = fakeRes();
    await handler(fakeReq(buyBody), res);
    expect(res.statusCode).toBe(403);
    const parsed = JSON.parse(res.body) as Record<string, unknown>;
    expect(parsed.decision).toBe('DENY');
    expect(parsed.reason).toBe('ACTION_NOT_PERMITTED');
  });

  it('answers 502 when authorize throws instead of serving', async () => {
    const handler = createBuyHandler(async () => {
      throw new Error('verifier at https://example.com could not be reached');
    });
    const res = fakeRes();
    await handler(fakeReq(buyBody), res);
    expect(res.statusCode).toBe(502);
    const parsed = JSON.parse(res.body) as Record<string, unknown>;
    expect(parsed.error).toBe('VERIFIER_UNAVAILABLE');
  });

  it('answers 400 for a body that is not JSON', async () => {
    const handler = createBuyHandler(async () => ({
      decision: 'ALLOW',
      reason: 'ALLOW',
      explanation: 'ok',
      raw: {},
    }));
    const res = fakeRes();
    await handler(fakeReq('not json'), res);
    expect(res.statusCode).toBe(400);
  });
});
