/**
 * Anchor endpoint tests. No live chain, no network, no real keys:
 * the sender is a mock that records whether it was called. The real
 * send path is the same native-gRPC code scripts/send-anchor-
 * registerdata.ts runs against testnet, and the same transport the
 * x402 facilitator signer already uses live on Vercel.
 *
 * What is covered:
 * - Input validation: valid pair, bad fingerprint, bad passportId,
 *   passportId that does not match the fingerprint.
 * - Payload builder: exact JSON shape, parses back, fits 256 bytes.
 * - Config from env: missing vars -> null, bad seed -> null, valid -> config.
 * - GET health, GET txHash validation, GET status (finalised / not).
 * - POST success returns the real-shaped submitted answer with the
 *   mock's hash and anchored false, and calls the sender once with
 *   the exact validated pair.
 * - POST with no sender configured answers 503, never a fake anchor.
 * - POST with a throwing sender answers 502, never a fake anchor.
 * - POST malformed input answers 400 and never calls the sender.
 * - Endpoint protection: missing/invalid/wrong-key/expired
 *   authorization, a tampered passport, a passport that does not
 *   name the requested fingerprint, a replayed nonce (401), an
 *   already-anchored fingerprint (409, mock registry client), the
 *   kill switch (503), the daily cap (429, mock spend reader), and
 *   proxy read failures (502, fail closed). A failed send releases
 *   the nonce so the same authorization can retry.
 */
import { describe, test, expect } from 'vitest';
import nacl from 'tweetnacl';
import {
  createAnchorHandler,
  anchorConfigFromEnv,
  validateAnchorInput,
  buildAnchorPayload,
  type AnchorSender,
  type AnchorRegistryClient,
  type AnchorSpendReader,
} from '../api/anchor.js';
import { parseAnchorPayload } from '../src/registry/client.js';
import { canonicalBytes, fingerprint } from '../src/passport/canonical.js';
import type { Passport, PassportBody } from '../src/passport/types.js';
import {
  signAnchorAuthorization,
  type AnchorAuthorization,
} from '../src/verifier/anchor-auth.js';

const FINGERPRINT = '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b';
const PASSPORT_ID = 'rl_0f157c3faa5f21c0';
const TX_HASH = 'a'.repeat(64);
const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const SEED = '11'.repeat(32);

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

function mockSender(overrides: Partial<AnchorSender> = {}): AnchorSender & {
  calls: { fingerprint: string; passportId: string }[];
  statusCalls: string[];
} {
  const sender = {
    calls: [] as { fingerprint: string; passportId: string }[],
    statusCalls: [] as string[],
    sendAnchor: async (input: { fingerprint: string; passportId: string }) => {
      sender.calls.push(input);
      return { txHash: TX_HASH, feeMicroCcd: 5000000n };
    },
    getTxStatus: async (txHash: string) => {
      sender.statusCalls.push(txHash);
      return { status: 'finalized', finalised: true };
    },
    ...overrides,
  };
  return sender;
}

/** A genuine Authority Passport signed by a test issuer key. */
const ISSUER_SEED = new Uint8Array(32).fill(7);
const OTHER_SEED = new Uint8Array(32).fill(9);

function makePassport(): { passport: Passport; secretKey: Uint8Array } {
  const keyPair = nacl.sign.keyPair.fromSeed(ISSUER_SEED);
  const publicKey = Buffer.from(keyPair.publicKey).toString('hex');
  const body: PassportBody = {
    version: 'rootline/1',
    agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: 'aabbccddeeff0011' },
    agentPublicKey: publicKey,
    parentPassportHash: null,
    rootPrincipal: FACILITATOR,
    grantedBy: { kind: 'human', account: FACILITATOR },
    permitted: ['READ_DATA'],
    prohibited: [],
    expiry: '2030-01-01T00:00:00.000Z',
    issuedAt: '2026-12-05T00:00:00.000Z',
    depth: 0,
    maxDepth: 3,
  };
  const fp = fingerprint(body);
  const signature = nacl.sign.detached(canonicalBytes(body), keyPair.secretKey);
  return {
    passport: {
      ...body,
      passportId: `rl_${fp.slice(0, 16)}`,
      fingerprint: fp,
      signature: {
        algorithm: 'ed25519',
        publicKey,
        signature: Buffer.from(signature).toString('hex'),
      },
    },
    secretKey: keyPair.secretKey,
  };
}

let nonceCounter = 0;

/** A live authorization for the passport, signed by the issuer key. */
function makeAuthorization(
  passport: Passport,
  secretKey: Uint8Array,
  overrides: { nonce?: string; expiry?: string } = {},
): AnchorAuthorization {
  nonceCounter += 1;
  return signAnchorAuthorization(
    {
      passportFingerprint: passport.fingerprint,
      passportId: passport.passportId,
      nonce: overrides.nonce ?? `test-nonce-${nonceCounter}`,
      expiry: overrides.expiry ?? new Date(Date.now() + 300_000).toISOString(),
    },
    secretKey,
  );
}

/** A complete valid POST body for the passport. */
function validBody(
  passport: Passport,
  secretKey: Uint8Array,
  overrides: { nonce?: string; expiry?: string } = {},
): {
  fingerprint: string;
  passportId: string;
  passport: Passport;
  authorization: AnchorAuthorization;
} {
  return {
    fingerprint: passport.fingerprint,
    passportId: passport.passportId,
    passport,
    authorization: makeAuthorization(passport, secretKey, overrides),
  };
}

function mockRegistry(
  anchored = false,
  overrides: Partial<AnchorRegistryClient> = {},
): AnchorRegistryClient & { calls: { fingerprint: string; sender?: string }[] } {
  const client = {
    calls: [] as { fingerprint: string; sender?: string }[],
    hasAnchor: async (fp: string, sender?: string) => {
      client.calls.push({ fingerprint: fp, sender });
      return anchored;
    },
    ...overrides,
  };
  return client;
}

function mockSpend(
  spentMicroCcd = 0n,
  pageFullToday = false,
): AnchorSpendReader & { calls: string[] } {
  const reader = Object.assign(
    async (address: string) => {
      reader.calls.push(address);
      return { spentMicroCcd, pageFullToday };
    },
    { calls: [] as string[] },
  );
  return reader;
}

const CONFIGURED_ENV = {
  CCD_FACILITATOR_ADDRESS: FACILITATOR,
  CCD_FACILITATOR_PRIVATE_KEY: SEED,
} as NodeJS.ProcessEnv;

/** A handler wired with mock sender, registry client and spend reader. */
function makeHandler(
  opts: {
    sender?: ReturnType<typeof mockSender>;
    registry?: ReturnType<typeof mockRegistry>;
    spend?: ReturnType<typeof mockSpend>;
    env?: NodeJS.ProcessEnv;
    nonces?: Set<string>;
  } = {},
) {
  const sender = opts.sender ?? mockSender();
  const registry = opts.registry ?? mockRegistry(false);
  const spend = opts.spend ?? mockSpend(0n);
  const handler = createAnchorHandler({
    getSender: () => sender,
    getRegistryClient: () => registry,
    fetchSpend: spend,
    env: opts.env ?? CONFIGURED_ENV,
    ...(opts.nonces ? { usedAnchorNonces: opts.nonces } : {}),
  });
  return { handler, sender, registry, spend };
}

describe('validateAnchorInput', () => {
  test('accepts a matching fingerprint and passportId', () => {
    expect(validateAnchorInput({ fingerprint: FINGERPRINT, passportId: PASSPORT_ID })).toEqual({
      fingerprint: FINGERPRINT,
      passportId: PASSPORT_ID,
    });
  });

  test('normalises upper case hex', () => {
    const out = validateAnchorInput({
      fingerprint: FINGERPRINT.toUpperCase(),
      passportId: PASSPORT_ID.toUpperCase(),
    });
    expect(out.fingerprint).toBe(FINGERPRINT);
    expect(out.passportId).toBe(PASSPORT_ID);
  });

  test('rejects a short fingerprint', () => {
    expect(() =>
      validateAnchorInput({ fingerprint: 'abcd', passportId: PASSPORT_ID }),
    ).toThrow(/fingerprint must be 64 hex/);
  });

  test('rejects a malformed passportId', () => {
    expect(() =>
      validateAnchorInput({ fingerprint: FINGERPRINT, passportId: 'rl_short' }),
    ).toThrow(/passportId must be rl_/);
  });

  test('rejects a passportId that does not match the fingerprint', () => {
    expect(() =>
      validateAnchorInput({ fingerprint: FINGERPRINT, passportId: 'rl_0000000000000000' }),
    ).toThrow(/must be rl_ \+ the first 16 hex/);
  });

  test('rejects a non object body', () => {
    expect(() => validateAnchorInput('nope')).toThrow(/must be a JSON object/);
    expect(() => validateAnchorInput(null)).toThrow(/must be a JSON object/);
  });
});

describe('buildAnchorPayload', () => {
  test('builds the exact anchor JSON and parses back', () => {
    const data = buildAnchorPayload(FINGERPRINT, PASSPORT_ID);
    expect(data.length).toBeLessThanOrEqual(256);
    expect(data.toString('utf8')).toBe(
      JSON.stringify({
        type: 'rootline/passport/1',
        passportId: PASSPORT_ID,
        passportFingerprint: FINGERPRINT,
      }),
    );
    const parsed = parseAnchorPayload(data);
    expect(parsed).not.toBeNull();
    expect(parsed!.type).toBe('rootline/passport/1');
    expect(parsed!.passportId).toBe(PASSPORT_ID);
    expect(parsed!.passportFingerprint).toBe(FINGERPRINT);
  });
});

describe('anchorConfigFromEnv', () => {
  test('returns null when a variable is missing', () => {
    expect(
      anchorConfigFromEnv(
        { CCD_FACILITATOR_ADDRESS: FACILITATOR } as NodeJS.ProcessEnv,
        true,
      ),
    ).toBeNull();
    expect(anchorConfigFromEnv({} as NodeJS.ProcessEnv, true)).toBeNull();
  });

  test('returns null when the seed is not 64 hex chars', () => {
    expect(
      anchorConfigFromEnv(
        {
          CCD_FACILITATOR_ADDRESS: FACILITATOR,
          CCD_FACILITATOR_PRIVATE_KEY: 'short',
        } as NodeJS.ProcessEnv,
        true,
      ),
    ).toBeNull();
  });

  test('returns the config when both variables are present', () => {
    expect(
      anchorConfigFromEnv(
        {
          CCD_FACILITATOR_ADDRESS: FACILITATOR,
          CCD_FACILITATOR_PRIVATE_KEY: SEED,
        } as NodeJS.ProcessEnv,
        true,
      ),
    ).toEqual({ facilitatorAddress: FACILITATOR, facilitatorSeed: SEED });
  });
});

describe('createAnchorHandler', () => {
  test('GET without txHash answers the service doc', async () => {
    const sender = mockSender();
    const handler = createAnchorHandler({ getSender: () => sender });
    const res = fakeRes();
    await handler({ method: 'GET', query: {} }, res as never);
    expect(res.statusCode).toBe(200);
    const body = res.body as { service: string; disabled: boolean; post: string };
    expect(body.service).toBe('rootline-anchor');
    expect(body.disabled).toBe(false);
    expect(body.post).toMatch(/passport, authorization/);
    expect(sender.statusCalls).toEqual([]);
  });

  test('GET with a bad txHash answers 400', async () => {
    const sender = mockSender();
    const handler = createAnchorHandler({ getSender: () => sender });
    const res = fakeRes();
    await handler({ method: 'GET', query: { txHash: 'xyz' } }, res as never);
    expect(res.statusCode).toBe(400);
    expect(sender.statusCalls).toEqual([]);
  });

  test('GET with a txHash returns its status and finalised flag', async () => {
    const sender = mockSender();
    const pending = sender.getTxStatus;
    sender.getTxStatus = async (txHash: string) => {
      await pending(txHash);
      return { status: 'received', finalised: false };
    };
    const handler = createAnchorHandler({ getSender: () => sender });
    const res = fakeRes();
    await handler({ method: 'GET', query: { txHash: TX_HASH } }, res as never);
    expect(res.statusCode).toBe(200);
    const body = res.body as { txHash: string; status: string; finalised: boolean };
    expect(body.txHash).toBe(TX_HASH);
    expect(body.status).toBe('received');
    expect(body.finalised).toBe(false);
    expect(sender.statusCalls).toEqual([TX_HASH]);
  });

  test('GET status read failure answers 502, never a guessed status', async () => {
    const sender = mockSender({
      getTxStatus: async () => {
        throw new Error('node down');
      },
    });
    const handler = createAnchorHandler({ getSender: () => sender });
    const res = fakeRes();
    await handler({ method: 'GET', query: { txHash: TX_HASH } }, res as never);
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('REGISTRY_UNAVAILABLE');
  });

  test('POST success returns submitted with the real hash and anchored false', async () => {
    const { handler, sender, registry, spend } = makeHandler();
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    const body = res.body as {
      anchored: boolean;
      txHash: string;
      finalised: boolean;
      status: string;
      feeMicroCcd: string;
    };
    expect(body.anchored).toBe(false);
    expect(body.txHash).toBe(TX_HASH);
    expect(body.finalised).toBe(false);
    expect(body.status).toBe('submitted');
    expect(body.feeMicroCcd).toBe('5000000');
    expect(sender.calls).toEqual([
      { fingerprint: passport.fingerprint, passportId: passport.passportId },
    ]);
    // The duplicate check scanned the facilitator's transactions, and
    // the spend cap read the facilitator's spend today.
    expect(registry.calls).toEqual([
      { fingerprint: passport.fingerprint, sender: FACILITATOR },
    ]);
    expect(spend.calls).toEqual([FACILITATOR]);
  });

  test('POST malformed input answers 400 and never calls the sender', async () => {
    const sender = mockSender();
    const handler = createAnchorHandler({ getSender: () => sender });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { fingerprint: FINGERPRINT, passportId: 'rl_0000000000000000' },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect(sender.calls).toEqual([]);
  });

  test('POST with no sender configured answers 503, never a fake anchor', async () => {
    const { passport, secretKey } = makePassport();
    const handler = createAnchorHandler({
      getSender: () => null,
      getRegistryClient: () => mockRegistry(false),
      fetchSpend: mockSpend(0n),
      env: CONFIGURED_ENV,
    });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('ANCHOR_NOT_CONFIGURED');
  });

  test('POST with a throwing sender answers 502, never a fake anchor', async () => {
    const sender = mockSender({
      sendAnchor: async () => {
        throw new Error('send failed');
      },
    });
    const { handler } = makeHandler({ sender });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('ANCHOR_FAILED');
  });

  test('OPTIONS answers 204', async () => {
    const handler = createAnchorHandler({ getSender: () => mockSender() });
    const res = fakeRes();
    await handler({ method: 'OPTIONS' }, res as never);
    expect(res.statusCode).toBe(204);
  });
});

describe('anchor endpoint protection', () => {
  test('missing authorization answers 400 and never calls the sender', async () => {
    const { handler, sender } = makeHandler();
    const { passport } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { fingerprint: passport.fingerprint, passportId: passport.passportId, passport },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_AUTHORIZATION');
    expect(sender.calls).toEqual([]);
  });

  test('missing passport answers 400 and never calls the sender', async () => {
    const { handler, sender } = makeHandler();
    const { passport, secretKey } = makePassport();
    const body = validBody(passport, secretKey);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          fingerprint: passport.fingerprint,
          passportId: passport.passportId,
          authorization: body.authorization,
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_INPUT');
    expect(sender.calls).toEqual([]);
  });

  test('a passport that does not name the requested fingerprint answers 400', async () => {
    const { handler, sender } = makeHandler();
    const { passport, secretKey } = makePassport();
    // The authorization is valid for the requested pair; the passport
    // is genuine but for a different fingerprint.
    const authorization = signAnchorAuthorization(
      {
        passportFingerprint: FINGERPRINT,
        passportId: PASSPORT_ID,
        nonce: 'test-nonce-mismatch',
        expiry: new Date(Date.now() + 300_000).toISOString(),
      },
      secretKey,
    );
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { fingerprint: FINGERPRINT, passportId: PASSPORT_ID, passport, authorization },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_PASSPORT');
    expect(sender.calls).toEqual([]);
  });

  test('a tampered passport signature answers 401', async () => {
    const { handler, sender } = makeHandler();
    const { passport, secretKey } = makePassport();
    const tampered: Passport = {
      ...passport,
      signature: {
        ...passport.signature,
        signature:
          passport.signature.signature.slice(0, -1) +
          (passport.signature.signature.endsWith('0') ? '1' : '0'),
      },
    };
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(tampered, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(401);
    expect((res.body as { error: string }).error).toBe('INVALID_SIGNATURE');
    expect(sender.calls).toEqual([]);
  });

  test('an authorization signed by the wrong key answers 401', async () => {
    const { handler, sender } = makeHandler();
    const { passport } = makePassport();
    const otherKeyPair = nacl.sign.keyPair.fromSeed(OTHER_SEED);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, otherKeyPair.secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(401);
    expect((res.body as { error: string }).error).toBe('INVALID_AUTHORIZATION');
    expect(sender.calls).toEqual([]);
  });

  test('a corrupted authorization signature answers 401', async () => {
    const { handler, sender } = makeHandler();
    const { passport, secretKey } = makePassport();
    const body = validBody(passport, secretKey);
    body.authorization = {
      ...body.authorization,
      signature:
        body.authorization.signature.slice(0, -1) +
        (body.authorization.signature.endsWith('0') ? '1' : '0'),
    };
    const res = fakeRes();
    await handler({ method: 'POST', body }, res as never);
    expect(res.statusCode).toBe(401);
    expect((res.body as { error: string }).error).toBe('INVALID_AUTHORIZATION');
    expect(sender.calls).toEqual([]);
  });

  test('an expired authorization answers 400', async () => {
    const { handler, sender } = makeHandler();
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey, {
          expiry: new Date(Date.now() - 1000).toISOString(),
        }),
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_AUTHORIZATION');
    expect(sender.calls).toEqual([]);
  });

  test('a replayed nonce answers 401 and the sender is called once', async () => {
    const { handler, sender } = makeHandler();
    const { passport, secretKey } = makePassport();
    const body = validBody(passport, secretKey);
    const first = fakeRes();
    await handler({ method: 'POST', body }, first as never);
    expect(first.statusCode).toBe(200);
    const second = fakeRes();
    await handler({ method: 'POST', body }, second as never);
    expect(second.statusCode).toBe(401);
    expect((second.body as { error: string }).error).toBe('REPLAYED_AUTHORIZATION');
    expect(sender.calls).toHaveLength(1);
  });

  test('a failed send releases the nonce, so the same authorization can retry', async () => {
    let fail = true;
    const sender = mockSender({
      sendAnchor: async () => {
        if (fail) {
          fail = false;
          throw new Error('send failed');
        }
        return { txHash: TX_HASH, feeMicroCcd: 5000000n };
      },
    });
    const { handler } = makeHandler({ sender });
    const { passport, secretKey } = makePassport();
    const body = validBody(passport, secretKey);
    const first = fakeRes();
    await handler({ method: 'POST', body }, first as never);
    expect(first.statusCode).toBe(502);
    expect((first.body as { error: string }).error).toBe('ANCHOR_FAILED');
    const second = fakeRes();
    await handler({ method: 'POST', body }, second as never);
    expect(second.statusCode).toBe(200);
    expect((second.body as { txHash: string }).txHash).toBe(TX_HASH);
  });

  test('an already-anchored fingerprint answers 409 and never calls the sender', async () => {
    const { handler, sender, registry } = makeHandler({ registry: mockRegistry(true) });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(409);
    expect((res.body as { error: string }).error).toBe('ALREADY_ANCHORED');
    expect(sender.calls).toEqual([]);
    expect(registry.calls).toEqual([
      { fingerprint: passport.fingerprint, sender: FACILITATOR },
    ]);
  });

  test('a duplicate-check read failure answers 502, never a guessed send', async () => {
    const registry = mockRegistry(false, {
      hasAnchor: async () => {
        throw new Error('proxy down');
      },
    });
    const { handler, sender } = makeHandler({ registry });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('REGISTRY_UNAVAILABLE');
    expect(sender.calls).toEqual([]);
  });

  test('the kill switch answers 503 and never calls the sender', async () => {
    const { handler, sender } = makeHandler({
      env: { ROOTLINE_ANCHOR_DISABLED: '1' } as NodeJS.ProcessEnv,
    });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(503);
    expect((res.body as { error: string }).error).toBe('ANCHOR_DISABLED');
    expect(sender.calls).toEqual([]);
  });

  test('the kill switch is reported in GET health', async () => {
    const handler = createAnchorHandler({
      getSender: () => mockSender(),
      env: { ROOTLINE_ANCHOR_DISABLED: '1' } as NodeJS.ProcessEnv,
    });
    const res = fakeRes();
    await handler({ method: 'GET', query: {} }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as { disabled: boolean }).disabled).toBe(true);
  });

  test('a reached daily cap answers 429 and never calls the sender', async () => {
    // 24 CCD spent today + 6 CCD estimated for one anchor > 25 CCD default cap.
    const { handler, sender } = makeHandler({ spend: mockSpend(24_000_000n) });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect(sender.calls).toEqual([]);
  });

  test('a full spend page today answers 429 even with a small sum', async () => {
    const { handler, sender } = makeHandler({ spend: mockSpend(0n, true) });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect((res.body as { error: string }).error).toBe('SPEND_CAP_REACHED');
    expect(sender.calls).toEqual([]);
  });

  test('ROOTLINE_FACILITATOR_DAILY_CAP_CCD overrides the 25 CCD default', async () => {
    const env = {
      ...CONFIGURED_ENV,
      ROOTLINE_FACILITATOR_DAILY_CAP_CCD: '10',
    } as NodeJS.ProcessEnv;
    // 5 CCD spent + 6 CCD estimated = 11 > 10: refused under the env cap
    // (the 25 CCD default would have allowed it).
    const over = makeHandler({ spend: mockSpend(5_000_000n), env });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await over.handler(
      { method: 'POST', body: validBody(passport, secretKey) },
      res as never,
    );
    expect(res.statusCode).toBe(429);
    expect(over.sender.calls).toEqual([]);
    // 3 CCD spent + 6 CCD estimated = 9 <= 10: allowed.
    const under = makeHandler({ spend: mockSpend(3_000_000n), env });
    const res2 = fakeRes();
    await under.handler(
      { method: 'POST', body: validBody(passport, secretKey) },
      res2 as never,
    );
    expect(res2.statusCode).toBe(200);
  });

  test('a spend read failure answers 502, never a guessed send', async () => {
    const failingSpend = Object.assign(
      async (): Promise<{ spentMicroCcd: bigint; pageFullToday: boolean }> => {
        throw new Error('proxy down');
      },
      { calls: [] as string[] },
    );
    const { handler, sender } = makeHandler({ spend: failingSpend });
    const { passport, secretKey } = makePassport();
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: validBody(passport, secretKey),
      },
      res as never,
    );
    expect(res.statusCode).toBe(502);
    expect((res.body as { error: string }).error).toBe('REGISTRY_UNAVAILABLE');
    expect(sender.calls).toEqual([]);
  });
});
