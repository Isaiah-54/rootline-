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
 */
import { describe, test, expect } from 'vitest';
import {
  createAnchorHandler,
  anchorConfigFromEnv,
  validateAnchorInput,
  buildAnchorPayload,
  type AnchorSender,
} from '../api/anchor.js';
import { parseAnchorPayload } from '../src/registry/client.js';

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
    const body = res.body as { service: string };
    expect(body.service).toBe('rootline-anchor');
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
    const sender = mockSender();
    const handler = createAnchorHandler({ getSender: () => sender });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { fingerprint: FINGERPRINT, passportId: PASSPORT_ID },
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
    expect(sender.calls).toEqual([{ fingerprint: FINGERPRINT, passportId: PASSPORT_ID }]);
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
    const handler = createAnchorHandler({ getSender: () => null });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { fingerprint: FINGERPRINT, passportId: PASSPORT_ID },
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
    const handler = createAnchorHandler({ getSender: () => sender });
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { fingerprint: FINGERPRINT, passportId: PASSPORT_ID },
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
