/**
 * P0 security fix tests (review 2026-12-03): spending bypass, invalid
 * expiration dates, revocation authorization, agent ownership vs the
 * authority root, and the public verifier endpoint. Pure logic, no
 * chain, no network — the public endpoint is exercised through its
 * handler factory with an in-memory registry client.
 */
import { describe, expect, test } from 'vitest';
import { createHash } from 'node:crypto';
import nacl from 'tweetnacl';
import { verifyChain, accountAddressesEqual, REVOCATION_CLOCK_SKEW_SEC } from '../src/engine/verify.js';
import { checkAttenuation } from '../src/engine/attenuation.js';
import { issuePassport } from '../src/passport/issue.js';
import { passportBody } from '../src/passport/canonical.js';
import { parseStrictIso8601Utc } from '../src/passport/dates.js';
import {
  signRevocationAuthorization,
  verifyRevocationAuthorization,
  checkRevocationAuthorizationShape,
} from '../src/verifier/revoke-auth.js';
import { createPublicVerifyHandler } from '../api/verify-authority.js';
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
} from './helpers.js';

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Encode(bytes: Buffer): string {
  let n = 0n;
  for (const byte of bytes) n = (n << 8n) | BigInt(byte);
  let out = '';
  while (n > 0n) {
    out = BASE58[Number(n % 58n)] + out;
    n /= 58n;
  }
  let leading = 0;
  while (leading < bytes.length && bytes[leading] === 0) leading++;
  return '1'.repeat(leading) + out;
}
/** Base58Check encoding of 32 address bytes (payload + double-SHA-256 checksum). */
function base58CheckEncode(addressBytes: Buffer, versionByte?: number): string {
  const payload = versionByte === undefined ? addressBytes : Buffer.concat([Buffer.from([versionByte]), addressBytes]);
  const checksum = createHash('sha256')
    .update(createHash('sha256').update(payload).digest())
    .digest()
    .subarray(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

/** A root passport that permits spending, with an optional spend limit. */
function spendRoot(limit?: number) {
  const human = nacl.sign.keyPair();
  const agentKeys = nacl.sign.keyPair();
  const root = issuePassport(
    {
      agent: agent(7),
      agentPublicKey: hex(agentKeys.publicKey),
      parent: null,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
      permitted: ['READ_DATA', 'MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      prohibited: [],
      expiry: EXPIRY,
      issuedAt: ISSUED_AT,
      ...(limit !== undefined ? { constraints: { maxSpendCcd: limit } } : {}),
    },
    human.secretKey,
  );
  return { root, human };
}

function verifySpend(root: ReturnType<typeof spendRoot>['root'], human: nacl.SignKeyPair, action: string, options: { amountCcd?: number } = {}) {
  return verifyChain(agent(7), action, factsFor([root], { rootAccountKeys: [hex(human.publicKey)] }), {
    now: NOW,
    ...(options.amountCcd !== undefined ? { amountCcd: options.amountCcd } : {}),
  });
}

describe('P0-1 spending bypass', () => {
  test('a spending action with no amount is denied AMOUNT_REQUIRED', () => {
    const { root, human } = spendRoot(10);
    expect(verifySpend(root, human, 'MAKE_PURCHASE').reason).toBe('AMOUNT_REQUIRED');
    expect(verifySpend(root, human, 'MAKE_PURCHASE').decision).toBe('DENY');
    expect(verifySpend(root, human, 'TRANSFER_FUNDS').reason).toBe('AMOUNT_REQUIRED');
  });

  test('zero, negative, non-finite and sub-microCCD amounts are denied INVALID_AMOUNT', () => {
    const { root, human } = spendRoot(10);
    for (const bad of [0, -1, -0.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      const decision = verifySpend(root, human, 'MAKE_PURCHASE', { amountCcd: bad });
      expect(decision.reason).toBe('INVALID_AMOUNT');
      expect(decision.decision).toBe('DENY');
    }
    // 0.0000001 CCD is a tenth of a microCCD: not exactly representable.
    expect(verifySpend(root, human, 'MAKE_PURCHASE', { amountCcd: 0.0000001 }).reason).toBe('INVALID_AMOUNT');
    // The classic float trap: 0.1 + 0.2 is 0.30000000000000004, not
    // 0.3 CCD, so it is rejected as inexact rather than silently
    // compared in floating point.
    expect(verifySpend(root, human, 'MAKE_PURCHASE', { amountCcd: 0.1 + 0.2 }).reason).toBe('INVALID_AMOUNT');
  });

  test('a zero-limit passport cannot spend anything', () => {
    const { root, human } = spendRoot(0);
    // Any positive spend exceeds the zero cap.
    expect(verifySpend(root, human, 'MAKE_PURCHASE', { amountCcd: 0.5 }).reason).toBe('SPEND_LIMIT_EXCEEDED');
    expect(verifySpend(root, human, 'TRANSFER_FUNDS', { amountCcd: 0.000001 }).reason).toBe('SPEND_LIMIT_EXCEEDED');
    // And zero itself is not a spend: a spending action with amount 0
    // is invalid, not a free purchase.
    expect(verifySpend(root, human, 'MAKE_PURCHASE', { amountCcd: 0 }).reason).toBe('INVALID_AMOUNT');
  });

  test('spend limits compare in integer microCCD', () => {
    const { root, human } = spendRoot(0.000001); // exactly 1 microCCD
    expect(verifySpend(root, human, 'MAKE_PURCHASE', { amountCcd: 0.000001 }).reason).toBe('ALLOW');
    expect(verifySpend(root, human, 'MAKE_PURCHASE', { amountCcd: 0.000002 }).reason).toBe('SPEND_LIMIT_EXCEEDED');
    const { root: big, human: bigHuman } = spendRoot(0.3);
    expect(verifySpend(big, bigHuman, 'MAKE_PURCHASE', { amountCcd: 0.3 }).reason).toBe('ALLOW');
  });

  test('a non-finite or negative spend limit is denied, never a pass', () => {
    const { root, human } = spendRoot();
    // Negative limit: a well-formed passport that reaches the spend gate.
    const body = clone(passportBody(root));
    body.constraints = { maxSpendCcd: -5 };
    const negative = craftPassport(body, human.secretKey);
    const denied = verifyChain(agent(7), 'MAKE_PURCHASE', factsFor([negative], {
      rootAccountKeys: [hex(human.publicKey)],
    }), { now: NOW, amountCcd: 1 });
    expect(denied.reason).toBe('INVALID_SPEND_LIMIT');
    expect(denied.decision).toBe('DENY');
    // Non-finite limit: no canonical fingerprint can even be computed
    // for the body, so the passport is built by hand and the engine
    // must deny it at the fingerprint step instead of throwing.
    for (const badLimit of [Number.POSITIVE_INFINITY, Number.NaN]) {
      const uncanonicalisable = {
        ...clone(passportBody(root)),
        passportId: root.passportId,
        signature: root.signature,
        fingerprint: root.fingerprint,
        constraints: { maxSpendCcd: badLimit },
      };
      const decision = verifyChain(agent(7), 'MAKE_PURCHASE', factsFor([uncanonicalisable], {
        rootAccountKeys: [hex(human.publicKey)],
      }), { now: NOW, amountCcd: 1 });
      expect(decision.reason).toBe('FINGERPRINT_MISMATCH');
      expect(decision.decision).toBe('DENY');
    }
    // Issuance refuses a bad limit outright.
    expect(() =>
      issuePassport(
        {
          agent: agent(7),
          agentPublicKey: hex(human.publicKey),
          parent: null,
          rootPrincipal: ROOT_PRINCIPAL,
          grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
          permitted: ['READ_DATA'],
          prohibited: [],
          expiry: EXPIRY,
          issuedAt: ISSUED_AT,
          constraints: { maxSpendCcd: Number.POSITIVE_INFINITY },
        },
        human.secretKey,
      ),
    ).toThrow(/maxSpendCcd/);
  });

  test('a non-spending action with amount 0 against a zero cap still allows (regression guard)', () => {
    const c = makeChain();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([c.price, c.research, c.root]), {
      now: NOW,
      amountCcd: 0,
    });
    expect(decision.reason).toBe('ALLOW');
  });

  test('attenuation refuses a child with a non-finite spend limit', () => {
    const { research, price } = makeChain();
    const bad = clone(price);
    bad.constraints = { maxSpendCcd: Number.NaN };
    expect(checkAttenuation(research, bad)?.reason).toBe('INVALID_SPEND_LIMIT');
  });
});

describe('P0-2 invalid expiration dates', () => {
  test('issuance rejects malformed expiry and issuedAt', () => {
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
    for (const badExpiry of [
      'not-a-date',
      '2026-13-01T00:00:00Z', // month 13
      '2026-02-30T00:00:00Z', // 30 February does not exist
      '2026-12-03', // date only, no time or Z
      '2026-12-03T10:00:00', // no Z designator
      '2026-12-03T10:00:00+01:00', // numeric offset, not UTC
      '',
    ]) {
      expect(() => issuePassport({ ...base, expiry: badExpiry }, human.secretKey)).toThrow(/expiry/);
    }
    expect(() =>
      issuePassport({ ...base, expiry: EXPIRY, issuedAt: 'garbage' }, human.secretKey),
    ).toThrow(/issuedAt/);
  });

  test('the verifier denies an unparseable expiry instead of passing it', () => {
    const c = makeChain();
    for (const badExpiry of ['garbage', '2026-02-30T00:00:00Z', '2027-01-01']) {
      const body = clone(passportBody(c.price));
      body.expiry = badExpiry;
      const forged = craftPassport(body, c.researchKeys.secretKey);
      const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([forged, c.research, c.root]), {
        now: NOW,
      });
      expect(decision.reason).toBe('INVALID_DATE');
      expect(decision.decision).toBe('DENY');
      expect(decision.failedOn).toBe(forged.fingerprint);
    }
  });

  test('the verifier denies an unparseable issuedAt', () => {
    const c = makeChain();
    const body = clone(passportBody(c.price));
    body.issuedAt = 'yesterday-ish';
    const forged = craftPassport(body, c.researchKeys.secretKey);
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([forged, c.research, c.root]), {
      now: NOW,
    });
    expect(decision.reason).toBe('INVALID_DATE');
  });

  test('attenuation denies a child whose expiry does not parse', () => {
    const { research, price } = makeChain();
    const bad = clone(price);
    bad.expiry = 'not-a-date';
    expect(checkAttenuation(research, bad)?.reason).toBe('INVALID_DATE');
  });

  test('strict parsing rejects impossible dates and accepts real ones', () => {
    expect(parseStrictIso8601Utc('2026-02-30T00:00:00Z')).toBeNull();
    expect(parseStrictIso8601Utc('2026-13-01T00:00:00Z')).toBeNull();
    expect(parseStrictIso8601Utc('2026-12-03')).toBeNull();
    expect(parseStrictIso8601Utc('2026-12-03T10:00:00Z')).toBe(Date.UTC(2026, 11, 3, 10, 0, 0));
    expect(parseStrictIso8601Utc('2026-12-03T10:00:00.500Z')).toBe(Date.UTC(2026, 11, 3, 10, 0, 0));
  });

  test('a future-dated revocation snapshot beyond the skew allowance is denied', () => {
    const c = makeChain();
    const chain = [c.price, c.research, c.root];
    // One hour ahead: far beyond the skew allowance.
    const future = verifyChain(c.priceAgent, 'READ_DATA', factsFor(chain, {
      revocationDataAsOf: '2026-12-04T13:00:00Z',
    }), { now: NOW });
    expect(future.reason).toBe('STALE_REVOCATION_DATA');
    // Sixty seconds ahead: inside the allowance, honest clock skew.
    expect(REVOCATION_CLOCK_SKEW_SEC).toBe(300);
    const skewed = verifyChain(c.priceAgent, 'READ_DATA', factsFor(chain, {
      revocationDataAsOf: '2026-12-04T12:01:00Z',
    }), { now: NOW });
    expect(skewed.reason).toBe('ALLOW');
    // Unparseable snapshot timestamp: denied, never a pass.
    const garbage = verifyChain(c.priceAgent, 'READ_DATA', factsFor(chain, {
      revocationDataAsOf: 'soon',
    }), { now: NOW });
    expect(garbage.reason).toBe('STALE_REVOCATION_DATA');
    // Unparseable verifier clock: denied.
    const badClock = verifyChain(c.priceAgent, 'READ_DATA', factsFor(chain), { now: 'whenever' });
    expect(badClock.reason).toBe('STALE_REVOCATION_DATA');
  });
});

describe('P0-3 revocation authorization', () => {
  const fp = 'a'.repeat(64);
  const input = { passportFingerprint: fp, reason: 'rogue subagent', nonce: 'nonce-1', expiry: new Date(Date.now() + 300_000).toISOString() };

  test('a signed authorization verifies with the right key and fails with the wrong key', () => {
    const signer = nacl.sign.keyPair();
    const stranger = nacl.sign.keyPair();
    const auth = signRevocationAuthorization(input, signer.secretKey);
    expect(verifyRevocationAuthorization(input, auth, hex(signer.publicKey))).toBe(true);
    expect(verifyRevocationAuthorization(input, auth, hex(stranger.publicKey))).toBe(false);
  });

  test('the signature is bound to fingerprint, reason, nonce and expiry', () => {
    const signer = nacl.sign.keyPair();
    const auth = signRevocationAuthorization(input, signer.secretKey);
    expect(verifyRevocationAuthorization({ ...input, reason: 'other reason' }, auth, hex(signer.publicKey))).toBe(false);
    expect(verifyRevocationAuthorization({ ...input, nonce: 'nonce-2' }, auth, hex(signer.publicKey))).toBe(false);
    expect(verifyRevocationAuthorization({ ...input, passportFingerprint: 'b'.repeat(64) }, auth, hex(signer.publicKey))).toBe(false);
    expect(verifyRevocationAuthorization({ ...input, expiry: new Date(Date.now() + 600_000).toISOString() }, auth, hex(signer.publicKey))).toBe(false);
  });

  test('shape check rejects expired and over-long authorizations', () => {
    const signer = nacl.sign.keyPair();
    const expired = signRevocationAuthorization(
      { ...input, expiry: new Date(Date.now() - 1000).toISOString() },
      signer.secretKey,
    );
    expect(checkRevocationAuthorizationShape(expired, new Date().toISOString())).toMatch(/expired/);
    const tooFar = signRevocationAuthorization(
      { ...input, expiry: new Date(Date.now() + 3600_000).toISOString() },
      signer.secretKey,
    );
    expect(checkRevocationAuthorizationShape(tooFar, new Date().toISOString())).toMatch(/more than 600s/);
    const good = signRevocationAuthorization(input, signer.secretKey);
    expect(checkRevocationAuthorizationShape(good, new Date().toISOString())).toBeNull();
  });
});

describe('P0-4 agent ownership vs authority root', () => {
  test('a mismatched registry owner denies ROOT_OWNER_MISMATCH', () => {
    const c = makeChain();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([c.price, c.research, c.root], {
      rootAgentOwner: '3SomebodyElse00000000000000000000000000000001',
    }), { now: NOW });
    expect(decision.reason).toBe('ROOT_OWNER_MISMATCH');
    expect(decision.decision).toBe('DENY');
    expect(decision.failedOn).toBe(c.root.fingerprint);
  });

  test('a matching registry owner allows', () => {
    const c = makeChain();
    const decision = verifyChain(c.priceAgent, 'READ_DATA', factsFor([c.price, c.research, c.root], {
      rootAgentOwner: ROOT_PRINCIPAL,
    }), { now: NOW });
    expect(decision.reason).toBe('ALLOW');
  });

  test('account address comparison understands the hex and base58check forms', () => {
    const bytes = Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex');
    const hexForm = bytes.toString('hex');
    expect(accountAddressesEqual(hexForm, base58CheckEncode(bytes))).toBe(true);
    expect(accountAddressesEqual(hexForm, base58CheckEncode(bytes, 0x01))).toBe(true);
    const other = Buffer.from('ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100', 'hex');
    expect(accountAddressesEqual(hexForm, base58CheckEncode(other))).toBe(false);
    expect(accountAddressesEqual('3abc', '3def')).toBe(false);
  });
});

describe('P0-5 public verifier endpoint', () => {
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

  function mockClient(owner: string = ROOT_PRINCIPAL, anchors = true) {
    const c = makeChain();
    return {
      client: {
        getAgent: async () => ({ owner, status: 'active' as const }),
        getBadgeFact: async () => ({
          badge: 'JyP9TestBadgeStub',
          status: 'valid' as const,
          issues: [],
        }),
        hasAnchor: async () => anchors,
        getRevocation: async () => null,
        getAccountKeys: async () => [hex(c.human.publicKey)],
        getConsensusStatus: async () => ({
          lastFinalizedBlockHeight: 51701868n,
          lastFinalizedTime: new Date(),
          lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
        }),
      },
      chain: c,
    };
  }

  test('GET returns the health check', async () => {
    const { client } = mockClient();
    const handler = createPublicVerifyHandler(client);
    const res = fakeRes();
    await handler({ method: 'GET' }, res as never);
    expect(res.statusCode).toBe(200);
    expect((res.body as { service: string }).service).toBe('rootline-public-verifier');
    expect((res.body as { network: string }).network).toBe('concordium-testnet');
  });

  test('POST verifies a supplied chain against live-style sources and allows', async () => {
    const { client, chain } = mockClient();
    const handler = createPublicVerifyHandler(client);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { decision: string }).decision).toBe('ALLOW');
  });

  test('POST denies a tampered passport and a missing amount for a purchase', async () => {
    const { client, chain } = mockClient();
    const handler = createPublicVerifyHandler(client);
    const tampered = clone(chain.price);
    tampered.permitted.push('SEARCH_WEB');
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { agent: chain.priceAgent, action: 'READ_DATA', passports: [tampered, chain.research, chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { reason: string }).reason).toBe('FINGERPRINT_MISMATCH');

    const res2 = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { agent: chain.procurementAgent, action: 'MAKE_PURCHASE', passports: [chain.root] },
      },
      res2 as never,
    );
    expect(res2.statusCode).toBe(200);
    expect((res2.body as { reason: string }).reason).toBe('AMOUNT_REQUIRED');
  });

  test('POST denies when the registry owner is not the root principal', async () => {
    const { client, chain } = mockClient('3DifferentOwner00000000000000000000000000000001');
    const handler = createPublicVerifyHandler(client);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: { agent: chain.priceAgent, action: 'READ_DATA', passports: [chain.price, chain.research, chain.root] },
      },
      res as never,
    );
    expect(res.statusCode).toBe(200);
    expect((res.body as { reason: string }).reason).toBe('ROOT_OWNER_MISMATCH');
  });

  test('POST with a malformed body returns 400, and a dead registry returns 502', async () => {
    const { client, chain } = mockClient();
    const handler = createPublicVerifyHandler(client);
    const bad = fakeRes();
    await handler({ method: 'POST', body: { action: 'READ_DATA' } }, bad as never);
    expect(bad.statusCode).toBe(400);
    expect((bad.body as { error: string }).error).toBe('INVALID_INPUT');

    const deadHandler = createPublicVerifyHandler({
      getAgent: async () => {
        throw new Error('node unreachable');
      },
      getBadgeFact: async () => {
        throw new Error('node unreachable');
      },
      hasAnchor: async () => true,
      getRevocation: async () => null,
      getAccountKeys: async () => [],
      getConsensusStatus: async () => {
        throw new Error('node unreachable');
      },
    });
    const down = fakeRes();
    await deadHandler(
      {
        method: 'POST',
        body: { agent: chain.priceAgent, action: 'READ_DATA', passports: [chain.price, chain.research, chain.root] },
      },
      down as never,
    );
    expect(down.statusCode).toBe(502);
    expect((down.body as { error: string }).error).toBe('REGISTRY_UNAVAILABLE');
  });

  test('a passport chain longer than 4 answers 400 and never verifies', async () => {
    const { client, chain } = mockClient();
    const handler = createPublicVerifyHandler(client);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [chain.price, chain.price, chain.research, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_INPUT');
  });

  test('an action name longer than 64 characters answers 400', async () => {
    const { client, chain } = mockClient();
    const handler = createPublicVerifyHandler(client);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'A'.repeat(65),
          passports: [chain.price, chain.research, chain.root],
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(400);
    expect((res.body as { error: string }).error).toBe('INVALID_INPUT');
  });

  test('a body over 256KB answers 413', async () => {
    const { client, chain } = mockClient();
    const handler = createPublicVerifyHandler(client);
    const res = fakeRes();
    await handler(
      {
        method: 'POST',
        body: {
          agent: chain.priceAgent,
          action: 'READ_DATA',
          passports: [chain.price, chain.research, chain.root],
          padding: 'x'.repeat(300 * 1024),
        },
      },
      res as never,
    );
    expect(res.statusCode).toBe(413);
    expect((res.body as { error: string }).error).toBe('REQUEST_TOO_LARGE');
  });
});
