/**
 * Tests for src/registry/client.ts.
 *
 * The pure tests (token ids, badges, parameter encoding, AgentView
 * parsing, anchor payloads) run offline. The golden vectors come from
 * the live network: the badge values are real testnet badges, and the
 * setAgentURI parameter hex is exactly what the hosted MCP returned
 * for token 0 on 2026-12-03.
 *
 * The live tests at the bottom use HTTP GET fallbacks only (indexer,
 * wallet proxy). They prove the read path works from this VM.
 */
import { describe, expect, it, vi, afterEach } from 'vitest';
import nacl from 'tweetnacl';
import { issuePassport } from '../src/passport/issue.js';
import {
  RegistryClient,
  anchorPayload,
  decodeTokenAddress,
  encodeRegisterParam,
  encodeRevokeParam,
  encodeSetAgentUriParam,
  encodeSetMetadataParam,
  encodeTokenAddress,
  parseAgentView,
  parseOptionalAddress,
  revocationPayload,
  tokenAddressString,
  tokenIdFromHex,
  tokenIdToHex,
  tokenIdWire,
} from '../src/registry/client.js';
import type { Passport } from '../src/passport/types.js';

describe('token ids', () => {
  it('renders the 8 little-endian bytes as 16 hex characters', () => {
    expect(tokenIdToHex(0)).toBe('0000000000000000');
    expect(tokenIdToHex(1)).toBe('0100000000000000');
    expect(tokenIdToHex(3)).toBe('0300000000000000');
    expect(tokenIdToHex(10)).toBe('0a00000000000000');
    expect(tokenIdToHex(1380)).toBe('6405000000000000');
  });

  it('round trips through the hex form', () => {
    for (const id of [0n, 1n, 3n, 10n, 1380n, 0xffffffffffffffffn]) {
      expect(tokenIdFromHex(tokenIdToHex(id))).toBe(id);
    }
  });

  it('rejects bad hex', () => {
    expect(() => tokenIdFromHex('0000000000000003x')).toThrow();
    expect(() => tokenIdFromHex('03')).toThrow();
  });

  it('wire form is 0x08 plus the 8 little-endian bytes', () => {
    expect(tokenIdWire(10).toString('hex')).toBe('080a00000000000000');
    expect(tokenIdWire(0).toString('hex')).toBe('080000000000000000');
  });
});

describe('badges', () => {
  it('encodes the live testnet badges for tokens 0 and 1', () => {
    expect(encodeTokenAddress(12802, 0, 0)).toBe('JyP9TtQC3HCNrTYR3sc2T');
    expect(encodeTokenAddress(12802, 0, 1)).toBe('JyP9TuVfyJhJganGq2W8d');
  });

  it('decodes badges back to contract, subindex and token id', () => {
    expect(decodeTokenAddress('JyP9TtQC3HCNrTYR3sc2T')).toEqual({
      contractIndex: 12802n,
      subindex: 0n,
      tokenId: 0n,
    });
    expect(decodeTokenAddress('JyP9TuVfyJhJganGq2W8d')).toEqual({
      contractIndex: 12802n,
      subindex: 0n,
      tokenId: 1n,
    });
  });

  it('rejects a badge with a bad checksum', () => {
    expect(() => decodeTokenAddress('JyP9TtQC3HCNrTYR3sc2U')).toThrow();
  });

  it('builds the full token address string', () => {
    expect(tokenAddressString(12802, 0, 0)).toBe(
      'ccd:4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796/cis-2:JyP9TtQC3HCNrTYR3sc2T',
    );
  });
});

describe('optional address parsing (getAgentWallet)', () => {
  it('encodes the raw account bytes as the base58 address', () => {
    // The facilitator account: registry bytes to the address every
    // other surface shows. Returning hex here broke authorisation
    // signing live on 2026-12-07.
    const bytes = Buffer.concat([
      Buffer.from([0x01]),
      Buffer.from(
        '3db94225dc72eac247b2dc7c34d11ba7949314e6224189620cb75b4d6ca66224',
        'hex',
      ),
    ]);
    expect(parseOptionalAddress(bytes)).toBe(
      '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2',
    );
  });

  it('returns undefined for the None tag', () => {
    expect(parseOptionalAddress(Buffer.from([0x00]))).toBeUndefined();
  });
});

describe('parameter encoding', () => {
  const CARD_URL = 'https://example.com/card.json';
  const CARD_HASH = 'e1299b4e1de23375342f4d2de6d19858d5d02217b4a87a526aa06deb539fc1fc';

  it('setAgentURI matches the hosted MCP payload byte for byte', () => {
    expect(encodeSetAgentUriParam(0, CARD_URL, CARD_HASH).toString('hex')).toBe(
      '080000000000000000011d00000068747470733a2f2f6578616d706c652e636f6d2f636172642e6a736f6e01e1299b4e1de23375342f4d2de6d19858d5d02217b4a87a526aa06deb539fc1fc',
    );
  });

  it('register encodes uri, hash, absent reference and zero entries', () => {
    expect(encodeRegisterParam({ agentUri: CARD_URL, metadataHash: CARD_HASH }).toString('hex')).toBe(
      '01' +
        '1d000000' +
        '68747470733a2f2f6578616d706c652e636f6d2f636172642e6a736f6e' +
        '01' +
        CARD_HASH +
        '00' +
        '00000000',
    );
  });

  it('register with nothing set is all absent plus a zero count', () => {
    // Three absent optionals (uri, hash, external reference) plus a u32
    // zero metadata count: 7 bytes.
    expect(encodeRegisterParam({}).toString('hex')).toBe('00000000000000');
  });

  it('register folds role and fingerprint into initial metadata', () => {
    // The anyone live run bypass: setMetadata fails in the Browser
    // Wallet extension, register works, so the metadata rides inside
    // the registration. Proven on testnet token 2090, read back with
    // the getMetadata view. These are the exact bytes the page encoder
    // produces for the same entries.
    const fingerprint = 'ab'.repeat(32);
    expect(
      encodeRegisterParam({
        initialMetadata: [
          { key: 'rootline-role', value: Buffer.from('procurement', 'utf8') },
          {
            key: 'rootline-passport-fingerprint',
            value: Buffer.from(fingerprint, 'utf8'),
          },
        ],
      }).toString('hex'),
    ).toBe(
      '000000' +
        '02000000' +
        '0d000000' + Buffer.from('rootline-role', 'utf8').toString('hex') +
        '0b000000' + Buffer.from('procurement', 'utf8').toString('hex') +
        '1d000000' + Buffer.from('rootline-passport-fingerprint', 'utf8').toString('hex') +
        '40000000' + Buffer.from(fingerprint, 'utf8').toString('hex'),
    );
  });

  it('revoke encodes the token id and an optional reason', () => {
    expect(encodeRevokeParam(3, 'rogue subagent').toString('hex')).toBe(
      '080300000000000000' + '01' + '0e000000' + Buffer.from('rogue subagent', 'utf8').toString('hex'),
    );
    expect(encodeRevokeParam(3).toString('hex')).toBe('08030000000000000000');
  });

  it('setMetadata encodes token, key and value', () => {
    const value = Buffer.from('hello', 'utf8');
    expect(encodeSetMetadataParam(2, 'rootline', value).toString('hex')).toBe(
      '080200000000000000' +
        '08000000' +
        Buffer.from('rootline', 'utf8').toString('hex') +
        '05000000' +
        value.toString('hex'),
    );
  });
});

describe('AgentView parsing', () => {
  it('parses a full active view', () => {
    const owner = Buffer.alloc(32, 0xaa);
    const wallet = Buffer.alloc(32, 0xbb);
    const hash = Buffer.from(
      'e1299b4e1de23375342f4d2de6d19858d5d02217b4a87a526aa06deb539fc1fc',
      'hex',
    );
    const url = Buffer.from('https://example.com/card.json', 'utf8');
    const urlLength = Buffer.alloc(4);
    urlLength.writeUInt32LE(url.length);
    const registeredAt = Buffer.alloc(8);
    registeredAt.writeBigUInt64LE(1777380000000n);
    const bytes = Buffer.concat([
      Buffer.from([0x08]),
      Buffer.alloc(8), // token 0
      owner,
      Buffer.from([0x01]),
      urlLength,
      url,
      Buffer.from([0x01]),
      hash,
      Buffer.from([0x00]), // no external reference
      Buffer.from([0x01]),
      wallet,
      Buffer.from([0x00]), // active
      registeredAt,
      Buffer.from([0x00]), // no revoked at
      Buffer.from([0x00]), // no reason
    ]);
    const agent = parseAgentView(bytes);
    expect(agent.token.tokenId).toBe('0000000000000000');
    expect(agent.owner).toBe('aa'.repeat(32));
    expect(agent.status).toBe('active');
    expect(agent.cardUrl).toBe('https://example.com/card.json');
    expect(agent.cardHash).toBe(
      'e1299b4e1de23375342f4d2de6d19858d5d02217b4a87a526aa06deb539fc1fc',
    );
  });

  it('parses a revoked view with absent optionals', () => {
    const bytes = Buffer.concat([
      Buffer.from([0x08]),
      Buffer.from([0x03, 0, 0, 0, 0, 0, 0, 0]), // token 3
      Buffer.alloc(32, 0xcc),
      Buffer.from([0x00]), // no uri
      Buffer.from([0x00]), // no hash
      Buffer.from([0x00]), // no external reference
      Buffer.from([0x00]), // no wallet
      Buffer.from([0x01]), // revoked
      Buffer.alloc(8),
      Buffer.from([0x00]),
      Buffer.from([0x00]),
    ]);
    const agent = parseAgentView(bytes);
    expect(agent.token.tokenId).toBe('0300000000000000');
    expect(agent.status).toBe('revoked');
    expect(agent.cardUrl).toBeUndefined();
    expect(agent.cardHash).toBeUndefined();
  });
});

describe('anchor payloads', () => {
  // A real issued passport, so the stored fingerprint is the fingerprint
  // of the body (the anchor recomputes it from the body, never trusting
  // a stored field).
  const keys = nacl.sign.keyPair();
  const passport = issuePassport(
    {
      agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: '0300000000000000' },
      agentPublicKey: Buffer.from(keys.publicKey).toString('hex'),
      parent: null,
      rootPrincipal: '3Jx9Kq4vW8mR2tY7pL5nB1cD6fH3jK8sA4vX2zQ9wE7rT',
      grantedBy: { kind: 'human', account: '3Jx9Kq4vW8mR2tY7pL5nB1cD6fH3jK8sA4vX2zQ9wE7rT' },
      permitted: ['READ_DATA'],
      prohibited: [],
      expiry: '2026-12-09T23:59:00Z',
      issuedAt: '2026-12-03T10:00:00Z',
    },
    keys.secretKey,
  );

  it('anchor payload is small JSON carrying id and fingerprint', () => {
    const payload = anchorPayload(passport);
    expect(payload.length).toBeLessThanOrEqual(256);
    const parsed = JSON.parse(payload.toString('utf8')) as Record<string, string>;
    expect(parsed.type).toBe('rootline/passport/1');
    expect(parsed.passportId).toBe(passport.passportId);
    expect(parsed.passportFingerprint).toBe(passport.fingerprint);
  });

  it('revocation payload is small JSON carrying the record', () => {
    const payload = revocationPayload({
      type: 'rootline/revoke/1',
      passportFingerprint: 'd7'.repeat(32),
      revokedBy: '3Jx9Kq4vW8mR2tY7pL5nB1cD6fH3jK8sA4vX2zQ9wE7rT',
      revokedAt: '2026-12-03T12:00:00Z',
      reason: 'rogue subagent',
    });
    expect(payload.length).toBeLessThanOrEqual(256);
    const parsed = JSON.parse(payload.toString('utf8')) as Record<string, string>;
    expect(parsed.type).toBe('rootline/revoke/1');
    expect(parsed.reason).toBe('rogue subagent');
    // The on chain record carries no revokedAt: the anchor block time
    // is the revocation time.
    expect(parsed.revokedAt).toBeUndefined();
  });

  it('revocation payload fits 256 bytes for the live experiment record', () => {
    const payload = revocationPayload({
      type: 'rootline/revoke/1',
      passportFingerprint:
        '8c060ba2ba6ded330868ce182c8987be8c65adf125ae9d285069cca126bcb942',
      revokedBy: '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8',
      revokedAt: '2026-12-05T16:00:00.000Z',
      reason: 'Revocation experiment: disposable branch',
    });
    expect(payload.length).toBe(234);
    const parsed = JSON.parse(payload.toString('utf8')) as Record<string, string>;
    expect(parsed.type).toBe('rootline/revoke/1');
    expect(parsed.passportFingerprint).toBe(
      '8c060ba2ba6ded330868ce182c8987be8c65adf125ae9d285069cca126bcb942',
    );
    expect(parsed.revokedBy).toBe('2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8');
    expect(parsed.reason).toBe('Revocation experiment: disposable branch');
    expect(parsed.revokedAt).toBeUndefined();
  });

  it('a 62 character reason fits exactly at 256 bytes; 63 does not', () => {
    const base = {
      type: 'rootline/revoke/1' as const,
      passportFingerprint: 'd7'.repeat(32),
      revokedBy: '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8',
      revokedAt: '2026-12-03T12:00:00Z',
    };
    expect(revocationPayload({ ...base, reason: 'r'.repeat(62) }).length).toBe(256);
    expect(() => revocationPayload({ ...base, reason: 'r'.repeat(63) })).toThrow(
      'exceeds 256',
    );
  });
});

describe('anchor scan (wallet proxy, stubbed fetch)', () => {
  // The proxy lists registeredData as a hex string of the UTF-8
  // payload JSON, so the scan must decode it before matching: the
  // fingerprint hex never appears literally in the listed details.
  const FINGERPRINT = 'ab'.repeat(32);
  const OTHER_FINGERPRINT = 'cd'.repeat(32);
  const SENDER = '3TestSenderAddressxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';

  function proxyPage(transactions: unknown[]) {
    return { count: transactions.length, transactions };
  }

  function registerDataTx(hash: string, payloadJson: Record<string, unknown>) {
    return {
      transactionHash: hash,
      details: {
        type: 'registerData',
        description: 'Register data on the chain',
        events: ['Data registered on the chain.'],
        outcome: 'success',
        registeredData: Buffer.from(JSON.stringify(payloadJson), 'utf8').toString('hex'),
      },
    };
  }

  function stubFetch(page: unknown) {
    vi.stubGlobal(
      'fetch',
      async () => ({ ok: true, json: async () => page }) as never,
    );
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('finds an anchor whose payload is listed as hex', async () => {
    stubFetch(
      proxyPage([
        registerDataTx('a1'.repeat(32), {
          type: 'rootline/passport/1',
          passportId: 'rl_abababababababab',
          passportFingerprint: FINGERPRINT,
        }),
      ]),
    );
    const client = new RegistryClient();
    expect(await client.hasAnchor(FINGERPRINT, SENDER)).toBe(true);
  });

  it('does not count a transfer that merely mentions the fingerprint', async () => {
    stubFetch(
      proxyPage([
        {
          transactionHash: 'b2'.repeat(32),
          details: { type: 'transfer', description: `sent ${FINGERPRINT}`, outcome: 'success' },
        },
      ]),
    );
    const client = new RegistryClient();
    expect(await client.hasAnchor(FINGERPRINT, SENDER)).toBe(false);
  });

  it('does not count an anchor for a different fingerprint', async () => {
    stubFetch(
      proxyPage([
        registerDataTx('c3'.repeat(32), {
          type: 'rootline/passport/1',
          passportId: 'rl_cdcdcdcdcdcdcdcd',
          passportFingerprint: OTHER_FINGERPRINT,
        }),
      ]),
    );
    const client = new RegistryClient();
    expect(await client.hasAnchor(FINGERPRINT, SENDER)).toBe(false);
  });

  it('returns the revocation record from a revoke payload, and null for an anchor payload', async () => {
    stubFetch(
      proxyPage([
        registerDataTx('d4'.repeat(32), {
          type: 'rootline/revoke/1',
          passportFingerprint: FINGERPRINT,
          revokedBy: '3TestRevoker',
          reason: 'rogue',
        }),
      ]),
    );
    const client = new RegistryClient();
    // The on chain record carries no revokedAt: the anchor block time
    // is the revocation time, so a missing field reads as ''.
    expect(await client.getRevocation(FINGERPRINT, SENDER)).toEqual({
      type: 'rootline/revoke/1',
      passportFingerprint: FINGERPRINT,
      revokedBy: '3TestRevoker',
      revokedAt: '',
      reason: 'rogue',
    });

    // A record that still carries revokedAt (pre-fix shape) parses too.
    stubFetch(
      proxyPage([
        registerDataTx('d6'.repeat(32), {
          type: 'rootline/revoke/1',
          passportFingerprint: FINGERPRINT,
          revokedBy: '3TestRevoker',
          revokedAt: '2026-12-04T10:00:00Z',
          reason: 'rogue',
        }),
      ]),
    );
    expect(await client.getRevocation(FINGERPRINT, SENDER)).toEqual({
      type: 'rootline/revoke/1',
      passportFingerprint: FINGERPRINT,
      revokedBy: '3TestRevoker',
      revokedAt: '2026-12-04T10:00:00Z',
      reason: 'rogue',
    });

    stubFetch(
      proxyPage([
        registerDataTx('e5'.repeat(32), {
          type: 'rootline/passport/1',
          passportId: 'rl_abababababababab',
          passportFingerprint: FINGERPRINT,
        }),
      ]),
    );
    expect(await client.getRevocation(FINGERPRINT, SENDER)).toBeNull();
  });
});

describe('badge check classification (stubbed fetch)', () => {
  // Response shapes copied from the live MCP badge check on 2026-12-05:
  // token 1703 valid, token 1780 no card, token 182 revoked with a card.
  function badgePage(overrides: Record<string, unknown>) {
    return {
      token_id: 1703,
      token_address: 'JyP9X3D6timub2z8EBXhg',
      agent_uri: 'https://isaiah-54.github.io/rootline-/agent-cards/1703.json',
      http_status: 200,
      card_sha256: '1e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a',
      on_chain: {
        owner_account: '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8',
        status: 'Active',
        agent_uri: 'https://isaiah-54.github.io/rootline-/agent-cards/1703.json',
        metadata_hash_hex: '1e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a',
      },
      checks: { on_chain_agent_found: true, status_active: true, has_agent_uri: true },
      badge_valid: true,
      issues: [],
      network: 'testnet',
      ...overrides,
    };
  }

  function stubFetch(page: unknown, ok = true, status = 200) {
    vi.stubGlobal(
      'fetch',
      async () => ({ ok, status, json: async () => page }) as never,
    );
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('derives the real badge for token 1703 and reports valid', async () => {
    stubFetch(badgePage({}));
    const client = new RegistryClient();
    const fact = await client.getBadgeFact({
      registryContract: { index: 12802, subindex: 0 },
      tokenId: 'a706000000000000',
    });
    expect(fact.badge).toBe('JyP9X3D6timub2z8EBXhg');
    expect(fact.status).toBe('valid');
    expect(fact.issues).toEqual([]);
  });

  it('reports none when the agent has no card (token 1780)', async () => {
    stubFetch(
      badgePage({
        token_id: 1780,
        token_address: 'JyP9YVVBciBNUeHJ1d21z',
        agent_uri: null,
        http_status: null,
        card_sha256: null,
        on_chain: {
          owner_account: '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8',
          status: 'Active',
          agent_uri: null,
          metadata_hash_hex: null,
        },
        checks: { on_chain_agent_found: true, status_active: true, has_agent_uri: false },
        badge_valid: false,
        issues: [
          {
            severity: 'error',
            field: 'agent_uri',
            message: 'no agent_uri set on chain \u2014 the agent has no card to check',
            expected: 'an https URL to the agent card',
          },
        ],
      }),
    );
    const client = new RegistryClient();
    const fact = await client.getBadgeFact({
      registryContract: { index: 12802, subindex: 0 },
      tokenId: 'f406000000000000',
    });
    expect(fact.badge).toBe('JyP9YVVBciBNUeHJ1d21z');
    expect(fact.status).toBe('none');
  });

  it('reports invalid with the MCP issues when a carded agent fails (token 182)', async () => {
    stubFetch(
      badgePage({
        token_id: 182,
        token_address: 'JyP9XKbqZyyHsAne9GgbT',
        agent_uri: 'https://registry.modern-miracle.com/agents/b600000000000000/card/v1',
        on_chain: {
          owner_account: '3TestOwnerAddressxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
          status: 'Revoked',
          agent_uri: 'https://registry.modern-miracle.com/agents/b600000000000000/card/v1',
          metadata_hash_hex: null,
        },
        checks: { on_chain_agent_found: true, status_active: false, has_agent_uri: true },
        badge_valid: false,
        issues: [{ severity: 'error', field: 'status', message: 'agent is not Active on chain' }],
      }),
    );
    const client = new RegistryClient();
    const fact = await client.getBadgeFact({
      registryContract: { index: 12802, subindex: 0 },
      tokenId: 'b600000000000000',
    });
    expect(fact.badge).toBe('JyP9XKbqZyyHsAne9GgbT');
    expect(fact.status).toBe('invalid');
    expect(fact.issues).toEqual(['status: agent is not Active on chain']);
  });

  it('throws when the MCP cannot be reached, so the caller fails closed', async () => {
    stubFetch({ error: 'bad_request' }, false, 500);
    const client = new RegistryClient();
    await expect(
      client.getBadgeFact({
        registryContract: { index: 12802, subindex: 0 },
        tokenId: 'a706000000000000',
      }),
    ).rejects.toThrow('HTTP 500');
  });
});

describe('live HTTP reads (testnet, GET only)', () => {
  const client = new RegistryClient();
  const TIPPING_ACCOUNT = '3dt3UMPzRASZndjmKpSWgCP2HhmoxZrgs8FDPtZjNHZzj13hhB';

  it('reads agent token 0 through the indexer fallback', async () => {
    const agent = await client.getAgentById('0000000000000000');
    expect(agent.owner).toBe(TIPPING_ACCOUNT);
    expect(agent.status).toBe('active');
    expect(agent.cardUrl).toBe(
      'https://tippingservice.co.uk/agents/quiet_ledger_63/.well-known/agent-card.json',
    );
    expect(agent.cardHash).toBe(
      'e1299b4e1de23375342f4d2de6d19858d5d02217b4a87a526aa06deb539fc1fc',
    );
    expect(agent.badge).toBe('JyP9TtQC3HCNrTYR3sc2T');
  }, 30000);

  it('lists the tokens owned by an account', async () => {
    const ids = await client.getAgentTokenIds(TIPPING_ACCOUNT);
    expect(ids).toContain('0000000000000000');
    expect(ids.length).toBeGreaterThanOrEqual(30);
  }, 30000);

  it('reads balance and nonce through the wallet proxy fallback', async () => {
    const facts = await client.getAccountFacts(TIPPING_ACCOUNT);
    expect(facts.balanceMicroCcd).toBeGreaterThan(0n);
    expect(facts.nonce).toBeGreaterThan(0n);
  }, 30000);

  it('reads consensus status', async () => {
    const status = await client.getConsensusStatus();
    expect(status.lastFinalizedBlockHeight).toBeGreaterThan(0n);
  }, 30000);
});
