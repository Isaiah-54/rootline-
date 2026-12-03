/**
 * Step 6 revocation path tests (review #3, 8.8/10): the Rogue Subagent
 * Test runs the production revocation path, not a direct insert into a
 * revocation map. The human signs a revocation authorisation, the
 * verifier checks the signature, the nonce and the expiry, and only
 * then anchors the record. Tampered, replayed and expired
 * authorisations are all refused, and the full path ends in
 * REVOKED_ANCESTOR for both descendants.
 */
import { describe, expect, test } from 'vitest';
import nacl from 'tweetnacl';
import { issuePassport } from '../src/passport/issue.js';
import { verifyChain, type ChainFacts } from '../src/engine/verify.js';
import {
  signRevocationAuthorization,
  REVOCATION_AUTH_MAX_TTL_SEC,
} from '../src/verifier/revoke-auth.js';
import {
  revokeDelegationCore,
  type RevocationRegistryClient,
} from '../src/verifier/revoke.js';
import { runRogueSubagentTest } from '../src/demo/rogue-subagent.js';
import type { Passport, RevocationRecord, TokenAddress } from '../src/passport/types.js';

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const ROOT_PRINCIPAL = '3Jx9Kq4vW8mR2tY7pL5nB1cD6fH3jK8sA4vX2zQ9wE7rT';
const CONTRACT = { index: 12802, subindex: 0 };

interface TestChain {
  keys: { human: nacl.SignKeyPair; procurement: nacl.SignKeyPair; research: nacl.SignKeyPair; price: nacl.SignKeyPair };
  root: Passport;
  research: Passport;
  price: Passport;
  all: Passport[];
  revocations: Map<string, { revokedBy: string; revokedAt: string }>;
  client: RevocationRegistryClient;
  usedRevocationNonces: Set<string>;
}

function makeTestChain(): TestChain {
  const keys = {
    human: nacl.sign.keyPair(),
    procurement: nacl.sign.keyPair(),
    research: nacl.sign.keyPair(),
    price: nacl.sign.keyPair(),
  };
  const issuedAt = new Date().toISOString();
  const expiry = new Date(Date.now() + 6 * 24 * 3600 * 1000).toISOString();
  const root = issuePassport(
    {
      agent: { registryContract: CONTRACT, tokenId: '0100000000000000' },
      agentPublicKey: hex(keys.procurement.publicKey),
      parent: null,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: [],
      expiry,
      issuedAt,
    },
    keys.human.secretKey,
  );
  const research = issuePassport(
    {
      agent: { registryContract: CONTRACT, tokenId: '0200000000000000' },
      agentPublicKey: hex(keys.research.publicKey),
      parent: root,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'agent', tokenId: '0100000000000000' },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
      prohibited: [],
      expiry,
      issuedAt,
    },
    keys.procurement.secretKey,
  );
  const price = issuePassport(
    {
      agent: { registryContract: CONTRACT, tokenId: '0300000000000000' },
      agentPublicKey: hex(keys.price.publicKey),
      parent: research,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'agent', tokenId: '0200000000000000' },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      expiry,
      issuedAt,
      constraints: { maxSpendCcd: 0 },
    },
    keys.research.secretKey,
  );
  const all = [root, research, price];
  const revocations = new Map<string, { revokedBy: string; revokedAt: string }>();
  const client: RevocationRegistryClient = {
    getAccountKeys: async () => [hex(keys.human.publicKey)],
    anchorRevocation: async (record: RevocationRecord) => {
      revocations.set(record.passportFingerprint, {
        revokedBy: record.revokedBy,
        revokedAt: record.revokedAt,
      });
      return `mock_tx_revoke_${record.passportFingerprint.slice(0, 16)}`;
    },
  };
  return { keys, root, research, price, all, revocations, client, usedRevocationNonces: new Set<string>() };
}

function factsFor(chain: TestChain, leaf: Passport): ChainFacts {
  const ordered: Passport[] = [leaf];
  let current = leaf;
  while (current.parentPassportHash !== null) {
    const parent = chain.all.find((p) => p.fingerprint === current.parentPassportHash);
    if (!parent) break;
    ordered.push(parent);
    current = parent;
  }
  return {
    chain: ordered,
    anchors: new Map(ordered.map((p) => [p.fingerprint, true])),
    revocations: new Map(chain.revocations),
    registryStatus: new Map(ordered.map((p) => [p.agent.tokenId, 'active' as const])),
    rootAccountKeys: [hex(chain.keys.human.publicKey)],
    revocationDataAsOf: new Date().toISOString(),
  };
}

function signAuth(
  chain: TestChain,
  overrides?: { reason?: string; nonce?: string; expiry?: string; key?: Uint8Array },
) {
  const reason = overrides?.reason ?? 'Rogue subagent test revocation';
  const nonce = overrides?.nonce ?? Buffer.from(nacl.randomBytes(16)).toString('hex');
  const expiry =
    overrides?.expiry ?? new Date(Date.now() + 300 * 1000).toISOString();
  return {
    input: { passportFingerprint: chain.root.fingerprint, reason, nonce, expiry },
    authorization: signRevocationAuthorization(
      { passportFingerprint: chain.root.fingerprint, reason, nonce, expiry },
      overrides?.key ?? chain.keys.human.secretKey,
    ),
  };
}

describe('Step 6 production revocation path', () => {
  test('the full path anchors and both descendants fail with REVOKED_ANCESTOR', async () => {
    const chain = makeTestChain();
    const { input, authorization } = signAuth(chain);
    const result = await revokeDelegationCore(
      {
        client: chain.client,
        passports: {
          get: (fp: string) => chain.all.find((p) => p.fingerprint === fp),
          all: () => [...chain.all],
        },
        usedRevocationNonces: chain.usedRevocationNonces,
      },
      {
        passportFingerprint: chain.root.fingerprint,
        reason: input.reason,
        revoker: ROOT_PRINCIPAL,
        authorization,
      },
    );
    expect('error' in result).toBe(false);
    if ('error' in result) return;
    expect(result.transactionHash).toMatch(/^mock_tx_revoke_/);
    expect(result.affectedDescendants.map((d) => d.agentTokenId)).toEqual([
      '0200000000000000',
      '0300000000000000',
    ]);
    const researchAfter = verifyChain(
      chain.research.agent as TokenAddress,
      'READ_DATA',
      factsFor(chain, chain.research),
    );
    const priceAfter = verifyChain(
      chain.price.agent as TokenAddress,
      'READ_DATA',
      factsFor(chain, chain.price),
    );
    expect(researchAfter.reason).toBe('REVOKED_ANCESTOR');
    expect(priceAfter.reason).toBe('REVOKED_ANCESTOR');
  });

  test('a tampered authorisation (signed for a different reason) is refused INVALID_AUTHORIZATION', async () => {
    const chain = makeTestChain();
    const { authorization } = signAuth(chain, { reason: 'One reason' });
    const result = await revokeDelegationCore(
      {
        client: chain.client,
        passports: {
          get: (fp: string) => chain.all.find((p) => p.fingerprint === fp),
          all: () => [...chain.all],
        },
        usedRevocationNonces: chain.usedRevocationNonces,
      },
      {
        passportFingerprint: chain.root.fingerprint,
        reason: 'A different reason',
        revoker: ROOT_PRINCIPAL,
        authorization,
      },
    );
    expect(result).toMatchObject({ error: 'INVALID_AUTHORIZATION' });
    expect(chain.revocations.size).toBe(0);
  });

  test('a reused nonce is refused REPLAYED_AUTHORIZATION and anchors nothing the second time', async () => {
    const chain = makeTestChain();
    const { input, authorization } = signAuth(chain, { nonce: 'fixed-nonce-for-replay-test' });
    const deps = {
      client: chain.client,
      passports: {
        get: (fp: string) => chain.all.find((p) => p.fingerprint === fp),
        all: () => [...chain.all],
      },
      usedRevocationNonces: chain.usedRevocationNonces,
    };
    const first = await revokeDelegationCore(deps, {
      passportFingerprint: chain.root.fingerprint,
      reason: input.reason,
      revoker: ROOT_PRINCIPAL,
      authorization,
    });
    expect('error' in first).toBe(false);
    const second = await revokeDelegationCore(deps, {
      passportFingerprint: chain.root.fingerprint,
      reason: input.reason,
      revoker: ROOT_PRINCIPAL,
      authorization,
    });
    expect(second).toMatchObject({ error: 'REPLAYED_AUTHORIZATION' });
    expect(chain.revocations.size).toBe(1);
  });

  test('an expired authorisation is refused INVALID_AUTHORIZATION', async () => {
    const chain = makeTestChain();
    const { input, authorization } = signAuth(chain, {
      expiry: new Date(Date.now() - 1000).toISOString(),
    });
    const result = await revokeDelegationCore(
      {
        client: chain.client,
        passports: {
          get: (fp: string) => chain.all.find((p) => p.fingerprint === fp),
          all: () => [...chain.all],
        },
        usedRevocationNonces: chain.usedRevocationNonces,
      },
      {
        passportFingerprint: chain.root.fingerprint,
        reason: input.reason,
        revoker: ROOT_PRINCIPAL,
        authorization,
      },
    );
    expect(result).toMatchObject({ error: 'INVALID_AUTHORIZATION' });
    expect(chain.revocations.size).toBe(0);
  });

  test('an authorisation signed by the wrong key is refused INVALID_AUTHORIZATION', async () => {
    const chain = makeTestChain();
    const other = nacl.sign.keyPair();
    const { input, authorization } = signAuth(chain, { key: other.secretKey });
    const result = await revokeDelegationCore(
      {
        client: chain.client,
        passports: {
          get: (fp: string) => chain.all.find((p) => p.fingerprint === fp),
          all: () => [...chain.all],
        },
        usedRevocationNonces: chain.usedRevocationNonces,
      },
      {
        passportFingerprint: chain.root.fingerprint,
        reason: input.reason,
        revoker: ROOT_PRINCIPAL,
        authorization,
      },
    );
    expect(result).toMatchObject({ error: 'INVALID_AUTHORIZATION' });
    expect(chain.revocations.size).toBe(0);
  });

  test('the authorisation expiry window is bounded by the 600 second TTL', () => {
    expect(REVOCATION_AUTH_MAX_TTL_SEC).toBe(600);
  });
});

describe('Rogue Subagent Test Step 5 and Step 6 wording and path', () => {
  test('Step 5 is honest: the mock run authorises the read, the live x402 demo shows the settlement', async () => {
    const captured: string[] = [];
    const originalLog = console.log;
    console.log = (...args: unknown[]) => {
      captured.push(args.map((arg) => String(arg)).join(' '));
    };
    try {
      await runRogueSubagentTest();
    } finally {
      console.log = originalLog;
    }
    const output = captured.join('\n');
    expect(output).toContain('The verifier authorises the read only request');
    expect(output).toContain('The separate live x402 demonstration shows the 1 test CCD payment settlement');
    expect(output).toContain('Mock settlement in mock mode, no chain');
    // The old misleading expected line must be gone from Step 5.
    expect(output).not.toContain('Merchant issues a 402 for 1 test CCD and the x402 payment completes.');
  });

  test('Step 6 runs the signed authorisation path and anchors, then both descendants fail', async () => {
    const captured: string[] = [];
    const originalLog = console.log;
    console.log = (...args: unknown[]) => {
      captured.push(args.map((arg) => String(arg)).join(' '));
    };
    try {
      await runRogueSubagentTest();
    } finally {
      console.log = originalLog;
    }
    const output = captured.join('\n');
    expect(output).toContain('Human signs a revocation authorisation');
    expect(output).toContain('signature verifies against the human account key');
    expect(output).toContain('nonce is fresh');
    expect(output).toContain('expiry is within the 600 second authorisation window');
    expect(output).toContain('Revocation anchored: mock_tx_revoke_');
    expect(output).toContain('REVOKED_ANCESTOR');
  });

  test('the evidence section lists expected vs actual codes with the mock source', async () => {
    const captured: string[] = [];
    const originalLog = console.log;
    console.log = (...args: unknown[]) => {
      captured.push(args.map((arg) => String(arg)).join(' '));
    };
    try {
      await runRogueSubagentTest();
    } finally {
      console.log = originalLog;
    }
    const output = captured.join('\n');
    expect(output).toContain('Evidence: expected vs actual reason codes');
    expect(output).toContain('Step 3: expected PERMISSION_EXCEEDS_PARENT, actual PERMISSION_EXCEEDS_PARENT');
    expect(output).toContain('Step 4: expected ACTION_NOT_PERMITTED, actual ACTION_NOT_PERMITTED');
    expect(output).toContain('Step 6: expected REVOKED_ANCESTOR, actual REVOKED_ANCESTOR / REVOKED_ANCESTOR');
    expect(output).toContain('mock run, in memory registry, no live chain');
    expect(output).toContain('tx cf07bc90');
  });
});
