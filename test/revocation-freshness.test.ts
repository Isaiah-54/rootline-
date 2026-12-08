/**
 * Revocation freshness (item 3) tests. No live chain, no network:
 * the finalized-block snapshot is a fixed stub, and the engine is
 * exercised with real chains built by test/helpers.ts.
 *
 * The hole being closed: the public verifier used to set
 * revocationDataAsOf from its own clock and pass the same clock as
 * `now`, so the engine's 600s window could never fire. With a
 * finalized-block snapshot, the snapshot's block time governs
 * freshness, and a self-asserted recent timestamp cannot rescue
 * stale chain data.
 */
import { describe, test, expect } from 'vitest';
import { verifyChain } from '../src/engine/verify.js';
import { fetchRevocationSnapshot } from '../src/verifier/snapshot.js';
import { verifyChainAgainstRegistry, type PublicVerifierClient } from '../api/verify-authority.js';
import { verifyAuthority, type PassportSource } from '../src/verifier/mcp.js';
import type { RegistryClient } from '../src/registry/client.js';
import type { RevocationSnapshot } from '../src/passport/types.js';
import { factsFor, makeChain, NOW, ROOT_PRINCIPAL } from './helpers.js';

const BLOCK_HASH = '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1';
const NOW_MS = Date.parse(NOW);
const isoOffset = (seconds: number): string => new Date(NOW_MS + seconds * 1000).toISOString();
const snapshotAt = (secondsBeforeNow: number): RevocationSnapshot => ({
  blockHeight: '51701868',
  blockHash: BLOCK_HASH,
  blockTime: isoOffset(-secondsBeforeNow),
});

describe('fetchRevocationSnapshot', () => {
  const base = {
    lastFinalizedBlockHeight: 51701868n,
    lastFinalizedTime: new Date(NOW),
    lastFinalizedBlock: BLOCK_HASH,
  };
  test('returns height, hash and time from a valid consensus status', async () => {
    const snapshot = await fetchRevocationSnapshot({
      getConsensusStatus: async () => base,
    });
    expect(snapshot).toEqual({
      blockHeight: '51701868',
      blockHash: BLOCK_HASH,
      blockTime: new Date(NOW).toISOString(),
    });
  });
  test('accepts a string block time (mock clients)', async () => {
    const snapshot = await fetchRevocationSnapshot({
      getConsensusStatus: async () => ({
        ...base,
        lastFinalizedTime: NOW as unknown as Date,
      }),
    });
    expect(snapshot.blockTime).toBe(new Date(NOW).toISOString());
  });
  test('normalises an uppercase hash to lowercase', async () => {
    const snapshot = await fetchRevocationSnapshot({
      getConsensusStatus: async () => ({
        ...base,
        lastFinalizedBlock: BLOCK_HASH.toUpperCase(),
      }),
    });
    expect(snapshot.blockHash).toBe(BLOCK_HASH);
  });
  test('rejects an epoch block time (the client no-time sentinel)', async () => {
    await expect(
      fetchRevocationSnapshot({
        getConsensusStatus: async () => ({ ...base, lastFinalizedTime: new Date(0) }),
      }),
    ).rejects.toThrow(/no valid finalized block time/);
  });
  test('rejects a short hash', async () => {
    await expect(
      fetchRevocationSnapshot({
        getConsensusStatus: async () => ({ ...base, lastFinalizedBlock: 'abcd' }),
      }),
    ).rejects.toThrow(/no valid finalized block hash/);
  });
  test('rejects a negative height', async () => {
    await expect(
      fetchRevocationSnapshot({
        getConsensusStatus: async () => ({ ...base, lastFinalizedBlockHeight: -1n }),
      }),
    ).rejects.toThrow(/no valid finalized block height/);
  });
  test('propagates an unreachable chain as a throw (caller fails closed)', async () => {
    await expect(
      fetchRevocationSnapshot({
        getConsensusStatus: async () => {
          throw new Error('node unreachable');
        },
      }),
    ).rejects.toThrow('node unreachable');
  });
});

describe('engine freshness with a snapshot', () => {
  test('a fresh snapshot allows and the decision carries it', () => {
    const chain = makeChain();
    const snapshot = snapshotAt(30);
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], {
        revocationDataAsOf: NOW,
        revocationSnapshot: snapshot,
      }),
      { now: NOW },
    );
    expect(decision.decision).toBe('ALLOW');
    expect(decision.revocationDataAsOf).toBe(snapshot.blockTime);
    expect(decision.revocationSnapshot).toEqual(snapshot);
  });
  test('a self-asserted fresh timestamp cannot rescue a stale snapshot', () => {
    // The regression test for the review #5 hole: revocationDataAsOf
    // claims "now" but the finalized block is 700s old. The old code
    // allowed this; the snapshot must govern.
    const chain = makeChain();
    const snapshot = snapshotAt(700);
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], {
        revocationDataAsOf: NOW,
        revocationSnapshot: snapshot,
      }),
      { now: NOW },
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('STALE_REVOCATION_DATA');
    expect(decision.revocationDataAsOf).toBe(snapshot.blockTime);
    expect(decision.revocationSnapshot).toEqual(snapshot);
    expect(decision.explanation).toContain(snapshot.blockHeight);
  });
  test('a snapshot 400s in the future denies (beyond the 300s skew allowance)', () => {
    const chain = makeChain();
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], {
        revocationSnapshot: snapshotAt(-400),
      }),
      { now: NOW },
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('STALE_REVOCATION_DATA');
  });
  test('a snapshot 60s in the future allows (inside the skew allowance)', () => {
    const chain = makeChain();
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root], {
        revocationSnapshot: snapshotAt(-60),
      }),
      { now: NOW },
    );
    expect(decision.decision).toBe('ALLOW');
  });
  test('a non-freshness deny still carries the snapshot', () => {
    const chain = makeChain();
    const snapshot = snapshotAt(30);
    const decision = verifyChain(
      chain.priceAgent,
      'MAKE_PURCHASE',
      factsFor([chain.price, chain.research, chain.root], {
        revocationSnapshot: snapshot,
      }),
      { now: NOW },
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('ACTION_NOT_PERMITTED');
    expect(decision.revocationDataAsOf).toBe(snapshot.blockTime);
    expect(decision.revocationSnapshot).toEqual(snapshot);
  });
  test('without a snapshot the old behaviour stands (no snapshot echoed)', () => {
    const chain = makeChain();
    const decision = verifyChain(
      chain.priceAgent,
      'READ_DATA',
      factsFor([chain.price, chain.research, chain.root]),
      { now: NOW },
    );
    expect(decision.decision).toBe('ALLOW');
    expect(decision.revocationSnapshot).toBeUndefined();
  });
});

describe('REST path carries a finalized snapshot', () => {
  function restClient(opts: { staleSeconds?: number; throwOnSnapshot?: boolean } = {}): {
    client: PublicVerifierClient;
    chain: ReturnType<typeof makeChain>;
    calls: string[];
  } {
    const chain = makeChain();
    const calls: string[] = [];
    const client: PublicVerifierClient = {
      getAgent: async () => ({ owner: ROOT_PRINCIPAL, status: 'active' as const }),
      getBadgeFact: async () => ({
        badge: 'JyP9TestBadgeStub',
        status: 'valid' as const,
        issues: [],
      }),
      hasAnchor: async () => {
        calls.push('hasAnchor');
        return true;
      },
      getRevocation: async () => null,
      getAccountKeys: async () => [chain.root.signature.publicKey!],
      getConsensusStatus: async () => {
        calls.push('getConsensusStatus');
        if (opts.throwOnSnapshot) throw new Error('consensus unreachable');
        // Fresh relative to the real clock: verifyChainAgainstRegistry
        // uses the server clock for `now`, not the fixed test NOW.
        return {
          lastFinalizedBlockHeight: 51701868n,
          lastFinalizedTime: new Date(Date.now() - (opts.staleSeconds ?? 30) * 1000),
          lastFinalizedBlock: BLOCK_HASH,
        };
      },
    };
    return { client, chain, calls };
  }

  test('snapshot is taken before the fact reads and governs the decision', async () => {
    const { client, chain, calls } = restClient();
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(calls[0]).toBe('getConsensusStatus');
    expect(decision.decision).toBe('ALLOW');
    expect(decision.revocationSnapshot?.blockHash).toBe(BLOCK_HASH);
    expect(decision.revocationSnapshot?.blockHeight).toBe('51701868');
    expect(decision.revocationDataAsOf).toBe(decision.revocationSnapshot?.blockTime);
  });
  test('a stale snapshot denies on the REST path even with fresh reads', async () => {
    const { client, chain } = restClient({ staleSeconds: 700 });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('STALE_REVOCATION_DATA');
  });
  test('a snapshot failure throws so the handler fails closed (502)', async () => {
    const { client, chain } = restClient({ throwOnSnapshot: true });
    await expect(
      verifyChainAgainstRegistry(client, chain.priceAgent, 'READ_DATA', undefined, [
        chain.price,
        chain.research,
        chain.root,
      ]),
    ).rejects.toThrow('consensus unreachable');
  });
});

describe('MCP path carries a finalized snapshot', () => {
  function mcpDeps(staleSeconds = 30): {
    deps: { client: RegistryClient; passports: PassportSource };
    chain: ReturnType<typeof makeChain>;
  } {
    const chain = makeChain();
    const byFingerprint = new Map(
      [chain.root, chain.research, chain.price].map((p) => [p.fingerprint, p]),
    );
    const passports: PassportSource = {
      get: (fingerprint) => byFingerprint.get(fingerprint),
      all: () => [chain.root, chain.research, chain.price],
    };
    const client = {
      getAgent: async () => ({ owner: ROOT_PRINCIPAL, status: 'active' as const }),
      getBadgeFact: async () => ({
        badge: 'JyP9TestBadgeStub',
        status: 'valid' as const,
        issues: [],
      }),
      getAccountKeys: async () => [chain.root.signature.publicKey],
      hasAnchor: async () => true,
      getRevocation: async () => null,
      getConsensusStatus: async () => ({
        lastFinalizedBlockHeight: 51701868n,
        lastFinalizedTime: new Date(Date.now() - staleSeconds * 1000),
        lastFinalizedBlock: BLOCK_HASH,
      }),
    };
    return {
      deps: { client: client as unknown as RegistryClient, passports },
      chain,
    };
  }

  test('a fresh snapshot allows and is carried in the decision', async () => {
    const { deps, chain } = mcpDeps(30);
    const decision = await verifyAuthority(deps, { agent: chain.priceAgent, action: 'READ_DATA' });
    expect(decision.decision).toBe('ALLOW');
    expect(decision.revocationSnapshot?.blockHash).toBe(BLOCK_HASH);
    expect(decision.revocationDataAsOf).toBe(decision.revocationSnapshot?.blockTime);
  });
  test('a stale snapshot denies on the MCP path', async () => {
    const { deps, chain } = mcpDeps(700);
    const decision = await verifyAuthority(deps, { agent: chain.priceAgent, action: 'READ_DATA' });
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('STALE_REVOCATION_DATA');
  });
});
