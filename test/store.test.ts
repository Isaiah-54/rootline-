/**
 * Store tests. Temp directories only, never the real state dir.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, test } from 'vitest';
import { PassportStore } from '../src/passport/store.js';
import { RevocationIndex } from '../src/registry/revocation-index.js';
import { makeChain } from './helpers.js';

const tempDirs: string[] = [];

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('PassportStore', () => {
  test('save and get round trip', () => {
    const store = new PassportStore(tempDir('rootline-store-'));
    const chain = makeChain();
    store.save(chain.price);
    expect(store.get(chain.price.fingerprint)).toEqual(chain.price);
    expect(store.get('0'.repeat(64))).toBeUndefined();
  });

  test('all lists every saved passport', () => {
    const store = new PassportStore(tempDir('rootline-store-'));
    const chain = makeChain();
    expect(store.all()).toEqual([]);
    store.save(chain.root);
    store.save(chain.price);
    store.save(chain.research);
    const all = store.all();
    expect(all).toHaveLength(3);
    expect(all.map((p) => p.fingerprint).sort()).toEqual(
      [chain.root, chain.research, chain.price].map((p) => p.fingerprint).sort(),
    );
  });

  test('getByAgent finds a passport by token id', () => {
    const store = new PassportStore(tempDir('rootline-store-'));
    const chain = makeChain();
    store.save(chain.root);
    store.save(chain.research);
    store.save(chain.price);
    expect(store.getByAgent(chain.researchAgent.tokenId)?.fingerprint).toBe(chain.research.fingerprint);
    expect(store.getByAgent(chain.priceAgent.tokenId)?.fingerprint).toBe(chain.price.fingerprint);
    expect(store.getByAgent('00000000000000ff')).toBeUndefined();
  });

  test('data persists across instances in the same directory', () => {
    const dir = tempDir('rootline-store-');
    const chain = makeChain();
    new PassportStore(dir).save(chain.root);
    const reopened = new PassportStore(dir);
    expect(reopened.get(chain.root.fingerprint)).toEqual(chain.root);
    expect(reopened.all()).toHaveLength(1);
  });
});

describe('RevocationIndex', () => {
  const record = {
    type: 'rootline/revoke/1' as const,
    passportFingerprint: 'a'.repeat(64),
    revokedBy: '3testRootPrincipalAddress',
    revokedAt: '2026-12-04T12:00:00Z',
    reason: 'rogue subagent',
  };

  test('record and get round trip with the transaction hash', () => {
    const index = new RevocationIndex(tempDir('rootline-revocations-'));
    index.record(record, 'tx_hash_123');
    expect(index.get(record.passportFingerprint)).toEqual({ record, transactionHash: 'tx_hash_123' });
    expect(index.get('b'.repeat(64))).toBeUndefined();
  });

  test('all lists every recorded revocation', () => {
    const index = new RevocationIndex(tempDir('rootline-revocations-'));
    expect(index.all()).toEqual([]);
    index.record(record, 'tx_hash_123');
    index.record({ ...record, passportFingerprint: 'c'.repeat(64) }, 'tx_hash_456');
    expect(index.all()).toHaveLength(2);
  });

  test('refresh timestamp starts unset and persists', () => {
    const dir = tempDir('rootline-revocations-');
    const index = new RevocationIndex(dir);
    expect(index.getRefreshedAt()).toBeUndefined();
    index.setRefreshedAt('2026-12-04T12:00:00Z');
    expect(index.getRefreshedAt()).toBe('2026-12-04T12:00:00Z');
    expect(new RevocationIndex(dir).getRefreshedAt()).toBe('2026-12-04T12:00:00Z');
  });

  test('records persist across instances in the same directory', () => {
    const dir = tempDir('rootline-revocations-');
    new RevocationIndex(dir).record(record, 'tx_hash_123');
    const reopened = new RevocationIndex(dir);
    expect(reopened.get(record.passportFingerprint)).toEqual({ record, transactionHash: 'tx_hash_123' });
  });
});
