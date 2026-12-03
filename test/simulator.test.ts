/**
 * Authority graph and blast radius simulator tests.
 * ARCHITECTURE.md section 7. No chain, no network.
 */
import { describe, expect, test } from 'vitest';
import { buildGraph, simulateRevocation } from '../src/graph/simulator.js';
import { EXPIRY, NOW, makeDemoChain } from './fixtures.js';

describe('buildGraph', () => {
  test('builds the tree from the root with nested children', () => {
    const chain = makeDemoChain();
    const graph = buildGraph(chain.all, chain.root.fingerprint, { now: NOW });
    expect(graph.passport.fingerprint).toBe(chain.root.fingerprint);
    expect(graph.status).toBe('valid');
    expect(graph.children).toHaveLength(1);
    const research = graph.children[0]!;
    expect(research.passport.fingerprint).toBe(chain.research.fingerprint);
    expect(research.status).toBe('valid');
    expect(research.children).toHaveLength(1);
    const price = research.children[0]!;
    expect(price.passport.fingerprint).toBe(chain.price.fingerprint);
    expect(price.status).toBe('valid');
    expect(price.children).toHaveLength(0);
  });

  test('marks every node valid before expiry with no revocations', () => {
    const chain = makeDemoChain();
    const graph = buildGraph(chain.all, chain.root.fingerprint, { now: NOW });
    const statuses: string[] = [];
    const walk = (node: ReturnType<typeof buildGraph>): void => {
      statuses.push(node.status);
      for (const child of node.children) walk(child);
    };
    walk(graph);
    expect(statuses).toEqual(['valid', 'valid', 'valid']);
  });

  test('revoked root invalidates the whole branch by ancestor', () => {
    const chain = makeDemoChain();
    const graph = buildGraph(chain.all, chain.root.fingerprint, {
      revocations: new Set([chain.root.fingerprint]),
      now: NOW,
    });
    expect(graph.status).toBe('revoked');
    expect(graph.children[0]!.status).toBe('invalidated-by-ancestor');
    expect(graph.children[0]!.children[0]!.status).toBe('invalidated-by-ancestor');
  });

  test('revoked middle passport invalidates only its descendants', () => {
    const chain = makeDemoChain();
    const graph = buildGraph(chain.all, chain.root.fingerprint, {
      revocations: new Set([chain.research.fingerprint]),
      now: NOW,
    });
    expect(graph.status).toBe('valid');
    expect(graph.children[0]!.status).toBe('revoked');
    expect(graph.children[0]!.children[0]!.status).toBe('invalidated-by-ancestor');
  });

  test('expired passport is expired, and its child is expired too on its own expiry', () => {
    const chain = makeDemoChain();
    const afterExpiry = '2026-12-10T00:00:00Z';
    expect(new Date(afterExpiry) > new Date(EXPIRY)).toBe(true);
    const graph = buildGraph(chain.all, chain.root.fingerprint, { now: afterExpiry });
    expect(graph.status).toBe('expired');
    // Own expiry takes precedence over the ancestor rule: the child is
    // past its own expiry as well, so it reports expired, not
    // invalidated by ancestor.
    expect(graph.children[0]!.status).toBe('expired');
    expect(graph.children[0]!.children[0]!.status).toBe('expired');
  });

  test('throws when the root fingerprint is not in the store', () => {
    const chain = makeDemoChain();
    expect(() => buildGraph(chain.all, '00'.repeat(32), { now: NOW })).toThrow(/root passport not found/);
  });
});

describe('simulateRevocation', () => {
  test('revoking the root lists research and price comparison with depths', () => {
    const chain = makeDemoChain();
    const affected = simulateRevocation(chain.all, chain.root.fingerprint);
    expect(affected).toEqual([
      { agentTokenId: '0200000000000000', depth: 1, reason: 'REVOKED_ANCESTOR' },
      { agentTokenId: '0300000000000000', depth: 2, reason: 'REVOKED_ANCESTOR' },
    ]);
  });

  test('revoking research lists only the price comparison grandchild', () => {
    const chain = makeDemoChain();
    const affected = simulateRevocation(chain.all, chain.research.fingerprint);
    expect(affected).toEqual([
      { agentTokenId: '0300000000000000', depth: 1, reason: 'REVOKED_ANCESTOR' },
    ]);
  });

  test('revoking the leaf lists nobody', () => {
    const chain = makeDemoChain();
    expect(simulateRevocation(chain.all, chain.price.fingerprint)).toEqual([]);
  });

  test('revoking the root of a deeper chain reaches the grandchild', () => {
    const chain = makeDemoChain();
    const affected = simulateRevocation(chain.all, chain.root.fingerprint);
    const grandchild = affected.find((entry) => entry.agentTokenId === '0300000000000000');
    expect(grandchild).toBeDefined();
    expect(grandchild!.depth).toBe(2);
    expect(grandchild!.reason).toBe('REVOKED_ANCESTOR');
  });

  test('throws when the fingerprint is not in the store', () => {
    const chain = makeDemoChain();
    expect(() => simulateRevocation(chain.all, '00'.repeat(32))).toThrow(/passport not found/);
  });
});
